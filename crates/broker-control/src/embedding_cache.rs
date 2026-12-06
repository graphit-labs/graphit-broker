//! The persistent embedding cache, shared by every Broker replica through the database.
//!
//! Vectors are keyed by the embedding space (a digest of everything that shapes a vector),
//! the input type and the SHA-256 of the exact input text; the text itself is never stored.
//! A vector is stored once, as little-endian `f32` bytes, and never overwritten.
//!
//! Reads record which entries they used in memory; [`EmbeddingCache::flush`] writes those
//! last-use times and the request counters in batches, so a hit is never a write. The
//! maintenance loop ([`EmbeddingCache::run`]) flushes every `flush_interval` and sweeps:
//! entries unused for `ttl` are removed, then the least recently used ones until the cache
//! fits `max_entries` and `max_bytes`. This module neither authenticates nor authorizes.
use crate::{
    Control,
    db::{Sql, Value},
    error::Error,
    flow::now_micros,
};
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

fn invalid_settings() -> Error {
    Error::internal("configuration", "invalid embedding cache settings")
}
fn invalid_input() -> Error {
    Error::invalid("invalid_embedding", "invalid embedding cache input")
}
fn corrupt() -> Error {
    Error::internal("corrupt_row", "stored embedding has an unexpected shape")
}

/// Size, age and write batching of the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddingCacheSettings {
    /// Off: every input goes to the provider and nothing is stored; counters still count.
    pub enabled: bool,
    /// Most entries kept over every space.
    pub max_entries: u64,
    /// Most vector bytes kept over every space.
    pub max_bytes: u64,
    /// An entry unused for this long is removed.
    pub ttl: Duration,
    /// How often last-use times and counters are written, and the cache swept.
    pub flush_interval: Duration,
}
impl Default for EmbeddingCacheSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 1_000_000,
            max_bytes: 4 << 30,
            ttl: Duration::from_secs(30 * 86_400),
            flush_interval: Duration::from_secs(30),
        }
    }
}
impl EmbeddingCacheSettings {
    pub fn validate(self) -> Result<Self, Error> {
        let micros = |d: Duration| i64::try_from(d.as_micros()).ok();
        if self.max_entries == 0
            || self.max_bytes == 0
            || i64::try_from(self.max_entries).is_err()
            || i64::try_from(self.max_bytes).is_err()
            || self.ttl < Duration::from_secs(1)
            || micros(self.ttl).is_none()
            || self.flush_interval < Duration::from_millis(10)
            || self.flush_interval > Duration::from_secs(86_400)
        {
            return Err(invalid_settings());
        }
        Ok(self)
    }
}

/// Everything that shapes a vector. `hash` keys the cache; the rest is shown in status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddingSpace {
    /// A digest of the provider, its endpoint or local manifest, the model, revision,
    /// recipe, dimensions and whether the width is requested.
    pub hash: [u8; 32],
    /// The public vector space identity clients see in discovery.
    pub space_id: String,
    pub protocol: String,
    pub model: String,
    pub revision: String,
    pub recipe: String,
    pub dimensions: usize,
}
impl EmbeddingSpace {
    fn key(&self) -> String {
        hex::encode(self.hash)
    }
    fn validate(&self) -> Result<(), Error> {
        let sized = |value: &str, max: usize| !value.is_empty() && value.len() <= max;
        if !(sized(&self.space_id, 64)
            && sized(&self.protocol, 128)
            && sized(&self.model, 512)
            && sized(&self.revision, 512)
            && sized(&self.recipe, 512))
            || self.dimensions == 0
            || self.dimensions > 65_536
        {
            return Err(invalid_input());
        }
        Ok(())
    }
}

/// Search queries and documents embed differently, so they never share an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EmbeddingInputType {
    Document,
    Query,
}
impl EmbeddingInputType {
    fn code(self) -> i64 {
        match self {
            Self::Document => 0,
            Self::Query => 1,
        }
    }
}

/// A stored vector and the provider tokens its input cost (when the provider reported them).
#[derive(Clone, Debug, PartialEq)]
pub struct CachedEmbedding {
    pub vector: Vec<f32>,
    pub tokens: Option<u64>,
}

/// One new vector for [`EmbeddingCache::store`].
pub struct EmbeddingCacheEntry<'a> {
    pub input: [u8; 32],
    pub vector: &'a [f32],
    pub tokens: Option<u64>,
}

/// Request counters of one space. Inputs are counted once per occurrence: `hits` came from
/// the cache, `shared` from a concurrent request embedding the same text, `duplicates`
/// repeated an earlier input of the same request, and `misses` went to the provider.
/// `saved_*` sums the bytes and tokens of every input the provider did not see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EmbeddingCounters {
    pub requests: u64,
    pub inputs: u64,
    pub hits: u64,
    pub shared: u64,
    pub duplicates: u64,
    pub misses: u64,
    pub saved_bytes: u64,
    pub saved_tokens: u64,
    pub upstream_bytes: u64,
    pub upstream_tokens: u64,
}
impl EmbeddingCounters {
    fn add(&mut self, other: &Self) {
        for (sum, value) in self.fields_mut().into_iter().zip(other.fields()) {
            *sum = sum.saturating_add(value);
        }
    }
    fn fields(&self) -> [u64; 10] {
        [
            self.requests,
            self.inputs,
            self.hits,
            self.shared,
            self.duplicates,
            self.misses,
            self.saved_bytes,
            self.saved_tokens,
            self.upstream_bytes,
            self.upstream_tokens,
        ]
    }
    fn fields_mut(&mut self) -> [&mut u64; 10] {
        [
            &mut self.requests,
            &mut self.inputs,
            &mut self.hits,
            &mut self.shared,
            &mut self.duplicates,
            &mut self.misses,
            &mut self.saved_bytes,
            &mut self.saved_tokens,
            &mut self.upstream_bytes,
            &mut self.upstream_tokens,
        ]
    }
    fn from_row(row: &crate::db::Row, first: usize) -> Result<Self, Error> {
        let mut counters = Self::default();
        for (index, field) in counters.fields_mut().into_iter().enumerate() {
            *field = u64::try_from(row.int(first + index)?).map_err(|_| corrupt())?;
        }
        Ok(counters)
    }
}

/// What one sweep removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmbeddingSweep {
    pub expired: u64,
    pub evicted: u64,
}

/// One space in [`EmbeddingCacheStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EmbeddingSpaceStatus {
    /// Lowercase hex of [`EmbeddingSpace::hash`].
    pub cache_space: String,
    pub space_id: Option<String>,
    pub protocol: Option<String>,
    pub model: Option<String>,
    pub revision: Option<String>,
    pub recipe: Option<String>,
    pub dimensions: Option<u64>,
    pub entries: u64,
    pub bytes: u64,
    /// Every replica's counters as last flushed.
    pub totals: EmbeddingCounters,
    /// This replica's counters since it started.
    pub instance: EmbeddingCounters,
}

/// The stored cache: all entries and vector bytes, and each space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EmbeddingCacheStatus {
    pub entries: u64,
    pub bytes: u64,
    pub spaces: Vec<EmbeddingSpaceStatus>,
}

/// Keys per generated `IN (...)` list; shorter lists repeat their last key.
const KEYS_PER_STATEMENT: usize = 64;
/// Keys per last-use transaction.
const TOUCHES_PER_TRANSACTION: usize = 1024;
/// Rows one sweep statement deletes at most.
const SWEEP_CHUNK: u64 = 5000;
/// Pending last-use keys that trigger an early flush.
const PENDING_TOUCHES: usize = 65_536;
/// A replica that inserted nothing still sweeps this often (for expiry).
const IDLE_SWEEP: Duration = Duration::from_secs(3600);

fn keyed(prefix: &str, first: usize) -> &'static Sql {
    let list: Vec<String> = (first..first + KEYS_PER_STATEMENT)
        .map(|n| format!("${n}"))
        .collect();
    let text = format!("{prefix} ({})", list.join(","));
    Box::leak(Box::new(Sql::new(Box::leak(text.into_boxed_str()))))
}
static READ: LazyLock<&'static Sql> = LazyLock::new(|| {
    keyed(
        "SELECT input_hash,embedding,tokens FROM embedding_vectors \
         WHERE space_hash=$1 AND input_type=$2 AND input_hash IN",
        3,
    )
});
static TOUCH: LazyLock<&'static Sql> = LazyLock::new(|| {
    keyed(
        "UPDATE embedding_vectors SET used_at=$1 \
         WHERE space_hash=$2 AND input_type=$3 AND used_at<$1 AND input_hash IN",
        4,
    )
});
// A concurrent writer of the same key keeps the first vector and refreshes its use.
static INSERT: Sql = Sql::with_mysql(
    "INSERT INTO embedding_vectors(space_hash,input_type,input_hash,embedding,tokens,created_at,\
     used_at) VALUES($1,$2,$3,$4,$5,$6,$6) ON CONFLICT(space_hash,input_type,input_hash) \
     DO UPDATE SET used_at=excluded.used_at",
    "INSERT INTO embedding_vectors(space_hash,input_type,input_hash,embedding,tokens,created_at,\
     used_at) VALUES($1,$2,$3,$4,$5,$6,$6) \
     ON DUPLICATE KEY UPDATE used_at=VALUES(used_at)",
);
static COUNTERS: Sql = Sql::with_mysql(
    "INSERT INTO embedding_spaces(space_hash,space_id,protocol,model,revision,recipe,dimensions,\
     requests,inputs,hits,shared,duplicates,misses,saved_bytes,saved_tokens,upstream_bytes,\
     upstream_tokens,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,\
     $17,$18) ON CONFLICT(space_hash) DO UPDATE SET \
     requests=embedding_spaces.requests+excluded.requests,\
     inputs=embedding_spaces.inputs+excluded.inputs,hits=embedding_spaces.hits+excluded.hits,\
     shared=embedding_spaces.shared+excluded.shared,\
     duplicates=embedding_spaces.duplicates+excluded.duplicates,\
     misses=embedding_spaces.misses+excluded.misses,\
     saved_bytes=embedding_spaces.saved_bytes+excluded.saved_bytes,\
     saved_tokens=embedding_spaces.saved_tokens+excluded.saved_tokens,\
     upstream_bytes=embedding_spaces.upstream_bytes+excluded.upstream_bytes,\
     upstream_tokens=embedding_spaces.upstream_tokens+excluded.upstream_tokens,\
     updated_at=excluded.updated_at",
    "INSERT INTO embedding_spaces(space_hash,space_id,protocol,model,revision,recipe,dimensions,\
     requests,inputs,hits,shared,duplicates,misses,saved_bytes,saved_tokens,upstream_bytes,\
     upstream_tokens,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,\
     $17,$18) ON DUPLICATE KEY UPDATE requests=requests+VALUES(requests),\
     inputs=inputs+VALUES(inputs),hits=hits+VALUES(hits),shared=shared+VALUES(shared),\
     duplicates=duplicates+VALUES(duplicates),misses=misses+VALUES(misses),\
     saved_bytes=saved_bytes+VALUES(saved_bytes),saved_tokens=saved_tokens+VALUES(saved_tokens),\
     upstream_bytes=upstream_bytes+VALUES(upstream_bytes),\
     upstream_tokens=upstream_tokens+VALUES(upstream_tokens),updated_at=VALUES(updated_at)",
);
static SIZE: Sql = Sql::with_mysql(
    "SELECT COUNT(*),COALESCE(SUM(LENGTH(embedding)),0) FROM embedding_vectors",
    "SELECT COUNT(*),CAST(COALESCE(SUM(LENGTH(embedding)),0) AS SIGNED) FROM embedding_vectors",
);
static SPACE_SIZES: Sql = Sql::with_mysql(
    "SELECT space_hash,COUNT(*),COALESCE(SUM(LENGTH(embedding)),0) FROM embedding_vectors \
     GROUP BY space_hash",
    "SELECT space_hash,COUNT(*),CAST(COALESCE(SUM(LENGTH(embedding)),0) AS SIGNED) \
     FROM embedding_vectors GROUP BY space_hash",
);
static SPACES: Sql = Sql::new(
    "SELECT space_hash,space_id,protocol,model,revision,recipe,dimensions,requests,inputs,hits,\
     shared,duplicates,misses,saved_bytes,saved_tokens,upstream_bytes,upstream_tokens \
     FROM embedding_spaces",
);
// MySQL cannot select from the table a DELETE changes; it orders and limits the DELETE itself.
static EXPIRE: Sql = Sql::with_mysql(
    "DELETE FROM embedding_vectors WHERE (space_hash,input_type,input_hash) IN \
     (SELECT space_hash,input_type,input_hash FROM embedding_vectors WHERE used_at<$1 \
     ORDER BY used_at LIMIT $2)",
    "DELETE FROM embedding_vectors WHERE used_at<$1 ORDER BY used_at LIMIT $2",
);
static EVICT: Sql = Sql::with_mysql(
    "DELETE FROM embedding_vectors WHERE (space_hash,input_type,input_hash) IN \
     (SELECT space_hash,input_type,input_hash FROM embedding_vectors \
     ORDER BY used_at LIMIT $1)",
    "DELETE FROM embedding_vectors ORDER BY used_at LIMIT $1",
);

fn encode(values: &[f32], dimensions: usize) -> Result<Vec<u8>, Error> {
    if values.len() != dimensions || values.iter().any(|v| !v.is_finite()) {
        return Err(invalid_input());
    }
    Ok(values.iter().flat_map(|v| v.to_le_bytes()).collect())
}
fn decode(bytes: &[u8], dimensions: usize) -> Result<Vec<f32>, Error> {
    if bytes.len() != dimensions * 4 {
        return Err(corrupt());
    }
    let values: Vec<f32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes(*b))
        .collect();
    if values.iter().any(|v| !v.is_finite()) {
        return Err(corrupt());
    }
    Ok(values)
}
fn tokens(value: Option<u64>) -> Value {
    value.and_then(|t| i64::try_from(t).ok()).into()
}
fn count(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}
fn unsigned(row: &crate::db::Row, index: usize) -> Result<u64, Error> {
    u64::try_from(row.int(index)?).map_err(|_| corrupt())
}
/// `[first, ...keys]`, padded to a full `IN` list with the last key.
fn key_params(mut first: Vec<Value>, keys: &[String]) -> Vec<Value> {
    let last = keys.last().cloned().unwrap_or_default();
    first.extend(
        keys.iter()
            .cloned()
            .chain(std::iter::repeat(last))
            .take(KEYS_PER_STATEMENT)
            .map(Value::from),
    );
    first
}

#[derive(Default)]
struct Pending {
    /// Keys used since the last flush, by space and input type.
    touches: HashMap<([u8; 32], EmbeddingInputType), BTreeSet<[u8; 32]>>,
    touch_count: usize,
    /// Counters not yet written, with the space they belong to.
    counters: HashMap<[u8; 32], (EmbeddingSpace, EmbeddingCounters)>,
    inserted: bool,
}

/// The cache of one server. Share it in an `Arc` and run [`EmbeddingCache::run`] beside it.
pub struct EmbeddingCache {
    control: Control,
    settings: EmbeddingCacheSettings,
    pending: Mutex<Pending>,
    /// This replica's counters since it started.
    instance: Mutex<HashMap<[u8; 32], EmbeddingCounters>>,
    wake: tokio::sync::Notify,
}
impl EmbeddingCache {
    pub fn new(control: &Control, settings: EmbeddingCacheSettings) -> Result<Self, Error> {
        Ok(Self {
            control: control.clone(),
            settings: settings.validate()?,
            pending: Mutex::default(),
            instance: Mutex::default(),
            wake: tokio::sync::Notify::new(),
        })
    }
    pub fn settings(&self) -> EmbeddingCacheSettings {
        self.settings
    }

    /// The cached vector of each input digest, in order; `None` for a miss. Hits are
    /// remembered for the next flush. A stored vector of the wrong shape is an error.
    pub async fn lookup(
        &self,
        space: &EmbeddingSpace,
        input_type: EmbeddingInputType,
        inputs: &[[u8; 32]],
    ) -> Result<Vec<Option<CachedEmbedding>>, Error> {
        if !self.settings.enabled || inputs.is_empty() {
            return Ok(vec![None; inputs.len()]);
        }
        space.validate()?;
        let hexes: Vec<String> = inputs.iter().map(hex::encode).collect();
        let mut found = HashMap::new();
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        for keys in hexes.chunks(KEYS_PER_STATEMENT) {
            let params = key_params(vec![space.key().into(), input_type.code().into()], keys);
            for row in tx.all(*READ, &params).await? {
                let vector = decode(row.bytes(1)?, space.dimensions)?;
                let tokens = row
                    .opt_int(2)?
                    .map(|t| u64::try_from(t).map_err(|_| corrupt()))
                    .transpose()?;
                found.insert(row.text(0)?.to_owned(), CachedEmbedding { vector, tokens });
            }
        }
        tx.commit().await?;
        let result: Vec<_> = hexes.iter().map(|key| found.get(key).cloned()).collect();
        let used: Vec<[u8; 32]> = inputs
            .iter()
            .zip(&result)
            .filter_map(|(input, hit)| hit.as_ref().map(|_| *input))
            .collect();
        if !used.is_empty() {
            let mut pending = self.pending.lock().expect("embedding cache lock");
            let set = pending.touches.entry((space.hash, input_type)).or_default();
            let before = set.len();
            set.extend(used);
            let added = set.len() - before;
            pending.touch_count += added;
            if pending.touch_count >= PENDING_TOUCHES {
                self.wake.notify_one();
            }
        }
        Ok(result)
    }

    /// Stores new vectors. A key already stored keeps its vector; only its use is refreshed.
    pub async fn store(
        &self,
        space: &EmbeddingSpace,
        input_type: EmbeddingInputType,
        entries: &[EmbeddingCacheEntry<'_>],
    ) -> Result<(), Error> {
        if !self.settings.enabled || entries.is_empty() {
            return Ok(());
        }
        space.validate()?;
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            rows.push((
                hex::encode(entry.input),
                encode(entry.vector, space.dimensions)?,
                entry.tokens,
            ));
        }
        // One order on every replica, so concurrent writers never deadlock.
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let now = now_micros()?;
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        for (input, vector, used) in rows {
            tx.exec(
                &INSERT,
                &[
                    space.key().into(),
                    input_type.code().into(),
                    input.into(),
                    vector.into(),
                    tokens(used),
                    now.into(),
                ],
            )
            .await?;
        }
        tx.commit().await?;
        self.pending.lock().expect("embedding cache lock").inserted = true;
        Ok(())
    }

    /// Adds one request's counters; they reach the database on the next flush.
    pub fn record(&self, space: &EmbeddingSpace, counters: EmbeddingCounters) {
        self.instance
            .lock()
            .expect("embedding cache lock")
            .entry(space.hash)
            .or_default()
            .add(&counters);
        let mut pending = self.pending.lock().expect("embedding cache lock");
        pending
            .counters
            .entry(space.hash)
            .or_insert_with(|| (space.clone(), EmbeddingCounters::default()))
            .1
            .add(&counters);
    }

    /// Writes the pending last-use times and counters. Counters that fail to write are
    /// kept for the next flush; last-use times are dropped (they only order eviction).
    pub async fn flush(&self) -> Result<(), Error> {
        let (touches, counters) = {
            let mut pending = self.pending.lock().expect("embedding cache lock");
            pending.touch_count = 0;
            (
                std::mem::take(&mut pending.touches),
                std::mem::take(&mut pending.counters),
            )
        };
        let mut first_error = None;
        if !counters.is_empty() {
            let mut spaces: Vec<_> = counters.iter().collect();
            spaces.sort_by_key(|(hash, _)| **hash);
            let written = async {
                let now = now_micros()?;
                let mut tx = self.control.db().write(self.control.deadline()).await?;
                for (_, (space, delta)) in spaces {
                    let mut params: Vec<Value> = vec![
                        space.key().into(),
                        space.space_id.as_str().into(),
                        space.protocol.as_str().into(),
                        space.model.as_str().into(),
                        space.revision.as_str().into(),
                        space.recipe.as_str().into(),
                        count(space.dimensions as u64),
                    ];
                    params.extend(delta.fields().into_iter().map(count));
                    params.push(now.into());
                    tx.exec(&COUNTERS, &params).await?;
                }
                tx.commit().await
            }
            .await;
            if let Err(error) = written {
                let mut pending = self.pending.lock().expect("embedding cache lock");
                for (hash, (space, delta)) in counters {
                    pending
                        .counters
                        .entry(hash)
                        .or_insert_with(|| (space, EmbeddingCounters::default()))
                        .1
                        .add(&delta);
                }
                first_error = Some(error);
            }
        }
        if !touches.is_empty() {
            let now = now_micros()?;
            let mut batches: Vec<_> = touches.into_iter().collect();
            batches.sort_by_key(|(key, _)| *key);
            for ((space, input_type), inputs) in batches {
                let keys: Vec<String> = inputs.iter().map(hex::encode).collect();
                for group in keys.chunks(TOUCHES_PER_TRANSACTION) {
                    let written = async {
                        let mut tx = self.control.db().write(self.control.deadline()).await?;
                        for chunk in group.chunks(KEYS_PER_STATEMENT) {
                            let params = key_params(
                                vec![
                                    now.into(),
                                    hex::encode(space).into(),
                                    input_type.code().into(),
                                ],
                                chunk,
                            );
                            tx.exec(*TOUCH, &params).await?;
                        }
                        tx.commit().await
                    }
                    .await;
                    if let Err(error) = written {
                        first_error.get_or_insert(error);
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Removes expired entries, then the least recently used ones over the limits.
    pub async fn sweep(&self) -> Result<EmbeddingSweep, Error> {
        self.sweep_at(now_micros()?).await
    }
    /// [`Self::sweep`] as of `now` (microseconds since the Unix epoch).
    pub async fn sweep_at(&self, now: i64) -> Result<EmbeddingSweep, Error> {
        self.pending.lock().expect("embedding cache lock").inserted = false;
        let ttl = i64::try_from(self.settings.ttl.as_micros()).map_err(|_| invalid_settings())?;
        let cutoff = now.saturating_sub(ttl);
        let mut sweep = EmbeddingSweep::default();
        loop {
            let mut tx = self.control.db().write(self.control.deadline()).await?;
            let deleted = tx
                .exec(&EXPIRE, &[cutoff.into(), count(SWEEP_CHUNK)])
                .await?;
            tx.commit().await?;
            sweep.expired += deleted;
            if deleted < SWEEP_CHUNK {
                break;
            }
        }
        let (entries, bytes) = self.size().await?;
        let mut excess = entries.saturating_sub(self.settings.max_entries);
        if bytes > self.settings.max_bytes && entries > 0 {
            let average = bytes.div_ceil(entries).max(1);
            excess = excess.max((bytes - self.settings.max_bytes).div_ceil(average));
        }
        while excess > 0 {
            let chunk = excess.min(SWEEP_CHUNK);
            let mut tx = self.control.db().write(self.control.deadline()).await?;
            let deleted = tx.exec(&EVICT, &[count(chunk)]).await?;
            tx.commit().await?;
            sweep.evicted += deleted;
            if deleted == 0 {
                break;
            }
            excess = excess.saturating_sub(deleted);
        }
        Ok(sweep)
    }

    async fn size(&self) -> Result<(u64, u64), Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let row = tx.one(&SIZE, &[]).await?.ok_or_else(corrupt)?;
        tx.commit().await?;
        Ok((unsigned(&row, 0)?, unsigned(&row, 1)?))
    }

    /// The stored entries and bytes, and each known space with its counters.
    pub async fn status(&self) -> Result<EmbeddingCacheStatus, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let sizes = tx.all(&SPACE_SIZES, &[]).await?;
        let rows = tx.all(&SPACES, &[]).await?;
        tx.commit().await?;
        let instance = self.instance.lock().expect("embedding cache lock").clone();
        let mut spaces: Vec<EmbeddingSpaceStatus> = Vec::new();
        for row in &rows {
            let key = row.text(0)?.to_owned();
            spaces.push(EmbeddingSpaceStatus {
                instance: hex_key(&key)
                    .and_then(|hash| instance.get(&hash).copied())
                    .unwrap_or_default(),
                cache_space: key,
                space_id: Some(row.text(1)?.to_owned()),
                protocol: Some(row.text(2)?.to_owned()),
                model: Some(row.text(3)?.to_owned()),
                revision: Some(row.text(4)?.to_owned()),
                recipe: Some(row.text(5)?.to_owned()),
                dimensions: Some(unsigned(row, 6)?),
                entries: 0,
                bytes: 0,
                totals: EmbeddingCounters::from_row(row, 7)?,
            });
        }
        let (mut entries, mut bytes) = (0u64, 0u64);
        for row in &sizes {
            let key = row.text(0)?;
            let (count, size) = (unsigned(row, 1)?, unsigned(row, 2)?);
            entries = entries.saturating_add(count);
            bytes = bytes.saturating_add(size);
            let index = match spaces.iter().position(|s| s.cache_space == key) {
                Some(index) => index,
                None => {
                    spaces.push(EmbeddingSpaceStatus {
                        cache_space: key.to_owned(),
                        space_id: None,
                        protocol: None,
                        model: None,
                        revision: None,
                        recipe: None,
                        dimensions: None,
                        entries: 0,
                        bytes: 0,
                        totals: EmbeddingCounters::default(),
                        instance: EmbeddingCounters::default(),
                    });
                    spaces.len() - 1
                }
            };
            spaces[index].entries = count;
            spaces[index].bytes = size;
        }
        spaces.sort_by(|a, b| a.cache_space.cmp(&b.cache_space));
        Ok(EmbeddingCacheStatus {
            entries,
            bytes,
            spaces,
        })
    }

    /// Flushes every `flush_interval` (sooner when many uses are pending) and sweeps after
    /// this replica stored vectors, or hourly. Runs until its task is aborted; flush once
    /// more at shutdown.
    pub async fn run(&self) {
        let mut last_sweep: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.settings.flush_interval) => {}
                _ = self.wake.notified() => {}
            }
            if let Err(error) = self.flush().await {
                tracing::warn!(code = error.code, "embedding cache flush failed");
            }
            let inserted = self.pending.lock().expect("embedding cache lock").inserted;
            let due = last_sweep.is_none_or(|at| at.elapsed() >= IDLE_SWEEP);
            if self.settings.enabled && (inserted || due) {
                last_sweep = Some(Instant::now());
                match self.sweep().await {
                    Ok(sweep) if sweep.expired + sweep.evicted > 0 => tracing::debug!(
                        expired = sweep.expired,
                        evicted = sweep.evicted,
                        "embedding cache swept"
                    ),
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(code = error.code, "embedding cache sweep failed")
                    }
                }
            }
        }
    }
}
fn hex_key(key: &str) -> Option<[u8; 32]> {
    let mut hash = [0; 32];
    hex::decode_to_slice(key, &mut hash).ok()?;
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectors_round_trip_as_little_endian_f32() {
        let bytes = encode(&[1.0, -0.5, 3.25], 3).unwrap();
        assert_eq!(bytes.len(), 12);
        assert_eq!(&bytes[..4], &1.0f32.to_le_bytes());
        assert_eq!(decode(&bytes, 3).unwrap(), [1.0, -0.5, 3.25]);
        assert!(decode(&bytes, 2).is_err());
        assert!(encode(&[1.0, f32::NAN], 2).is_err());
        assert!(encode(&[1.0], 2).is_err());
        assert!(decode(&f32::INFINITY.to_le_bytes(), 1).is_err());
    }

    #[test]
    fn generated_lists_bind_every_placeholder() {
        let params = key_params(vec![Value::Int(1)], &["a".into(), "b".into()]);
        assert_eq!(params.len(), 1 + KEYS_PER_STATEMENT);
        assert_eq!(params[2], Value::Text("b".into()));
        assert_eq!(params[KEYS_PER_STATEMENT], Value::Text("b".into()));
        assert!(format!("{:?}", *READ).ends_with(&format!("${})", KEYS_PER_STATEMENT + 2)));
        assert!(format!("{:?}", *TOUCH).ends_with(&format!("${})", KEYS_PER_STATEMENT + 3)));
    }

    #[test]
    fn settings_reject_empty_limits_and_tiny_intervals() {
        let good = EmbeddingCacheSettings::default();
        assert!(good.validate().is_ok());
        for bad in [
            EmbeddingCacheSettings {
                max_entries: 0,
                ..good
            },
            EmbeddingCacheSettings {
                max_bytes: 0,
                ..good
            },
            EmbeddingCacheSettings {
                ttl: Duration::ZERO,
                ..good
            },
            EmbeddingCacheSettings {
                flush_interval: Duration::ZERO,
                ..good
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
