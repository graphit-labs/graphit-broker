//! The embedding cache: vectors keyed by digests of the model and the input text. This
//! module neither authenticates nor authorizes callers.
use crate::{
    Control,
    db::{Sql, Value},
    error::Error,
    oidc::{malformed, too_large},
};
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use std::{fmt, num::NonZeroUsize};

fn invalid_limits() -> Error {
    Error::internal("configuration", "invalid embedding cache limits")
}
fn invalid_input() -> Error {
    Error::invalid("invalid_embedding", "invalid embedding cache input")
}

#[derive(Clone, Copy)]
pub struct EmbeddingCacheLimits {
    pub dimensions: NonZeroUsize,
    pub max_entries: NonZeroUsize,
    pub vector_json_bytes: NonZeroUsize,
    pub metadata_bytes: NonZeroUsize,
}
impl EmbeddingCacheLimits {
    pub fn validate(self) -> Result<Self, Error> {
        for value in [
            self.dimensions.get(),
            self.max_entries.get(),
            self.vector_json_bytes.get(),
            self.metadata_bytes.get(),
        ] {
            if value > isize::MAX as usize || i64::try_from(value).is_err() {
                return Err(invalid_limits());
            }
        }
        self.dimensions
            .get()
            .checked_mul(std::mem::size_of::<f32>())
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or_else(invalid_limits)?;
        // Even the smallest finite JSON vector needs two delimiters and one byte per value.
        if self
            .dimensions
            .get()
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .is_none_or(|minimum| minimum > self.vector_json_bytes.get())
        {
            return Err(invalid_limits());
        }
        self.max_entries
            .get()
            .checked_mul(self.vector_json_bytes.get())
            .and_then(|n| {
                n.checked_add(
                    self.max_entries
                        .get()
                        .checked_mul(self.metadata_bytes.get())?,
                )
            })
            .filter(|n| *n <= isize::MAX as usize)
            .ok_or_else(invalid_limits)?;
        Ok(self)
    }
}

/// Digests only; the cache never receives or persists the original text.
#[derive(Clone, Copy)]
pub struct EmbeddingCacheKey {
    compatibility: [u8; 32],
    input: [u8; 32],
}
impl EmbeddingCacheKey {
    pub fn new(compatibility: [u8; 32], input: [u8; 32]) -> Self {
        Self {
            compatibility,
            input,
        }
    }
    pub(crate) fn sql(self) -> (String, String) {
        fn hex(bytes: &[u8; 32]) -> String {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut value = String::with_capacity(64);
            for byte in bytes {
                value.push(char::from(HEX[usize::from(byte >> 4)]));
                value.push(char::from(HEX[usize::from(byte & 15)]));
            }
            value
        }
        (hex(&self.compatibility), hex(&self.input))
    }
}

/// Public model provenance, never authentication material or an authority proof.
#[derive(Clone, Copy)]
pub struct EmbeddingCacheProvenance<'a> {
    pub provider: &'a str,
    pub revision: &'a str,
    pub model: &'a str,
    pub input_type: &'a str,
}
impl EmbeddingCacheProvenance<'_> {
    pub(crate) fn validate(self, limits: EmbeddingCacheLimits) -> Result<(), Error> {
        let mut bytes = 0usize;
        for value in [self.provider, self.revision, self.model, self.input_type] {
            bytes = bytes.checked_add(value.len()).ok_or_else(invalid_input)?;
            if value.trim().is_empty()
                || value.contains('\0')
                || bytes > limits.metadata_bytes.get()
            {
                return Err(invalid_input());
            }
        }
        if !matches!(self.input_type, "query" | "document") {
            return Err(invalid_input());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddingCacheWrite {
    pub inserted: usize,
    pub unchanged: usize,
}

pub struct EmbeddingCacheEntry<'a> {
    pub key: EmbeddingCacheKey,
    pub provenance: EmbeddingCacheProvenance<'a>,
    pub vector: &'a [f32],
}

fn check_count(count: usize, limits: EmbeddingCacheLimits) -> Result<(), Error> {
    if count > limits.max_entries.get() {
        return Err(invalid_input());
    }
    Ok(())
}

pub(crate) fn encode_vector(values: &[f32], limits: EmbeddingCacheLimits) -> Result<String, Error> {
    if values.len() != limits.dimensions.get() || values.iter().any(|v| !v.is_finite()) {
        return Err(invalid_input());
    }
    // A bounded writer prevents expansion past the configured SQL payload budget.
    struct Writer {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let size = self
                .bytes
                .len()
                .checked_add(bytes.len())
                .filter(|n| *n <= self.limit)
                .ok_or_else(|| std::io::Error::other("embedding cache encoding limit"))?;
            self.bytes
                .try_reserve(size - self.bytes.len())
                .map_err(|_| std::io::Error::other("embedding cache allocation failed"))?;
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer {
        bytes: Vec::new(),
        limit: limits.vector_json_bytes.get(),
    };
    serde_json::to_writer(&mut writer, values).map_err(|_| invalid_input())?;
    String::from_utf8(writer.bytes).map_err(|_| invalid_input())
}

fn decode_vector(json: &str, limits: EmbeddingCacheLimits) -> Result<Vec<f32>, Error> {
    if json.len() > limits.vector_json_bytes.get() {
        return Err(too_large());
    }
    struct Seed(usize);
    impl<'de> DeserializeSeed<'de> for Seed {
        type Value = Vec<f32>;
        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_seq(self)
        }
    }
    impl<'de> Visitor<'de> for Seed {
        type Value = Vec<f32>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("finite embedding vector")
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
            let mut values = Vec::new();
            values
                .try_reserve_exact(self.0)
                .map_err(|_| de::Error::custom("embedding allocation failed"))?;
            while let Some(value) = seq.next_element::<f64>()? {
                let value = value as f32;
                if values.len() == self.0 || !value.is_finite() {
                    return Err(de::Error::custom("invalid embedding vector"));
                }
                values.push(value);
            }
            if values.len() != self.0 {
                return Err(de::Error::custom("invalid embedding width"));
            }
            Ok(values)
        }
    }
    let mut decoder = serde_json::Deserializer::from_str(json);
    let values = Seed(limits.dimensions.get())
        .deserialize(&mut decoder)
        .map_err(|_| malformed())?;
    decoder.end().map_err(|_| malformed())?;
    Ok(values)
}

static READ: Sql = Sql::new(
    "SELECT provider,revision,model,input_type,embedding_json FROM embedding_cache \
     WHERE compatibility_hash=$1 AND input_hash=$2",
);
static INSERT: Sql = Sql::with_mysql(
    "INSERT INTO embedding_cache(compatibility_hash,input_hash,provider,revision,model,\
     input_type,embedding_json) VALUES($1,$2,$3,$4,$5,$6,$7) \
     ON CONFLICT(compatibility_hash,input_hash) DO NOTHING",
    "INSERT IGNORE INTO embedding_cache(compatibility_hash,input_hash,provider,revision,model,\
     input_type,embedding_json) VALUES($1,$2,$3,$4,$5,$6,$7)",
);

impl Control {
    /// The cached vector of each key, in order; `None` for a miss. A stored entry that is
    /// malformed or too large is an error, never a miss.
    pub async fn read_embeddings(
        &self,
        limits: EmbeddingCacheLimits,
        keys: &[EmbeddingCacheKey],
    ) -> Result<Vec<Option<Vec<f32>>>, Error> {
        let limits = limits.validate()?;
        check_count(keys.len(), limits)?;
        let mut tx = self.db().read(self.deadline()).await?;
        let mut values = Vec::with_capacity(keys.len());
        for key in keys {
            let (compatibility, input) = key.sql();
            let Some(row) = tx.one(&READ, &[compatibility.into(), input.into()]).await? else {
                values.push(None);
                continue;
            };
            EmbeddingCacheProvenance {
                provider: row.text(0)?,
                revision: row.text(1)?,
                model: row.text(2)?,
                input_type: row.text(3)?,
            }
            .validate(limits)
            .map_err(|_| malformed())?;
            values.push(Some(decode_vector(row.text(4)?, limits)?));
        }
        tx.commit().await?;
        Ok(values)
    }

    /// Stores new entries; an existing entry for a key is never overwritten.
    pub async fn insert_embeddings(
        &self,
        limits: EmbeddingCacheLimits,
        entries: &[EmbeddingCacheEntry<'_>],
    ) -> Result<EmbeddingCacheWrite, Error> {
        let limits = limits.validate()?;
        check_count(entries.len(), limits)?;
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            entry.provenance.validate(limits)?;
            let (compatibility, input) = entry.key.sql();
            let p = entry.provenance;
            rows.push([
                Value::from(compatibility),
                input.into(),
                p.provider.into(),
                p.revision.into(),
                p.model.into(),
                p.input_type.into(),
                encode_vector(entry.vector, limits)?.into(),
            ]);
        }
        let mut tx = self.db().write(self.deadline()).await?;
        let mut inserted = 0;
        for row in &rows {
            let changed = tx.exec(&INSERT, row).await?;
            if changed > 1 {
                return Err(Error::storage());
            }
            inserted += changed as usize;
        }
        tx.commit().await?;
        Ok(EmbeddingCacheWrite {
            inserted,
            unchanged: entries.len() - inserted,
        })
    }
}
