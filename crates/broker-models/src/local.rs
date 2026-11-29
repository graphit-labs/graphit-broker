//! In-process GGUF models on llama.cpp (`llama-cpp-2`).
//!
//! A model loads on first use, stays resident while used and unloads after an idle period.
//! One inference runs at a time on the blocking pool with the configured thread count;
//! at most `queue` calls wait. A call that ends early stops its work at the next text,
//! document or window boundary.
use crate::{Error, InputType, bounded};
use llama_cpp_2::{
    LlamaBackendDeviceType,
    context::{
        LlamaContext,
        params::{KvCacheType, LlamaAttentionType, LlamaContextParams, LlamaPoolingType},
    },
    list_llama_ggml_backend_devices,
    llama_backend::LlamaBackend,
    llama_batch::LlamaBatch,
    model::{
        LlamaModel,
        params::{LlamaModelParams, LlamaSplitMode},
    },
    token::LlamaToken,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

/// The EmbeddingGemma retrieval prefix of a search query.
pub const QUERY_PREFIX: &str = "task: search result | query: ";
/// The EmbeddingGemma retrieval prefix of a document.
pub const DOCUMENT_PREFIX: &str = "title: none | text: ";
/// EmbeddingGemma's native output width; narrower widths truncate and renormalize it.
const GEMMA_WIDTH: usize = 768;

/// Weight precision of a GGUF file.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Precision {
    Bf16,
    F32,
    F16,
}
impl Precision {
    /// The `general.file_type` value of this precision.
    fn file_type(self) -> &'static str {
        match self {
            Self::F32 => "0",
            Self::F16 => "1",
            Self::Bf16 => "32",
        }
    }
}

/// How a cross-encoder logit becomes a relevance score.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ScoreTransform {
    RawLogit,
    Sigmoid,
}

/// What a local model computes.
#[derive(Clone, Copy, Debug)]
pub enum Task {
    /// EmbeddingGemma: mean-pooled, L2-normalized vectors of `dimensions` values.
    Embedding {
        dimensions: usize,
        precision: Precision,
    },
    /// BGE reranker v2 m3: one F16 cross-encoder score per query/document pair.
    Rerank { score: ScoreTransform },
}

/// Where inference runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Device {
    Cpu,
    Cuda,
    Metal,
    /// The selected CUDA or Metal device when present, otherwise the CPU.
    Auto,
}

/// A local model and how it runs.
#[derive(Clone, Debug)]
pub struct LocalOptions {
    /// The model id, for logs and responses.
    pub name: String,
    /// The bundle directory.
    pub bundle: PathBuf,
    /// The GGUF path inside the bundle.
    pub file: String,
    pub sha256: [u8; 32],
    pub minimum_bytes: u64,
    pub maximum_bytes: u64,
    /// Tokens per model window.
    pub max_tokens: u32,
    pub task: Task,
    pub threads: NonZeroU32,
    pub device: Device,
    pub device_id: u32,
    /// Calls that may wait for the model.
    pub queue: NonZeroUsize,
    pub idle_timeout: Duration,
}
impl LocalOptions {
    fn validate(&self) -> Result<(), Error> {
        let tokens = match self.task {
            Task::Embedding {
                dimensions,
                precision,
            } => {
                if ![128, 256, 512, 768].contains(&dimensions) || precision == Precision::F16 {
                    return Err(Error::Invalid);
                }
                1..=8192
            }
            Task::Rerank { .. } => 4..=8192,
        };
        if !tokens.contains(&self.max_tokens)
            || i32::try_from(self.threads.get()).is_err()
            || (matches!(self.device, Device::Cpu | Device::Metal) && self.device_id != 0)
            || (self.device == Device::Metal && !cfg!(target_os = "macos"))
            || self.minimum_bytes > self.maximum_bytes
            || self.idle_timeout.is_zero()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// The process-wide llama.cpp backend, initialized once.
fn backend() -> Result<&'static LlamaBackend, Error> {
    static BACKEND: OnceLock<Option<LlamaBackend>> = OnceLock::new();
    BACKEND
        .get_or_init(|| {
            llama_cpp_2::send_logs_to_tracing(llama_cpp_2::LogOptions::default());
            LlamaBackend::init().ok()
        })
        .as_ref()
        .ok_or(Error::Model("llama.cpp backend initialization failed"))
}

struct Loaded {
    model: LlamaModel,
    gpu: bool,
}
struct State {
    loaded: Option<Arc<Loaded>>,
    last_used: tokio::time::Instant,
}

/// One local GGUF model, shared by every request of its route.
pub struct LocalModel {
    options: LocalOptions,
    state: Arc<Mutex<State>>,
    queue: Semaphore,
    run: Arc<Semaphore>,
    closed: CancellationToken,
    idle: std::sync::Mutex<Option<JoinHandle<()>>>,
}
impl LocalModel {
    /// Validates the options; the weights load on first use.
    pub fn new(options: LocalOptions) -> Result<Arc<Self>, Error> {
        options.validate()?;
        Ok(Arc::new(Self {
            queue: Semaphore::new(options.queue.get()),
            options,
            state: Arc::new(Mutex::new(State {
                loaded: None,
                last_used: tokio::time::Instant::now(),
            })),
            run: Arc::new(Semaphore::new(1)),
            closed: CancellationToken::new(),
            idle: std::sync::Mutex::new(None),
        }))
    }
    pub fn name(&self) -> &str {
        &self.options.name
    }
    /// The vector width of an embedding model.
    pub fn dimensions(&self) -> Option<usize> {
        match self.options.task {
            Task::Embedding { dimensions, .. } => Some(dimensions),
            Task::Rerank { .. } => None,
        }
    }
    /// Rejects new calls and ends waiting ones.
    pub fn stop(&self) {
        self.closed.cancel();
    }
    /// Stops, waits for the running inference and unloads the weights.
    pub async fn shutdown(&self, deadline: Instant) -> Result<(), Error> {
        self.stop();
        if let Some(idle) = self.idle.lock().expect("idle timer lock").take() {
            idle.abort();
        }
        let drained = async {
            let _running = self.run.acquire().await;
            self.state.lock().await.loaded = None;
        };
        tokio::time::timeout_at(deadline.into(), drained)
            .await
            .map_err(|_| Error::Deadline)
    }

    /// The normalized embedding of one text.
    pub async fn embed(
        &self,
        text: String,
        input: InputType,
        deadline: Instant,
    ) -> Result<Vec<f32>, Error> {
        let Task::Embedding { dimensions, .. } = self.options.task else {
            return Err(Error::Invalid);
        };
        if text.is_empty() {
            return Err(Error::Invalid);
        }
        let options = self.options.clone();
        self.run(deadline, move |loaded, stop| {
            embed(loaded, &options, &text, input, dimensions, stop)
        })
        .await
    }

    /// One relevance score per document, in input order.
    pub async fn score(
        &self,
        query: String,
        documents: Vec<String>,
        deadline: Instant,
    ) -> Result<Vec<f64>, Error> {
        let Task::Rerank { score } = self.options.task else {
            return Err(Error::Invalid);
        };
        let options = self.options.clone();
        self.run(deadline, move |loaded, stop| {
            documents
                .iter()
                .map(|document| {
                    if stop.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let raw = f64::from(rank_pair(loaded, &options, &query, document)?);
                    let value = match score {
                        ScoreTransform::RawLogit => raw,
                        ScoreTransform::Sigmoid if raw >= 0.0 => 1.0 / (1.0 + (-raw).exp()),
                        ScoreTransform::Sigmoid => raw.exp() / (1.0 + raw.exp()),
                    };
                    value.is_finite().then_some(value).ok_or(Error::Shape)
                })
                .collect()
        })
        .await
    }

    /// Runs `job` on the loaded model, one at a time, within the caller's deadline.
    async fn run<T: Send + 'static>(
        &self,
        deadline: Instant,
        job: impl FnOnce(&Loaded, &CancellationToken) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        if self.closed.is_cancelled() {
            return Err(Error::Closed);
        }
        let _queued = self.queue.try_acquire().map_err(|_| Error::Busy)?;
        // Cancels the blocking job when this call ends before it does.
        let stop = CancellationToken::new();
        let _stop = stop.clone().drop_guard();
        let work = async {
            let permit = self
                .run
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::Closed)?;
            let loaded = self.loaded().await?;
            let result = tokio::task::spawn_blocking(move || {
                let _running = permit;
                job(&loaded, &stop)
            })
            .await
            .map_err(|_| Error::Model("inference task failed"))?;
            self.state.lock().await.last_used = tokio::time::Instant::now();
            result
        };
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(Error::Closed),
            result = bounded(deadline, work) => result,
        }
    }

    /// The resident model, loading it first if needed. A load continues for the next
    /// caller even when this one stops waiting.
    async fn loaded(&self) -> Result<Arc<Loaded>, Error> {
        let mut state = self.state.clone().lock_owned().await;
        state.last_used = tokio::time::Instant::now();
        if let Some(loaded) = &state.loaded {
            return Ok(loaded.clone());
        }
        self.start_idle_timer();
        let options = self.options.clone();
        tokio::spawn(async move {
            let loaded = tokio::task::spawn_blocking(move || load(&options))
                .await
                .map_err(|_| Error::Model("model load task failed"))??;
            let loaded = Arc::new(loaded);
            state.loaded = Some(loaded.clone());
            state.last_used = tokio::time::Instant::now();
            Ok(loaded)
        })
        .await
        .map_err(|_| Error::Model("model load task failed"))?
    }

    fn start_idle_timer(&self) {
        let mut idle = self.idle.lock().expect("idle timer lock");
        if idle.is_some() {
            return;
        }
        let (state, run, closed) = (self.state.clone(), self.run.clone(), self.closed.clone());
        let (timeout, name) = (self.options.idle_timeout, self.options.name.clone());
        *idle = Some(tokio::spawn(async move {
            loop {
                let wake = {
                    let state = state.lock().await;
                    let now = tokio::time::Instant::now();
                    match state.loaded {
                        Some(_) => (state.last_used + timeout).max(now + Duration::from_secs(1)),
                        None => now + timeout,
                    }
                };
                tokio::select! {
                    _ = closed.cancelled() => return,
                    _ = tokio::time::sleep_until(wake) => {}
                }
                let mut state = state.lock().await;
                let idle = tokio::time::Instant::now() >= state.last_used + timeout;
                if state.loaded.is_some() && idle && run.available_permits() > 0 {
                    state.loaded = None;
                    eprintln!("local model unloaded after inactivity: model={name}");
                }
            }
        }));
    }
}
impl Drop for LocalModel {
    fn drop(&mut self) {
        self.closed.cancel();
        if let Some(idle) = self.idle.get_mut().ok().and_then(Option::take) {
            idle.abort();
        }
    }
}

/// Verifies the GGUF size and digest, then loads it on the configured device.
fn load(options: &LocalOptions) -> Result<Loaded, Error> {
    let bundle = options
        .bundle
        .canonicalize()
        .map_err(|_| Error::Model("model bundle unreadable"))?;
    let path = bundle
        .join(&options.file)
        .canonicalize()
        .map_err(|_| Error::Model("model file unreadable"))?;
    if !path.starts_with(&bundle) {
        return Err(Error::Model("model file outside its bundle"));
    }
    verify(&path, options)?;
    let backend = backend()?;
    let mut params = LlamaModelParams::default().with_n_gpu_layers(0);
    let mut gpu = false;
    if options.device != Device::Cpu {
        match select_device(options.device, options.device_id) {
            Some(index) => {
                params = params
                    .with_devices(&[index])
                    .map_err(|_| Error::Model("device unavailable"))?
                    .with_split_mode(LlamaSplitMode::None)
                    .with_main_gpu(0)
                    .with_n_gpu_layers(u32::MAX);
                gpu = true;
            }
            None if options.device == Device::Auto => {}
            None => return Err(Error::Model("device unavailable")),
        }
    }
    let model = LlamaModel::load_from_file(backend, &path, &params)
        .map_err(|_| Error::Model("model load failed"))?;
    check(&model, options.task)?;
    eprintln!(
        "local model loaded: model={} device={}",
        options.name,
        if gpu { "gpu" } else { "cpu" }
    );
    Ok(Loaded { model, gpu })
}

fn verify(path: &std::path::Path, options: &LocalOptions) -> Result<(), Error> {
    let mut file = std::fs::File::open(path).map_err(|_| Error::Model("model file unreadable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Error::Model("model file unreadable"))?;
    if !metadata.is_file()
        || metadata.len() < options.minimum_bytes
        || metadata.len() > options.maximum_bytes
    {
        return Err(Error::Model("model file size out of bounds"));
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| Error::Model("model file unreadable"))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    if digest.finalize().as_slice() != options.sha256 {
        return Err(Error::Model("model digest mismatch"));
    }
    Ok(())
}

/// The `index`-th CUDA or Metal GPU, as a llama.cpp device index.
fn select_device(device: Device, index: u32) -> Option<usize> {
    let mut seen = [0u32; 2];
    for candidate in list_llama_ggml_backend_devices() {
        if !matches!(candidate.device_type, LlamaBackendDeviceType::Gpu) {
            continue;
        }
        let (slot, kind) = match candidate.backend.as_str() {
            "CUDA" => (0, Device::Cuda),
            "Metal" => (1, Device::Metal),
            _ => continue,
        };
        let position = seen[slot];
        seen[slot] += 1;
        if (device == Device::Auto || device == kind) && position == index {
            return Some(candidate.index);
        }
    }
    None
}

/// The GGUF must be the architecture and precision its manifest names.
fn check(model: &LlamaModel, task: Task) -> Result<(), Error> {
    let meta = |key: &str| model.meta_val_str(key).unwrap_or_default();
    let vocab = model.vocab();
    let valid = match task {
        Task::Embedding { precision, .. } => {
            meta("general.architecture") == "gemma-embedding2"
                && model.n_embd_out() == GEMMA_WIDTH as i32
                && meta("general.file_type") == precision.file_type()
        }
        Task::Rerank { .. } => {
            meta("general.architecture") == "bert"
                && meta("general.file_type") == Precision::F16.file_type()
                && model.n_embd() == 1024
                && model.n_layer() == 24
                && model.n_cls_out() == 1
                && model.n_ctx_train() == 8192
                && vocab.bos() == LlamaToken(0)
                && vocab.eos() == LlamaToken(2)
                && vocab.sep() == LlamaToken(2)
        }
    };
    valid
        .then_some(())
        .ok_or(Error::Model("model does not match its manifest"))
}

/// A context for exactly `tokens` tokens in one sequence and one micro-batch.
fn context<'m>(
    loaded: &'m Loaded,
    options: &LocalOptions,
    tokens: usize,
    pooling: LlamaPoolingType,
    flash: llama_cpp_sys_2::llama_flash_attn_type,
) -> Result<LlamaContext<'m>, Error> {
    let n = u32::try_from(tokens)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or(Error::Limit)?;
    let threads = options.threads.get() as i32;
    let params = LlamaContextParams::default()
        .with_n_ctx(Some(n))
        .with_n_batch(n.get())
        .with_n_ubatch(n.get())
        .with_n_seq_max(1)
        .with_n_threads(threads)
        .with_n_threads_batch(threads)
        .with_embeddings(true)
        .with_pooling_type(pooling)
        .with_attention_type(LlamaAttentionType::NonCausal)
        .with_flash_attention_policy(if loaded.gpu {
            llama_cpp_sys_2::LLAMA_FLASH_ATTN_TYPE_ENABLED
        } else {
            flash
        })
        .with_type_k(KvCacheType::F32)
        .with_type_v(KvCacheType::F32)
        .with_offload_kqv(loaded.gpu)
        .with_op_offload(loaded.gpu);
    loaded
        .model
        .new_context(backend()?, params)
        .map_err(|_| Error::Model("context creation failed"))
}

/// Encodes one sequence and returns its pooled output.
fn encode<'c>(
    context: &'c mut LlamaContext<'_>,
    tokens: &[LlamaToken],
) -> Result<&'c [f32], Error> {
    let mut batch = LlamaBatch::new(tokens.len(), 1);
    for (position, &token) in tokens.iter().enumerate() {
        batch
            .add(token, position as i32, &[0], true)
            .map_err(|_| Error::Model("batch construction failed"))?;
    }
    context
        .encode(&mut batch)
        .map_err(|_| Error::Model("inference failed"))?;
    context.embeddings_seq_ith(0).map_err(|_| Error::Shape)
}

/// EmbeddingGemma: the prefixed text in one window when it fits. A longer document is
/// split into windows that each repeat the prefix; their means are weighted by body tokens.
fn embed(
    loaded: &Loaded,
    options: &LocalOptions,
    text: &str,
    input: InputType,
    dimensions: usize,
    stop: &CancellationToken,
) -> Result<Vec<f32>, Error> {
    let vocab = loaded.model.vocab();
    let max_tokens = options.max_tokens as usize;
    let prefix = match input {
        InputType::Query => QUERY_PREFIX,
        InputType::Document => DOCUMENT_PREFIX,
    };
    let tokens = vocab.tokenize(format!("{prefix}{text}").as_bytes(), true, true);
    if tokens.is_empty() {
        return Err(Error::Shape);
    }
    let pooled: Vec<f32> = if tokens.len() <= max_tokens {
        let flash = llama_cpp_sys_2::LLAMA_FLASH_ATTN_TYPE_DISABLED;
        let mut context = context(loaded, options, tokens.len(), LlamaPoolingType::Mean, flash)?;
        encode(&mut context, &tokens)?.to_vec()
    } else if input == InputType::Query {
        return Err(Error::Limit);
    } else {
        let mut head = vocab.tokenize(prefix.as_bytes(), true, true);
        let body = vocab.tokenize(text.as_bytes(), false, true);
        let eos = vocab.should_add_eos();
        if eos && head.pop() != Some(vocab.eos()) {
            return Err(Error::Shape);
        }
        let overhead = head.len() + usize::from(eos);
        if overhead >= max_tokens || body.is_empty() {
            return Err(Error::Limit);
        }
        let capacity = max_tokens - overhead;
        let flash = llama_cpp_sys_2::LLAMA_FLASH_ATTN_TYPE_AUTO;
        // The first window is the largest; later ones reuse its context.
        let largest = overhead + capacity.min(body.len());
        let mut context = context(loaded, options, largest, LlamaPoolingType::Mean, flash)?;
        let mut weighted = vec![0f64; GEMMA_WIDTH];
        for window in body.chunks(capacity) {
            if stop.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let mut tokens = head.clone();
            tokens.extend_from_slice(window);
            if eos {
                tokens.push(vocab.eos());
            }
            context.clear_kv_cache();
            let output = encode(&mut context, &tokens)?;
            if output.len() != GEMMA_WIDTH || output.iter().any(|v| !v.is_finite()) {
                return Err(Error::Shape);
            }
            for (sum, &value) in weighted.iter_mut().zip(output) {
                *sum += f64::from(value) * window.len() as f64;
            }
        }
        weighted
            .into_iter()
            .map(|sum| (sum / body.len() as f64) as f32)
            .collect()
    };
    normalize(pooled, dimensions)
}

/// L2-normalizes the 768-value mean; a narrower width truncates and normalizes again.
pub(crate) fn normalize(mut values: Vec<f32>, dimensions: usize) -> Result<Vec<f32>, Error> {
    if values.len() != GEMMA_WIDTH || dimensions > GEMMA_WIDTH {
        return Err(Error::Shape);
    }
    let unit = |values: &mut Vec<f32>| {
        let norm = values.iter().map(|v| v * v).sum::<f32>().sqrt();
        if !norm.is_finite() || norm <= 0.0 || values.iter().any(|v| !v.is_finite()) {
            return Err(Error::Shape);
        }
        values.iter_mut().for_each(|v| *v /= norm);
        Ok(())
    };
    unit(&mut values)?;
    if dimensions != GEMMA_WIDTH {
        values.truncate(dimensions);
        unit(&mut values)?;
    }
    Ok(values)
}

/// The kept query and document lengths under right-side "longest first" truncation
/// (as in Hugging Face `tokenizers`): the shorter side is kept when it fits, the rest is
/// shared, and an odd token goes to the longer side.
pub(crate) fn pair_lengths(query: usize, document: usize, capacity: usize) -> (usize, usize) {
    if query + document <= capacity {
        return (query, document);
    }
    let mut short = query.min(document);
    let mut long = if short > capacity {
        short
    } else {
        short.max(capacity - short)
    };
    if short + long > capacity {
        short = capacity / 2;
        long = short + capacity % 2;
    }
    if query > document {
        (long, short)
    } else {
        (short, long)
    }
}

/// BGE reranker: `<s> query </s></s> document </s>` through the classification head.
fn rank_pair(
    loaded: &Loaded,
    options: &LocalOptions,
    query: &str,
    document: &str,
) -> Result<f32, Error> {
    let vocab = loaded.model.vocab();
    let query = vocab.tokenize(query.as_bytes(), false, false);
    let document = vocab.tokenize(document.as_bytes(), false, false);
    let (q, d) = pair_lengths(query.len(), document.len(), options.max_tokens as usize - 4);
    let mut tokens = Vec::with_capacity(q + d + 4);
    tokens.push(vocab.bos());
    tokens.extend_from_slice(&query[..q]);
    tokens.extend([vocab.eos(), vocab.sep()]);
    tokens.extend_from_slice(&document[..d]);
    tokens.push(vocab.eos());
    let flash = llama_cpp_sys_2::LLAMA_FLASH_ATTN_TYPE_AUTO;
    let mut context = context(loaded, options, tokens.len(), LlamaPoolingType::Rank, flash)?;
    let score = *encode(&mut context, &tokens)?.first().ok_or(Error::Shape)?;
    score.is_finite().then_some(score).ok_or(Error::Shape)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn longest_first_truncation_matches_tokenizers() {
        assert_eq!(pair_lengths(3, 4, 10), (3, 4));
        assert_eq!(pair_lengths(2, 100, 10), (2, 8));
        assert_eq!(pair_lengths(100, 2, 10), (8, 2));
        assert_eq!(pair_lengths(20, 30, 10), (5, 5));
        assert_eq!(pair_lengths(20, 30, 11), (5, 6));
        assert_eq!(pair_lengths(30, 20, 11), (6, 5));
        assert_eq!(pair_lengths(6, 6, 10), (5, 5));
    }
    #[test]
    fn normalization_is_l2_then_truncate_and_renormalize() {
        let mut values = vec![0.0; GEMMA_WIDTH];
        values[0] = 3.0;
        values[1] = 4.0;
        values[700] = 12.0;
        let full = normalize(values.clone(), 768).unwrap();
        assert!((full[0] - 3.0 / 13.0).abs() < 1e-6);
        let short = normalize(values, 128).unwrap();
        assert_eq!(short.len(), 128);
        assert!((short[0] - 0.6).abs() < 1e-6 && (short[1] - 0.8).abs() < 1e-6);
        assert!(normalize(vec![0.0; GEMMA_WIDTH], 768).is_err());
        assert!(normalize(vec![1.0; 10], 10).is_err());
    }
    fn options(root: &std::path::Path) -> LocalOptions {
        LocalOptions {
            name: "bge-reranker-v2-m3".into(),
            bundle: root.into(),
            file: "missing.gguf".into(),
            sha256: [0; 32],
            minimum_bytes: 1,
            maximum_bytes: 1 << 31,
            max_tokens: 8192,
            task: Task::Rerank {
                score: ScoreTransform::RawLogit,
            },
            threads: NonZeroU32::new(1).unwrap(),
            device: Device::Cpu,
            device_id: 0,
            queue: NonZeroUsize::new(1).unwrap(),
            idle_timeout: Duration::from_secs(300),
        }
    }
    #[test]
    fn options_are_checked_before_any_load() {
        let root = std::env::temp_dir();
        assert!(LocalModel::new(options(&root)).is_ok());
        for change in 0..4 {
            let mut o = options(&root);
            match change {
                0 => o.max_tokens = 3,
                1 => o.device_id = 1,
                2 => {
                    o.task = Task::Embedding {
                        dimensions: 300,
                        precision: Precision::Bf16,
                    }
                }
                _ => o.idle_timeout = Duration::ZERO,
            }
            assert!(LocalModel::new(o).is_err(), "{change}");
        }
    }
    #[tokio::test]
    async fn missing_or_altered_weights_fail_on_use_and_stay_unloaded() {
        let root = std::env::temp_dir().join(format!("broker-models-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let model = LocalModel::new(options(&root)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let missing = model.score("q".into(), vec!["d".into()], deadline).await;
        assert!(matches!(missing, Err(Error::Model(_))), "{missing:?}");
        std::fs::write(root.join("missing.gguf"), b"not a model").unwrap();
        let altered = model.score("q".into(), vec!["d".into()], deadline).await;
        assert_eq!(altered, Err(Error::Model("model digest mismatch")));
        assert!(model.state.lock().await.loaded.is_none());
        assert_eq!(
            model
                .score("q".into(), vec!["d".into()], Instant::now())
                .await,
            Err(Error::Deadline)
        );
        model.shutdown(deadline).await.unwrap();
        assert_eq!(
            model.score("q".into(), vec!["d".into()], deadline).await,
            Err(Error::Closed)
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
