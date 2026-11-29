//! The `graphit-model/v1` manifest that describes a local GGUF model bundle.
use crate::{DOCUMENT_PREFIX, Error, Precision, QUERY_PREFIX, ScoreTransform, Task};
use serde::{Deserialize, Serialize};

/// Size bounds applied while reading a manifest.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestLimits {
    pub max_manifest_bytes: usize,
    pub max_artifacts: usize,
    pub max_role_bytes: usize,
    pub max_relative_path_bytes: usize,
    pub max_id_bytes: usize,
    pub max_revision_bytes: usize,
    pub max_dimension: u64,
    pub max_tokens: u64,
}
impl Default for ManifestLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 64 * 1024,
            max_artifacts: 16,
            max_role_bytes: 64,
            max_relative_path_bytes: 1024,
            max_id_bytes: 256,
            max_revision_bytes: 256,
            max_dimension: 768,
            max_tokens: 8192,
        }
    }
}

/// A validated manifest: the model identity, its required GGUF artifact and its recipe.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub id: String,
    pub revision: String,
    /// The GGUF path relative to the bundle directory.
    pub path: String,
    pub sha256: [u8; 32],
    pub minimum_bytes: u64,
    pub max_tokens: u32,
    pub task: Task,
}

const CODE_QUERY_PREFIX: &str = "task: code retrieval | query: ";

#[derive(Deserialize)]
#[serde(tag = "runtime", deny_unknown_fields)]
enum Wire {
    #[serde(rename = "gguf-bge-reranker-v2-m3")]
    Rerank {
        schema: String,
        id: String,
        revision: String,
        task: String,
        artifacts: Vec<Artifact>,
        model_role: String,
        recipe: BgeRecipe,
    },
    #[serde(rename = "gguf-embeddinggemma2")]
    Embedding {
        schema: String,
        id: String,
        revision: String,
        task: String,
        artifacts: Vec<Artifact>,
        model_role: String,
        recipe: GemmaRecipe,
    },
}
struct Common {
    schema: String,
    id: String,
    revision: String,
    task: String,
    artifacts: Vec<Artifact>,
    model_role: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    role: String,
    path: String,
    digest: Vec<u8>,
    minimum_bytes: u64,
    required: bool,
    format: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GemmaRecipe {
    architecture: String,
    tokenizer: String,
    dimensions: u64,
    max_tokens: u64,
    precision: Precision,
    attention: String,
    pooling: String,
    normalization: String,
    mrl: String,
    query_prefix: String,
    document_prefix: String,
    code_query_prefix: String,
    code_document_prefix: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BgeRecipe {
    architecture: String,
    tokenizer: String,
    attention: String,
    pooling: String,
    pair_template: String,
    truncation: String,
    max_tokens: u64,
    precision: Precision,
    score: ScoreTransform,
    outputs: u64,
}

fn name(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}
fn role(value: &str) -> bool {
    name(value) && value.trim() == value
}
/// A relative path without `.`/`..` components, backslashes, colons or control characters.
fn portable(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.contains(['\\', ':'])
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

impl Manifest {
    /// Decodes and validates a manifest. It checks metadata only, not the artifact itself.
    pub fn decode(bytes: &[u8], limits: &ManifestLimits) -> Result<Self, Error> {
        if bytes.len() > limits.max_manifest_bytes {
            return Err(Error::Limit);
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        let (common, task, max_tokens) = match wire {
            Wire::Embedding {
                schema,
                id,
                revision,
                task,
                artifacts,
                model_role,
                recipe: r,
            } => {
                let common = Common {
                    schema,
                    id,
                    revision,
                    task,
                    artifacts,
                    model_role,
                };
                let valid = common.task == "embedding"
                    && [128, 256, 512, 768].contains(&r.dimensions)
                    && r.dimensions <= limits.max_dimension
                    && (1..=8192.min(limits.max_tokens)).contains(&r.max_tokens)
                    && matches!(r.precision, Precision::Bf16 | Precision::F32)
                    && r.architecture == "gemma-embedding2"
                    && r.tokenizer == "embedded"
                    && r.attention == "noncausal"
                    && r.pooling == "mean"
                    && r.normalization == "f32_l2"
                    && r.mrl == "truncate_then_f32_l2"
                    && r.query_prefix == QUERY_PREFIX
                    && r.document_prefix == DOCUMENT_PREFIX
                    && r.code_query_prefix == CODE_QUERY_PREFIX
                    && r.code_document_prefix == DOCUMENT_PREFIX;
                let task = Task::Embedding {
                    dimensions: r.dimensions as usize,
                    precision: r.precision,
                };
                (valid.then_some(common), task, r.max_tokens)
            }
            Wire::Rerank {
                schema,
                id,
                revision,
                task,
                artifacts,
                model_role,
                recipe: r,
            } => {
                let common = Common {
                    schema,
                    id,
                    revision,
                    task,
                    artifacts,
                    model_role,
                };
                let valid = common.task == "rerank"
                    && (4..=8192.min(limits.max_tokens)).contains(&r.max_tokens)
                    && r.precision == Precision::F16
                    && r.architecture == "bert"
                    && r.tokenizer == "embedded"
                    && r.attention == "noncausal"
                    && r.pooling == "rank"
                    && r.pair_template == "xlm_roberta"
                    && r.truncation == "longest_first_right"
                    && r.outputs == 1;
                let task = Task::Rerank { score: r.score };
                (valid.then_some(common), task, r.max_tokens)
            }
        };
        let common = common.ok_or(Error::Invalid)?;
        if common.schema != "graphit-model/v1"
            || common.id.len() > limits.max_id_bytes
            || common.revision.len() > limits.max_revision_bytes
            || !name(&common.id)
            || !name(&common.revision)
            || common.artifacts.is_empty()
            || common.artifacts.len() > limits.max_artifacts
            || common.model_role.len() > limits.max_role_bytes
            || !role(&common.model_role)
        {
            return Err(Error::Invalid);
        }
        for (i, artifact) in common.artifacts.iter().enumerate() {
            if artifact.role.len() > limits.max_role_bytes
                || artifact.path.len() > limits.max_relative_path_bytes
                || !role(&artifact.role)
                || !portable(&artifact.path)
                || artifact.format != "gguf"
                || artifact.digest.len() != 32
                || common.artifacts[..i]
                    .iter()
                    .any(|old| old.role == artifact.role || old.path == artifact.path)
            {
                return Err(Error::Invalid);
            }
        }
        let model = common
            .artifacts
            .iter()
            .find(|a| a.role == common.model_role && a.required)
            .ok_or(Error::Invalid)?;
        Ok(Self {
            path: model.path.clone(),
            sha256: model
                .digest
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
            minimum_bytes: model.minimum_bytes,
            id: common.id,
            revision: common.revision,
            max_tokens: max_tokens as u32,
            task,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn embedding_manifest() -> serde_json::Value {
        serde_json::json!({
            "runtime": "gguf-embeddinggemma2", "schema": "graphit-model/v1",
            "id": "embeddinggemma2", "revision": "r1", "task": "embedding",
            "artifacts": [{"role": "model", "path": "model.gguf", "digest": (vec![0u8; 32]),
                "minimum_bytes": 1, "required": true, "format": "gguf"}],
            "model_role": "model",
            "recipe": {"architecture": "gemma-embedding2", "tokenizer": "embedded",
                "dimensions": 256, "max_tokens": 2048, "precision": "bf16",
                "attention": "noncausal", "pooling": "mean", "normalization": "f32_l2",
                "mrl": "truncate_then_f32_l2", "query_prefix": QUERY_PREFIX,
                "document_prefix": DOCUMENT_PREFIX, "code_query_prefix": CODE_QUERY_PREFIX,
                "code_document_prefix": DOCUMENT_PREFIX}
        })
    }
    fn rerank_manifest() -> serde_json::Value {
        serde_json::json!({
            "runtime": "gguf-bge-reranker-v2-m3", "schema": "graphit-model/v1",
            "id": "bge-reranker-v2-m3", "revision": "r1", "task": "rerank",
            "artifacts": [{"role": "model", "path": "weights/model.gguf", "digest": (vec![1u8; 32]),
                "minimum_bytes": 1, "required": true, "format": "gguf"}],
            "model_role": "model",
            "recipe": {"architecture": "bert", "tokenizer": "embedded", "attention": "noncausal",
                "pooling": "rank", "pair_template": "xlm_roberta",
                "truncation": "longest_first_right", "max_tokens": 8192, "precision": "f16",
                "score": "sigmoid", "outputs": 1}
        })
    }
    fn decode(value: &serde_json::Value) -> Result<Manifest, Error> {
        Manifest::decode(
            &serde_json::to_vec(value).unwrap(),
            &ManifestLimits::default(),
        )
    }
    #[test]
    fn both_runtimes_decode_and_reject_changed_recipes() {
        let embedding = decode(&embedding_manifest()).unwrap();
        assert_eq!(embedding.path, "model.gguf");
        assert_eq!(embedding.max_tokens, 2048);
        assert!(matches!(
            embedding.task,
            Task::Embedding {
                dimensions: 256,
                precision: Precision::Bf16
            }
        ));
        let rerank = decode(&rerank_manifest()).unwrap();
        assert_eq!(rerank.sha256, [1; 32]);
        assert!(matches!(
            rerank.task,
            Task::Rerank {
                score: ScoreTransform::Sigmoid
            }
        ));
        for (field, value) in [
            ("dimensions", serde_json::json!(300)),
            ("query_prefix", serde_json::json!("query: ")),
            ("architecture", serde_json::json!("gemma-embedding")),
            ("unknown", serde_json::json!(1)),
        ] {
            let mut changed = embedding_manifest();
            changed["recipe"][field] = value;
            assert!(decode(&changed).is_err(), "{field}");
        }
        for (field, value) in [
            ("schema", serde_json::json!("graphit-model/v2")),
            ("task", serde_json::json!("rerank")),
            ("unknown", serde_json::json!(1)),
            ("model_role", serde_json::json!("tokenizer")),
        ] {
            let mut changed = embedding_manifest();
            changed[field] = value;
            assert!(decode(&changed).is_err(), "{field}");
        }
        for path in ["../model.gguf", "/model.gguf", "a\\b", "c:model", "./m"] {
            let mut changed = rerank_manifest();
            changed["artifacts"][0]["path"] = serde_json::json!(path);
            assert!(decode(&changed).is_err(), "{path}");
        }
        let mut short = rerank_manifest();
        short["artifacts"][0]["digest"] = serde_json::json!(vec![1u8; 31]);
        assert!(decode(&short).is_err());
        let tight = ManifestLimits {
            max_manifest_bytes: 10,
            ..ManifestLimits::default()
        };
        let bytes = serde_json::to_vec(&rerank_manifest()).unwrap();
        assert_eq!(Manifest::decode(&bytes, &tight).unwrap_err(), Error::Limit);
    }
}
