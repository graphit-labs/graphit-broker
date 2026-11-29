//! The `services.embeddings` configuration and the provider settings shared with rerank.
use super::*;
use broker_control::EmbeddingCacheLimits;
use broker_models::{
    Device, EmbeddingBackend, GoogleFamily, HttpClient, HttpOptions, LocalModel, LocalOptions,
    Manifest, ManifestLimits, RemoteEmbeddings, Task,
};
use broker_presence::EmbeddingsHttpConfig;
use serde::Serialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Services {
    embeddings: Option<Embeddings>,
    rerank: Option<super::rerank_config::Rerank>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Embeddings {
    #[serde(default = "super::enabled")]
    enabled: bool,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    dimensions: usize,
    #[serde(default)]
    max_batch: usize,
    #[serde(default)]
    max_input_bytes: usize,
    request_timeout: Option<Budget>,
    required_scopes: Option<Vec<String>>,
    request_body_bytes: Option<NonZeroUsize>,
    response_body_bytes: Option<NonZeroUsize>,
    identity_json_bytes: Option<NonZeroUsize>,
    grants_json_bytes: Option<NonZeroUsize>,
    vector_json_bytes: Option<NonZeroUsize>,
    metadata_bytes: Option<NonZeroUsize>,
    upstream: Option<Upstream>,
}
/// One upstream model provider, shared by embeddings and rerank.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upstream {
    pub(super) protocol: String,
    #[serde(default)]
    pub(super) model: String,
    pub(super) model_revision: Option<String>,
    pub(super) recipe: Option<String>,
    /// Rerank only: the upstream service revision and its document limit.
    pub(super) service_revision: Option<String>,
    pub(super) max_documents: Option<NonZeroUsize>,
    pub(super) url: Option<String>,
    pub(super) api_key: Option<Secret>,
    pub(super) api_key_header: Option<String>,
    pub(super) api_key_scheme: Option<String>,
    #[serde(default)]
    pub(super) send_dimensions: bool,
    pub(super) transport: Option<Transport>,
    pub(super) directory: Option<PathBuf>,
    pub(super) manifest_file: Option<PathBuf>,
    pub(super) max_artifact_bytes: Option<NonZeroU64>,
    pub(super) threads: Option<NonZeroU32>,
    pub(super) queue_capacity: Option<NonZeroUsize>,
    pub(super) idle_timeout_seconds: Option<NonZeroU64>,
    pub(super) device: Option<String>,
    #[serde(default)]
    pub(super) device_id: i32,
    pub(super) manifest_limits: Option<ManifestLimits>,
}
impl Upstream {
    /// The provider API-key header: `x-goog-api-key` for Google, otherwise a bearer
    /// `Authorization` header, both overridable.
    pub(super) fn api_key_headers(&self) -> Result<axum::http::HeaderMap, ServerError> {
        let mut result = axum::http::HeaderMap::new();
        let Some(key) = self.api_key.as_ref().filter(|k| !k.0.is_empty()) else {
            return Ok(result);
        };
        let is_google = google(&self.protocol);
        let name = self
            .api_key_header
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(if is_google {
                "x-goog-api-key"
            } else {
                "Authorization"
            });
        let name = axum::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ServerError::Configuration)?;
        if matches!(
            name.as_str(),
            "host"
                | "content-type"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "trailer"
                | "upgrade"
        ) {
            return Err(ServerError::Configuration);
        }
        let scheme = self
            .api_key_scheme
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(if is_google { "" } else { "Bearer" })
            .trim();
        let value = Zeroizing::new(if scheme.is_empty() {
            key.0.to_string()
        } else {
            format!("{scheme} {}", key.0.as_str())
        });
        let mut value =
            axum::http::HeaderValue::from_str(&value).map_err(|_| ServerError::Configuration)?;
        value.set_sensitive(true);
        result.insert(name, value);
        Ok(result)
    }
    /// A local model takes no remote settings; a remote one no local settings.
    pub(super) fn check_kind(&self, local: bool) -> Result<(), ServerError> {
        let remote_set = self.url.is_some()
            || self.api_key.is_some()
            || self.api_key_header.is_some()
            || self.api_key_scheme.is_some()
            || self.send_dimensions
            || self.transport.is_some()
            || self.model_revision.is_some();
        let local_set = self.directory.is_some()
            || self.manifest_file.is_some()
            || self.max_artifact_bytes.is_some()
            || self.threads.is_some()
            || self.queue_capacity.is_some()
            || self.idle_timeout_seconds.is_some()
            || self.device.is_some()
            || self.device_id != 0
            || self.manifest_limits.is_some();
        if (local && remote_set) || (!local && local_set) {
            return Err(ServerError::Configuration);
        }
        Ok(())
    }
}
/// The HTTP client settings of one remote provider. Unset values take the defaults of
/// [`HttpOptions`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Transport {
    pub(super) request_body_bytes: Option<NonZeroUsize>,
    pub(super) response_body_bytes: Option<NonZeroUsize>,
    url_bytes: Option<NonZeroUsize>,
    header_bytes: Option<NonZeroUsize>,
    header_count: Option<NonZeroUsize>,
    max_in_flight: Option<NonZeroUsize>,
    max_idle_per_host: Option<NonZeroUsize>,
    idle_timeout: Option<Budget>,
    max_certificates: Option<NonZeroUsize>,
    max_certificate_bytes: Option<NonZeroUsize>,
    #[serde(default)]
    allow_loopback_http: bool,
    ca_file: Option<PathBuf>,
}
#[derive(Clone, Serialize)]
pub(super) struct ServicesView {
    #[serde(skip_serializing_if = "Option::is_none")]
    embeddings: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rerank: Option<serde_json::Value>,
}
pub(crate) struct PreparedEmbeddings {
    pub http: EmbeddingsHttpConfig,
    pub backend: Arc<EmbeddingBackend>,
    pub(super) view: serde_json::Value,
}
pub(super) fn required<T>(value: Option<T>) -> Result<T, ServerError> {
    value.ok_or(ServerError::Configuration)
}
pub(super) fn nz(value: usize) -> Result<NonZeroUsize, ServerError> {
    let value = NonZeroUsize::new(value).ok_or(ServerError::Configuration)?;
    presence_sql_cap(value)?;
    Ok(value)
}
fn safe_model(model: &str) -> bool {
    !model.is_empty()
        && model != "."
        && model != ".."
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
pub(super) fn google(protocol: &str) -> bool {
    matches!(
        protocol,
        "google" | "google-embed-content-v1beta" | "gemini" | "gemini-embed-content-v1beta"
    )
}
/// The single and batch endpoints, the `models/<name>` resource and the family of a
/// Google model under `endpoint`.
pub(super) fn google_endpoints(
    endpoint: &str,
    model: &str,
) -> Result<(String, String, String, GoogleFamily), ServerError> {
    let model = model.strip_prefix("models/").unwrap_or(model);
    if !safe_model(model) {
        return Err(ServerError::Configuration);
    }
    let resource = format!("models/{model}");
    let mut batch = Url::parse(endpoint).map_err(|_| ServerError::Configuration)?;
    if !batch.path().ends_with(":batchEmbedContents") {
        let path = format!(
            "{}/{resource}:batchEmbedContents",
            batch.path().trim_end_matches('/')
        );
        batch.set_path(&path);
    }
    let mut single = batch.clone();
    let path = single
        .path()
        .strip_suffix(":batchEmbedContents")
        .ok_or(ServerError::Configuration)?;
    single.set_path(&format!("{path}:embedContent"));
    Ok((
        single.into(),
        batch.into(),
        resource,
        GoogleFamily::of(model),
    ))
}

/// A remote embedding provider from `upstream`, sending up to `max_batch` texts per request.
/// One call embeds at most `max_texts` texts of `max_input_bytes` before protocol prefixes.
pub(super) fn remote_embeddings(
    upstream: Upstream,
    base: &Path,
    dimensions: usize,
    max_batch: usize,
    max_texts: usize,
    max_input_bytes: usize,
) -> Result<RemoteEmbeddings, ServerError> {
    let headers = upstream.api_key_headers()?;
    let endpoint = required(upstream.url)?;
    let client = required(upstream.transport)?.client(base, &endpoint, &headers)?;
    let (endpoint, batch_endpoint, model, family) = if google(&upstream.protocol) {
        let (one, batch, model, family) = google_endpoints(&endpoint, &upstream.model)?;
        (one, Some(batch), model, Some(family))
    } else {
        (endpoint, None, upstream.model, None)
    };
    let prefix = family.map_or(0, GoogleFamily::max_input_prefix_bytes);
    Ok(RemoteEmbeddings {
        client,
        protocol: upstream.protocol,
        endpoint,
        batch_endpoint,
        model,
        dimensions,
        request_dimensions: upstream.send_dimensions.then_some(dimensions),
        google_family: family,
        headers,
        max_batch,
        max_input_bytes: max_input_bytes
            .checked_add(
                max_texts
                    .checked_mul(prefix)
                    .ok_or(ServerError::Configuration)?,
            )
            .ok_or(ServerError::Configuration)?,
    })
}

/// A verified local model bundle and its administrative description.
pub(super) struct Local {
    pub(super) model: Arc<LocalModel>,
    pub(super) manifest: Manifest,
    /// The canonical manifest JSON, the identity of the model.
    pub(super) identity: Vec<u8>,
    pub(super) recipe: String,
    pub(super) view: serde_json::Value,
}
/// Reads the bundle manifest of `upstream`, which must describe `model` for the given task.
pub(super) fn local_model(
    upstream: Upstream,
    base: &Path,
    embedding: bool,
) -> Result<Local, ServerError> {
    let bundle = resolve(base, required(upstream.directory)?)?
        .canonicalize()
        .map_err(|_| ServerError::ConfigurationIo)?;
    let manifest_path = resolve(base, required(upstream.manifest_file)?)?;
    let limits = upstream.manifest_limits.unwrap_or_default();
    let bytes = read_bounded(
        &manifest_path,
        limits.max_manifest_bytes,
        ServerError::ConfigurationIo,
    )?;
    let manifest = Manifest::decode(&bytes, &limits).map_err(|_| ServerError::Configuration)?;
    if manifest.id != upstream.model || embedding != matches!(manifest.task, Task::Embedding { .. })
    {
        return Err(ServerError::Configuration);
    }
    let maximum_bytes = required(upstream.max_artifact_bytes)?.get();
    let device_name = upstream.device.as_deref().unwrap_or("cpu");
    let device = match device_name {
        "cpu" => Device::Cpu,
        "cuda" => Device::Cuda,
        "metal" => Device::Metal,
        "auto" => Device::Auto,
        _ => return Err(ServerError::Configuration),
    };
    let device_id = u32::try_from(upstream.device_id).map_err(|_| ServerError::Configuration)?;
    let threads = match upstream.threads {
        Some(threads) => threads,
        None => std::thread::available_parallelism()
            .ok()
            .and_then(|n| NonZeroU32::new(u32::try_from(n.get().div_ceil(2)).ok()?))
            .ok_or(ServerError::Configuration)?,
    };
    let queue = upstream
        .queue_capacity
        .unwrap_or(NonZeroUsize::new(8).expect("nonzero"));
    let idle_timeout = local_idle_timeout(upstream.idle_timeout_seconds)?;
    let model = LocalModel::new(LocalOptions {
        name: manifest.id.clone(),
        bundle: bundle.clone(),
        file: manifest.path.clone(),
        sha256: manifest.sha256,
        minimum_bytes: manifest.minimum_bytes,
        maximum_bytes,
        max_tokens: manifest.max_tokens,
        task: manifest.task,
        threads,
        device,
        device_id,
        queue,
        idle_timeout,
    })
    .map_err(|_| ServerError::Configuration)?;
    let identity = local_identity(&bytes)?;
    let recipe = local_recipe(&bytes, upstream.recipe)?;
    let view = serde_json::json!({
        "protocol": upstream.protocol, "model": manifest.id, "directory": bundle,
        "manifest_file": manifest_path, "max_artifact_bytes": maximum_bytes,
        "threads": threads, "queue_capacity": queue,
        "idle_timeout_seconds": idle_timeout.as_secs(), "device": device_name,
        "device_id": device_id, "manifest_limits": limits,
    });
    Ok(Local {
        model,
        manifest,
        identity,
        recipe,
        view,
    })
}
pub(super) fn local_idle_timeout(value: Option<NonZeroU64>) -> Result<Duration, ServerError> {
    let timeout = Duration::from_secs(value.map_or(300, NonZeroU64::get));
    Instant::now()
        .checked_add(timeout)
        .ok_or(ServerError::Configuration)?;
    Ok(timeout)
}
pub(super) fn local_identity(manifest: &[u8]) -> Result<Vec<u8>, ServerError> {
    let manifest: serde_json::Value =
        serde_json::from_slice(manifest).map_err(|_| ServerError::Configuration)?;
    serde_json::to_vec(&manifest).map_err(|_| ServerError::Configuration)
}
/// A named recipe is a deployment contract, not an execution-device choice.
/// Otherwise derive it from the verified manifest, including weights/precision
/// and the actual query/document recipe, without operational settings.
pub(super) fn local_recipe(
    manifest: &[u8],
    declared: Option<String>,
) -> Result<String, ServerError> {
    use sha2::{Digest, Sha256};
    if let Some(recipe) = declared {
        return declared_metadata(recipe);
    }
    let digest = Sha256::digest(local_identity(manifest)?);
    Ok(format!("gguf-manifest-v1:{}", hex(&digest)))
}
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
/// The view of a remote upstream: everything but the API key, which is only marked.
pub(super) fn remote_view(
    upstream: &Upstream,
    base: &Path,
) -> Result<serde_json::Value, ServerError> {
    let mut view = serde_json::json!({
        "protocol": upstream.protocol, "model": upstream.model,
        "api_key": upstream.api_key.as_ref().map(admin_config_view::secret_marker).unwrap_or(""),
        "send_dimensions": upstream.send_dimensions,
    });
    for (key, value) in [
        ("url", upstream.url.as_deref()),
        ("api_key_header", upstream.api_key_header.as_deref()),
        ("api_key_scheme", upstream.api_key_scheme.as_deref()),
    ] {
        if let Some(value) = value {
            view[key] = serde_json::json!(value);
        }
    }
    if let Some(transport) = &upstream.transport {
        view["transport"] = transport.view(base)?;
    }
    Ok(view)
}
impl ServicesView {
    pub(super) fn combined(
        embeddings: Option<&PreparedEmbeddings>,
        rerank: Option<&super::rerank_config::PreparedRerank>,
    ) -> Option<Self> {
        if embeddings.is_none() && rerank.is_none() {
            return None;
        }
        Some(Self {
            embeddings: embeddings.map(|e| e.view.clone()),
            rerank: rerank.map(|r| r.view.clone()),
        })
    }
}
impl Services {
    pub(super) fn prepare_all(
        self,
        base: &Path,
        audience: &str,
    ) -> Result<
        (
            Option<PreparedEmbeddings>,
            Option<super::rerank_config::PreparedRerank>,
        ),
        ServerError,
    > {
        let embeddings = match self.embeddings.filter(|c| c.enabled) {
            Some(c) => Some(c.prepare(base, audience)?),
            None => None,
        };
        let rerank = match self.rerank.filter(|c| c.enabled) {
            Some(c) => Some(c.prepare(base, audience)?),
            None => None,
        };
        Ok((embeddings, rerank))
    }
}
impl Embeddings {
    fn prepare(self, base: &Path, audience: &str) -> Result<PreparedEmbeddings, ServerError> {
        let scopes = required(self.required_scopes)?;
        presence_scopes(&scopes, true)?;
        let max_batch = nz(if self.max_batch == 0 {
            256
        } else {
            self.max_batch
        })?;
        let max_input = nz(if self.max_input_bytes == 0 {
            1024 * 1024
        } else {
            self.max_input_bytes
        })?;
        let request_timeout = self
            .request_timeout
            .map(|v| v.0)
            .unwrap_or(Duration::from_secs(45));
        let request = required(self.request_body_bytes)?;
        let response = required(self.response_body_bytes)?;
        let identity = required(self.identity_json_bytes)?;
        let grants = required(self.grants_json_bytes)?;
        let vector = required(self.vector_json_bytes)?;
        let metadata = required(self.metadata_bytes)?;
        for cap in [request, response, identity, grants, vector, metadata] {
            presence_sql_cap(cap)?;
        }
        let mut upstream = required(self.upstream)?;
        upstream.protocol = upstream.protocol.trim().to_ascii_lowercase();
        let local = upstream.protocol == "gguf-embeddinggemma2";
        upstream.check_kind(local)?;
        let (backend, revision, model_revision, recipe, view) = if local {
            declared_metadata(upstream.model.clone())?;
            let Local {
                model,
                manifest,
                identity,
                recipe,
                view,
            } = local_model(upstream, base, true)?;
            if self.dimensions != 0 && Some(self.dimensions) != model.dimensions() {
                return Err(ServerError::Configuration);
            }
            let backend = EmbeddingBackend::local(model, &identity)
                .map_err(|_| ServerError::Configuration)?;
            let prefix = match self.revision.trim() {
                "" => manifest.id.as_str(),
                revision => revision,
            };
            let digest = backend.local_identity().ok_or(ServerError::Configuration)?;
            let revision = format!("{prefix}@sha256:{digest}");
            (backend, revision, manifest.revision, recipe, view)
        } else {
            if self.revision.trim().is_empty()
                || upstream.service_revision.is_some()
                || upstream.max_documents.is_some()
            {
                return Err(ServerError::Configuration);
            }
            let view = remote_view(&upstream, base)?;
            let model_revision = declared_metadata(required(upstream.model_revision.take())?)?;
            let recipe = declared_metadata(required(upstream.recipe.take())?)?;
            let dimensions = nz(self.dimensions)?;
            let remote = remote_embeddings(
                upstream,
                base,
                dimensions.get(),
                max_batch.get(),
                max_batch.get(),
                max_input.get(),
            )?;
            let backend =
                EmbeddingBackend::remote(remote).map_err(|_| ServerError::Configuration)?;
            (backend, self.revision, model_revision, recipe, view)
        };
        let dimensions = nz(backend.dimensions())?;
        let model = declared_metadata(backend.model().to_owned())?;
        let http = EmbeddingsHttpConfig {
            revision: revision.clone(),
            model: model.clone(),
            model_revision: model_revision.clone(),
            recipe: recipe.clone(),
            dimensions,
            max_batch,
            max_input_bytes: max_input,
            request_body_bytes: request,
            response_body_bytes: response,
            request_timeout,
            local_audience: audience.to_owned(),
            required_scopes: scopes.clone(),
            cache_limits: EmbeddingCacheLimits {
                dimensions,
                max_entries: max_batch,
                vector_json_bytes: vector,
                metadata_bytes: metadata,
            },
        };
        let view = serde_json::json!({
            "enabled": true, "revision": revision, "model": model,
            "model_revision": model_revision, "recipe": recipe, "dimensions": dimensions,
            "max_batch": max_batch, "max_input_bytes": max_input,
            "request_timeout": admin_config_view::Time(request_timeout),
            "required_scopes": scopes, "request_body_bytes": request,
            "response_body_bytes": response, "identity_json_bytes": identity,
            "grants_json_bytes": grants, "vector_json_bytes": vector,
            "metadata_bytes": metadata, "upstream": view,
        });
        Ok(PreparedEmbeddings {
            http,
            backend: Arc::new(backend),
            view,
        })
    }
}

impl Transport {
    /// The HTTP client of one provider, trusting the optional CA file.
    pub(super) fn client(
        &self,
        base: &Path,
        endpoint: &str,
        headers: &axum::http::HeaderMap,
    ) -> Result<HttpClient, ServerError> {
        let header_bytes: usize = headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum();
        if self.url_bytes.is_some_and(|max| endpoint.len() > max.get())
            || self
                .header_bytes
                .is_some_and(|max| header_bytes > max.get())
            || self
                .header_count
                .is_some_and(|max| headers.len() > max.get())
        {
            return Err(ServerError::Configuration);
        }
        let defaults = HttpOptions::default();
        let ca_pem = match &self.ca_file {
            Some(path) => {
                let limit = self
                    .max_certificate_bytes
                    .map_or(1024 * 1024, NonZeroUsize::get);
                let bytes = read_bounded(
                    &resolve(base, path.clone())?,
                    limit,
                    ServerError::Certificate,
                )?;
                let count = CertificateDer::pem_slice_iter(&bytes)
                    .map(|cert| cert.map_err(|_| ServerError::Certificate))
                    .collect::<Result<Vec<_>, _>>()?
                    .len();
                if count == 0 || self.max_certificates.is_some_and(|max| count > max.get()) {
                    return Err(ServerError::Certificate);
                }
                Some(bytes.to_vec())
            }
            None => None,
        };
        let client = HttpClient::new(HttpOptions {
            request_body_bytes: self
                .request_body_bytes
                .map_or(defaults.request_body_bytes, NonZeroUsize::get),
            response_body_bytes: self
                .response_body_bytes
                .map_or(defaults.response_body_bytes, NonZeroUsize::get),
            max_in_flight: self
                .max_in_flight
                .map_or(defaults.max_in_flight, NonZeroUsize::get),
            max_idle_per_host: self
                .max_idle_per_host
                .map_or(defaults.max_idle_per_host, NonZeroUsize::get),
            idle_timeout: self
                .idle_timeout
                .as_ref()
                .map_or(defaults.idle_timeout, |t| t.0),
            allow_loopback_http: self.allow_loopback_http,
            ca_pem,
        })
        .map_err(|_| ServerError::Configuration)?;
        client
            .check_endpoint(endpoint)
            .map_err(|_| ServerError::Configuration)?;
        Ok(client)
    }
    fn view(&self, base: &Path) -> Result<serde_json::Value, ServerError> {
        let mut view = serde_json::json!({
            "request_body_bytes": self.request_body_bytes,
            "response_body_bytes": self.response_body_bytes,
            "url_bytes": self.url_bytes, "header_bytes": self.header_bytes,
            "header_count": self.header_count, "max_in_flight": self.max_in_flight,
            "max_idle_per_host": self.max_idle_per_host,
            "idle_timeout": self.idle_timeout.as_ref().map(|t| admin_config_view::Time(t.0)),
            "max_certificates": self.max_certificates,
            "max_certificate_bytes": self.max_certificate_bytes,
            "allow_loopback_http": self.allow_loopback_http,
        });
        if let Some(path) = &self.ca_file {
            view["ca_file"] = serde_json::json!(resolve(base, path.clone())?);
        }
        Ok(view)
    }
}

/// Public provenance is declared exactly; normalization must not invent a revision.
pub(super) fn declared_metadata(value: String) -> Result<String, ServerError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(ServerError::Configuration);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_recipe_tracks_verified_manifest_and_explicit_semantics() {
        let manifest = br#"{"model":"fixture","weights":"sha256:a","recipe":{"precision":"F16","dimensions":768,"query":"query:","document":"document:"}}"#;
        let semantic = local_recipe(manifest, None).unwrap();
        let pretty = serde_json::to_vec_pretty(
            &serde_json::from_slice::<serde_json::Value>(manifest).unwrap(),
        )
        .unwrap();
        assert_eq!(
            local_identity(manifest).unwrap(),
            local_identity(&pretty).unwrap()
        );
        assert_eq!(semantic, local_recipe(&pretty, None).unwrap());
        let mut changed: serde_json::Value = serde_json::from_slice(manifest).unwrap();
        for field in ["precision", "query", "document", "dimensions"] {
            let previous = changed["recipe"][field].clone();
            changed["recipe"][field] = serde_json::json!("changed");
            assert_ne!(
                semantic,
                local_recipe(&serde_json::to_vec(&changed).unwrap(), None).unwrap()
            );
            changed["recipe"][field] = previous;
        }
        changed["weights"] = serde_json::json!("sha256:b");
        assert_ne!(
            semantic,
            local_recipe(&serde_json::to_vec(&changed).unwrap(), None).unwrap()
        );
        assert_eq!(
            local_recipe(manifest, Some("deployment-retrieval-v1".into())).unwrap(),
            "deployment-retrieval-v1"
        );
        for invalid in ["", " padded ", "line\nbreak"] {
            assert!(local_recipe(manifest, Some(invalid.into())).is_err());
        }
    }
    fn remote() -> serde_json::Value {
        serde_json::json!({"embeddings":{
            "enabled":true,"revision":"space-v1","dimensions":2,"required_scopes":[],
            "request_body_bytes":4096,"response_body_bytes":16384,"identity_json_bytes":8192,
            "grants_json_bytes":16384,"vector_json_bytes":256,"metadata_bytes":4096,
            "upstream":{"protocol":" OpenAI-compatible ","model":"fixture","model_revision":"fixture-model-r1","recipe":"retrieval-v1","url":"http://127.0.0.1:19091/embeddings",
                "api_key":"synthetic-private-config-key","transport":{
                    "request_body_bytes":65536,"response_body_bytes":65536,"url_bytes":2048,
                    "header_bytes":4096,"header_count":32,"max_in_flight":2,"max_idle_per_host":2,
                    "idle_timeout":"30s","max_certificates":8,"max_certificate_bytes":65536,"allow_loopback_http":true}}
        }})
    }
    fn parse(value: serde_json::Value) -> Result<Option<PreparedEmbeddings>, ServerError> {
        let config: Services =
            serde_json::from_value(value).map_err(|_| ServerError::Configuration)?;
        config
            .prepare_all(Path::new("."), "native-api")
            .map(|(embeddings, _)| embeddings)
    }
    #[test]
    fn local_idle_policy_is_positive_and_defaults_to_five_minutes() {
        assert_eq!(local_idle_timeout(None).unwrap(), Duration::from_secs(300));
        assert_eq!(
            local_idle_timeout(NonZeroU64::new(1)).unwrap(),
            Duration::from_secs(1)
        );
        assert!(
            serde_json::from_value::<Upstream>(
                serde_json::json!({"protocol":"gguf-embeddinggemma2","idle_timeout_seconds":0})
            )
            .is_err()
        );
    }
    #[test]
    fn captured_embeddings_defaults_redaction_and_strict_boundaries() {
        let prepared = parse(remote()).unwrap().unwrap();
        assert_eq!(prepared.http.max_batch.get(), 256);
        assert_eq!(prepared.http.max_input_bytes.get(), 1024 * 1024);
        assert_eq!(prepared.http.request_timeout, Duration::from_secs(45));
        assert_eq!(prepared.http.local_audience, "native-api");
        let view = serde_json::to_string(&prepared.view).unwrap();
        assert!(!view.contains("synthetic-private-config-key"));
        assert!(view.contains("[configured-secret]"));
        assert!(view.contains("request_body_bytes"));
        assert!(view.contains("allow_loopback_http"));
        let example = include_str!("../tests/fixtures/embeddings.yaml");
        let example: serde_json::Value = serde_saphyr::from_str(example).unwrap();
        let documented = parse(example["services"].clone()).unwrap().unwrap();
        assert_eq!(documented.http.dimensions.get(), 1536);
        assert_eq!(documented.http.revision, "embedding-space-v1");
        let mut padded = remote();
        padded["embeddings"]["revision"] = serde_json::json!(" space-v1 ");
        let padded = parse(padded).unwrap().unwrap();
        assert_eq!(padded.http.revision, " space-v1 ");
        for change in 0..6 {
            let mut value = remote();
            match change {
                0 => value["embeddings"]["route"] = serde_json::json!("not-supported"),
                1 => value["embeddings"]["upstream"]["timeout"] = serde_json::json!("45s"),
                2 => value["embeddings"]["upstream"]["device"] = serde_json::json!("cpu"),
                3 => value["embeddings"]["max_batch"] = serde_json::json!(usize::MAX),
                4 => {
                    value["embeddings"]["upstream"]["api_key_header"] =
                        serde_json::json!("Content-Length")
                }
                _ => {
                    value["embeddings"]["upstream"]["url"] =
                        serde_json::json!("http://example.test/e")
                }
            }
            assert!(
                matches!(parse(value), Err(ServerError::Configuration)),
                "{change}"
            );
        }
    }
    #[test]
    fn disabled_embeddings_and_gguf_require_explicit_artifacts() {
        assert!(
            parse(serde_json::json!({"embeddings":{"enabled":false}}))
                .unwrap()
                .is_none()
        );
        let mut gguf = remote();
        gguf["embeddings"]["upstream"] =
            serde_json::json!({"protocol":"gguf-embeddinggemma2","directory":"relative/model"});
        assert!(parse(gguf).is_err());
        let (single, batch, model, family) =
            google_endpoints("https://example.test/v1beta", "gemini-embedding-2-preview").unwrap();
        assert_eq!(
            single,
            "https://example.test/v1beta/models/gemini-embedding-2-preview:embedContent"
        );
        assert_eq!(
            batch,
            "https://example.test/v1beta/models/gemini-embedding-2-preview:batchEmbedContents"
        );
        assert_eq!(model, "models/gemini-embedding-2-preview");
        assert_eq!(family, GoogleFamily::Gemini2);
        assert!(google_endpoints("https://example.test/v1beta", "../escape").is_err());
    }
    #[test]
    fn remote_model_provenance_is_required_and_cannot_be_normalized_or_invented() {
        for field in ["model_revision", "recipe"] {
            for value in [
                serde_json::Value::Null,
                serde_json::json!(""),
                serde_json::json!(" padded "),
                serde_json::json!("invalid\nvalue"),
            ] {
                let mut document = remote();
                document["embeddings"]["upstream"][field] = value;
                assert!(matches!(parse(document), Err(ServerError::Configuration)));
            }
        }
        let prepared = parse(remote()).unwrap().unwrap();
        assert_ne!(prepared.http.revision, prepared.http.model_revision);
        assert!(!prepared.http.model.is_empty());
        assert!(!prepared.http.recipe.is_empty());
    }
}
