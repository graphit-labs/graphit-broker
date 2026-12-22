use crate::config::PreparedPresenceAuthentication;
use crate::{PreparedConfig, ServerError};
use axum::{Json, Router, http::StatusCode, routing::get};
use broker_control::{Control, LocalLogin, LocalPasswordEngine};
use broker_presence::{
    AdminHttp, AdminHttpConfig, AdminLocalLoginHttpConfig, AdminUpstreamLoginHttpConfig,
    DocumentHttpConfig, HttpConfig, HubCatalogHttpConfig, OidcHttp, OidcUpstreamLoginHttpConfig,
    PresenceHttp, RealtimeHub, StorageCredentialsHttpConfig, StorageHttp, UpstreamLoginHttpConfig,
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tokio_io_timeout::TimeoutStream;
use tower_http::timeout::{RequestBodyTimeoutLayer, ResponseBodyTimeoutLayer};

/// A database that failed to open is a startup deadline or a named database failure.
fn open_error(error: broker_control::Error) -> ServerError {
    match error.code {
        "deadline" => ServerError::Startup,
        code => ServerError::Database(code),
    }
}

async fn close_local(
    local: Option<&Arc<LocalLogin>>,
    passwords: Option<&Arc<LocalPasswordEngine>>,
) {
    if let Some(local) = local {
        local.close().await;
    } else if let Some(passwords) = passwords {
        passwords.close().await;
    }
}
async fn close_partial(
    control: &Control,
    local: Option<&Arc<LocalLogin>>,
    passwords: Option<&Arc<LocalPasswordEngine>>,
) {
    close_local(local, passwords).await;
    let _ = control.close().await;
}

/// How long `/readyz` waits for the database before answering 503.
const READY_PROBE: Duration = Duration::from_secs(2);

/// A probe's answer: a status word, never cached.
fn probe(status: StatusCode, word: &'static str) -> impl axum::response::IntoResponse {
    (
        status,
        [("cache-control", "no-store")],
        Json(serde_json::json!({ "status": word })),
    )
}

/// Closes the realtime hub; past `end` it still waits for its sockets before SQL closes.
async fn shutdown_realtime(hub: Option<Arc<RealtimeHub>>, end: Instant) -> Result<(), ServerError> {
    let Some(hub) = hub else {
        return Ok(());
    };
    let close = hub.close();
    tokio::pin!(close);
    match tokio::time::timeout_at(end.into(), &mut close).await {
        Ok(()) => Ok(()),
        Err(_) => {
            close.await;
            Err(ServerError::Shutdown)
        }
    }
}
async fn close_partial_presence(
    control: &Control,
    runtime: Option<Arc<RealtimeHub>>,
    timeout: Duration,
    local: Option<&Arc<LocalLogin>>,
    passwords: Option<&Arc<LocalPasswordEngine>>,
) {
    if let Some(end) = Instant::now().checked_add(timeout) {
        let _ = shutdown_realtime(runtime, end).await;
    }
    close_partial(control, local, passwords).await;
}

/// Initialize the first LOCAL administrator through the deployment's SQL owner.
/// The caller supplies protected standard input; no HTTP or session is started.
pub async fn bootstrap_local_administrator(
    config: PreparedConfig,
    password: &str,
) -> Result<(), ServerError> {
    config.shutdown_models().await?;
    if config.local_login.is_none()
        || config.local_password.is_none()
        || config
            .administration
            .as_ref()
            .is_none_or(|admin| admin.cookie.is_none())
    {
        return Err(ServerError::AdministratorConfiguration);
    }
    broker_control::validate_initial_administrator_password(password)
        .map_err(|_| ServerError::AdministratorInput)?;
    let startup = Instant::now()
        .checked_add(config.startup_timeout)
        .ok_or(ServerError::Configuration)?;
    let passwords = config
        .local_password
        .ok_or(ServerError::AdministratorConfiguration)?
        .start(startup)
        .await
        .map_err(|error| match error.code {
            "deadline" => ServerError::Startup,
            _ => ServerError::Configuration,
        })?;
    let hash = match passwords.hash(password, startup).await {
        Ok(hash) => hash,
        Err(error) => {
            passwords.close().await;
            return Err(match error.code {
                "deadline" => ServerError::Startup,
                "invalid_password" => ServerError::AdministratorInput,
                _ => ServerError::Administrator,
            });
        }
    };
    let control = match Control::open(config.database, config.digester).await {
        Ok(control) => control,
        Err(error) => {
            passwords.close().await;
            return Err(open_error(error));
        }
    };
    let result = control
        .bootstrap_local_administrator(&hash)
        .await
        .map_err(|error| match error.code {
            "already_initialized" => ServerError::AdministratorExists,
            "deadline" => ServerError::Startup,
            "outcome_uncertain" => ServerError::AdministratorOutcomeUncertain,
            _ => ServerError::Administrator,
        });
    passwords.close().await;
    let closed = control.close().await;
    match (result, closed) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(_)) => Err(ServerError::AdministratorShutdown),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Serve the configured SQL/HTTP stack until an owned shutdown signal.
/// The signal future is also used by embedders; the binary supplies SIGINT/SIGTERM.
pub async fn serve(
    config: PreparedConfig,
    shutdown: impl Future<Output = Result<(), ServerError>>,
) -> Result<(), ServerError> {
    let embeddings = config.embeddings.as_ref().map(|e| e.backend.clone());
    let rerank = config.rerank.as_ref().map(|r| r.backend.clone());
    let timeout = config.server.shutdown_timeout();
    let result = serve_inner(config, shutdown).await;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(ServerError::Configuration)?;
    crate::config::shutdown_models(embeddings.as_deref(), rerank.as_deref(), deadline).await?;
    result
}
async fn serve_inner(
    config: PreparedConfig,
    shutdown: impl Future<Output = Result<(), ServerError>>,
) -> Result<(), ServerError> {
    let PreparedConfig {
        server,
        database,
        digester,
        verifier,
        upstream,
        jwks,
        credentials,
        storage,
        default_route,
        grant_routes,
        audience,
        startup_timeout,
        oidc,
        administration,
        upstream_cookie_secure,
        local_login,
        local_password,
        service_credential_max_ttl,
        project_access,
        presence,
        embeddings,
        rerank,
        configuration_yaml,
        instruction_overrides_file,
        required_artifacts_file,
        usage_settings_file,
        indexing,
    } = config;
    let public_url = server.public_url().to_owned();
    // Job tokens carry every scope the routes they reach require.
    let token_scopes: Vec<String> = storage
        .required_scopes()
        .into_iter()
        .chain(
            embeddings
                .iter()
                .flat_map(|e| e.http.required_scopes.clone()),
        )
        .chain(rerank.iter().flat_map(|r| r.http.required_scopes.clone()))
        .collect();
    let embeddings_backend = embeddings.as_ref().map(|e| e.backend.clone());
    let embeddings_http = embeddings.as_ref().map(|e| e.http.clone());
    let rerank_backend = rerank.as_ref().map(|r| r.backend.clone());
    let rerank_http = rerank.as_ref().map(|r| r.http.clone());
    let storage_enabled = storage.enabled && credentials.is_some();
    let startup = Instant::now()
        .checked_add(startup_timeout)
        .ok_or(ServerError::Configuration)?;
    // Every started owner uses this startup Original.
    let local_password = match local_password {
        Some(prepared) => match prepared.start(startup).await {
            Ok(owner) => Some(owner),
            Err(_) => {
                if let Some(backend) = embeddings_backend.as_ref() {
                    backend.stop();
                }
                if let Some(backend) = rerank_backend.as_ref() {
                    backend.stop();
                }
                return Err(ServerError::Configuration);
            }
        },
        None => None,
    };
    let local_login = match local_login {
        Some(prepared) => {
            let engine = local_password.as_ref().ok_or(ServerError::Configuration)?;
            match prepared.start(engine.clone()) {
                Ok(local) => Some(local),
                Err(error) => {
                    engine.close().await;
                    if let Some(backend) = embeddings_backend.as_ref() {
                        backend.stop();
                    }
                    if let Some(backend) = rerank_backend.as_ref() {
                        backend.stop();
                    }
                    return Err(error);
                }
            }
        }
        None => None,
    };
    let control = match Control::open(database, digester).await {
        Ok(control) => {
            let control = control
                .with_native(verifier.clone())
                .with_upstream(upstream.clone());
            match &indexing {
                Some(indexing) => control.with_protected_identity(&indexing.bot_username),
                None => control,
            }
        }
        Err(error) => {
            close_local(local_login.as_ref(), local_password.as_ref()).await;
            if let Some(backend) = embeddings_backend.as_ref() {
                backend.stop();
            }
            if let Some(backend) = rerank_backend.as_ref() {
                backend.stop();
            }
            return Err(open_error(error));
        }
    };
    let realtime_hub = match presence.as_ref() {
        Some(config) => {
            match RealtimeHub::new(config.heartbeat_timeout, config.broadcast_capacity) {
                Ok(hub) => Some(hub),
                Err(_) => {
                    close_partial(&control, local_login.as_ref(), local_password.as_ref()).await;
                    if let Some(backend) = embeddings_backend.as_ref() {
                        backend.stop();
                    }
                    if let Some(backend) = rerank_backend.as_ref() {
                        backend.stop();
                    }
                    return Err(ServerError::Configuration);
                }
            }
        }
        None => None,
    };
    let mut oidc = oidc;
    let provider = oidc.as_mut().and_then(|config| config.provider.take());
    let db = control.db().clone();
    let opened = match provider {
        Some(mut provider) => {
            // Device approval needs local sign-in.
            if local_login.is_none() {
                provider.device = None;
            }
            control.with_oidc(provider)
        }
        None => Ok(control),
    };
    let control = match opened {
        Ok(control) => Arc::new(control),
        Err(_) => {
            close_local(local_login.as_ref(), local_password.as_ref()).await;
            if let Some(end) = Instant::now().checked_add(server.shutdown_timeout()) {
                let _ = db.close(end).await;
            }
            if let Some(backend) = embeddings_backend.as_ref() {
                backend.stop();
            }
            if let Some(backend) = rerank_backend.as_ref() {
                backend.stop();
            }
            return Err(ServerError::Configuration);
        }
    };
    let indexing = match indexing {
        Some(prepared) => {
            let started = async {
                let secrets = broker_security::WebhookSecretProtector::new(prepared.pepper)
                    .map_err(|_| ServerError::Configuration)?;
                let config = broker_control::IndexingConfig {
                    bot_username: prepared.bot_username,
                    allowed_hosts: prepared.allowed_hosts,
                    public_url: public_url.clone(),
                    job_timeout: prepared.job_timeout,
                    lease_ttl: prepared.lease_ttl,
                    max_attempts: prepared.max_attempts,
                    base_delay: prepared.base_delay,
                    max_delay: prepared.max_delay,
                    retain_snapshots: prepared.retain_snapshots,
                    retire_grace: prepared.retire_grace,
                    payload_grace: prepared.payload_grace,
                    reconcile_interval: prepared.reconcile_interval,
                    rotation_grace: prepared.rotation_grace,
                    max_queued_jobs: prepared.max_queued_jobs,
                    bad_signatures_per_minute: prepared.bad_signatures_per_minute,
                    webhook_debounce: prepared.debounce,
                    min_scan_interval: prepared.min_scan_interval,
                    delivery_retention: Duration::from_secs(7 * 86400),
                    token_audience: audience.clone(),
                    token_scopes,
                    routes: grant_routes.clone(),
                };
                broker_control::Indexing::start(control.clone(), config, secrets)
                    .await
                    .map_err(|error| ServerError::Database(error.code))
            };
            match started.await {
                Ok(indexing) => Some((
                    Arc::new(indexing),
                    broker_presence::IndexingHttpConfig {
                        audience: audience.clone(),
                        request_timeout: prepared.request_timeout,
                        body_bytes: server.body_bytes(),
                        webhook_body_bytes: prepared.webhook_body_bytes,
                    },
                )),
                Err(error) => {
                    if let Some(backend) = embeddings_backend.as_ref() {
                        backend.stop();
                    }
                    if let Some(backend) = rerank_backend.as_ref() {
                        backend.stop();
                    }
                    close_partial_presence(
                        &control,
                        realtime_hub,
                        server.shutdown_timeout(),
                        local_login.as_ref(),
                        local_password.as_ref(),
                    )
                    .await;
                    return Err(error);
                }
            }
        }
        None => None,
    };
    let coordinator = indexing
        .as_ref()
        .map(|(indexing, _)| tokio::spawn(coordinate(indexing.clone())));
    // The service mesh admits Hub projects, so it needs the catalogue on storage.
    let mesh = credentials
        .as_ref()
        .filter(|_| storage_enabled)
        .map(|service| {
            let reader = Arc::new(broker_storage::HubCatalogReader::new(
                service.clone(),
                server.body_bytes(),
            ));
            let mut routes = vec![default_route.clone()];
            routes.extend(
                grant_routes
                    .names()
                    .filter(|name| *name != default_route)
                    .map(str::to_owned),
            );
            let catalog: Arc<dyn broker_control::MeshCatalog> =
                Arc::new(broker_presence::HubMeshCatalog::new(reader, routes));
            let store = Arc::new(broker_control::Mesh::new(
                control.clone(),
                MESH_REQUEST_TIMEOUT,
            ));
            (store, catalog)
        });
    let mut embedding_cache = None;
    let prepared = (|| {
        let upstream_login = UpstreamLoginHttpConfig {
            input_bytes: server.body_bytes(),
            cookie_secure: upstream_cookie_secure,
            administration: administration
                .as_ref()
                .map(|config| AdminUpstreamLoginHttpConfig {
                    response_json_bytes: config.response_json_bytes,
                    request_timeout: config.request_timeout,
                    cookie: config.cookie,
                }),
            oidc: oidc.as_ref().map(|config| OidcUpstreamLoginHttpConfig {
                request_timeout: config.request_timeout,
            }),
        };
        let oidc = match oidc {
            Some(config) => {
                let mut discovery = config.discovery;
                discovery.storage(storage_enabled);
                if let Some(http) = embeddings_http.as_ref() {
                    discovery.embeddings(http);
                }
                if let Some(http) = rerank_http.as_ref() {
                    discovery.rerank(http);
                }
                discovery.device_authorization_endpoint = local_login
                    .is_some()
                    .then(|| format!("{}/authorize", config.device_verification_uri));
                Some(OidcHttp {
                    request_timeout: config.request_timeout,
                    body_bytes: config.body_bytes,
                    cookie_secure: upstream_cookie_secure,
                    verification_uri: config
                        .device_verification_uri
                        .parse()
                        .map_err(|_| ServerError::Configuration)?,
                    token: config.http,
                    registration: config.registration_http,
                    discovery: discovery.router(),
                    cors: config.cors,
                })
            }
            None => None,
        };
        let administration = match administration {
            Some(config) => Some(AdminHttp {
                instructions: Some(DocumentHttpConfig {
                    file: instruction_overrides_file,
                    timeout: config.request_timeout,
                    audience: audience.clone(),
                }),
                required_artifacts: Some(DocumentHttpConfig {
                    file: required_artifacts_file,
                    timeout: config.request_timeout,
                    audience: audience.clone(),
                }),
                local_login: AdminLocalLoginHttpConfig {
                    body_bytes: server.body_bytes(),
                    response_json_bytes: config.response_json_bytes,
                    request_timeout: config.request_timeout,
                    cookie: config.cookie,
                },
                passwords: local_password.clone().ok_or(ServerError::Configuration)?,
                api: AdminHttpConfig {
                    request_timeout: config.request_timeout,
                    body_bytes: server.body_bytes(),
                    response_json_bytes: config.response_json_bytes,
                    local_audience: config.local_audience,
                    local_scopes: config.local_scopes,
                    cookie: config.cookie,
                    provider_command: config.provider_command,
                    configuration_yaml: configuration_yaml.ok_or(ServerError::Configuration)?,
                    routes: grant_routes,
                    service_credential_audience: audience.clone(),
                    service_credential_max_ttl,
                    platform: broker_presence::AdminPlatform {
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        started_at: Some(std::time::SystemTime::now()),
                        ..Default::default()
                    },
                    indexing: indexing.as_ref().map(|(indexing, _)| indexing.clone()),
                    mesh: mesh
                        .as_ref()
                        .map(|(store, catalog)| broker_presence::AdminMesh {
                            mesh: store.clone(),
                            catalog: catalog.clone(),
                        }),
                },
            }),
            None => None,
        };
        let presence = match presence {
            Some(config) => {
                // Under Broker JWTs, service credentials of the API audience are accepted too:
                // a Graphit Code installation signed in with one publishes its presence.
                let (native, local_audience) = match config.authentication {
                    PreparedPresenceAuthentication::BrokerJwt => (true, Some(audience.clone())),
                    PreparedPresenceAuthentication::LocalOpaque { audience } => {
                        (false, Some(audience))
                    }
                };
                Some(PresenceHttp {
                    native,
                    local_audience,
                    publish: config.publish,
                    realtime: config.realtime,
                    hub: realtime_hub.clone().ok_or(ServerError::Configuration)?,
                })
            }
            None => None,
        };
        let mesh_http = mesh
            .as_ref()
            .map(|(store, catalog)| broker_presence::MeshHttp {
                mesh: store.clone(),
                catalog: catalog.clone(),
                config: broker_presence::MeshHttpConfig {
                    audience: audience.clone(),
                    request_timeout: MESH_REQUEST_TIMEOUT,
                },
            });
        let http = HttpConfig {
            storage: StorageHttp {
                service: credentials,
                credentials: StorageCredentialsHttpConfig {
                    required_scopes: storage.required_scopes(),
                    audience: audience.clone(),
                    default_route: default_route.clone(),
                    body_bytes: server.body_bytes(),
                    request_timeout: storage.request_timeout(),
                    enabled: storage.enabled,
                },
                catalog: HubCatalogHttpConfig {
                    audience: audience.clone(),
                    default_route,
                    query_bytes: storage.head_bytes,
                    request_timeout: storage.request_timeout(),
                },
                object_bytes: server.body_bytes(),
            },
            upstream_login,
            oidc,
            embeddings: match embeddings {
                Some(e) => {
                    let cache = broker_control::EmbeddingCache::new(&control, e.http.cache)
                        .map_err(|_| ServerError::Configuration)?;
                    let cache = Arc::new(cache);
                    embedding_cache = Some(cache.clone());
                    Some((e.http, e.backend, cache))
                }
                None => None,
            },
            rerank: rerank.map(|r| (r.http, r.backend)),
            administration,
            project_access,
            presence,
            local_login: local_login.clone(),
            indexing,
            mesh: mesh_http,
            usage: Some(broker_presence::UsageHttp {
                settings: DocumentHttpConfig {
                    file: usage_settings_file,
                    timeout: storage.request_timeout(),
                    audience,
                },
            }),
        };
        broker_presence::app(control.clone(), http).map_err(|_| ServerError::Configuration)
    })();
    let routes = match prepared {
        Ok(routes) => routes,
        Err(error) => {
            if let Some(coordinator) = &coordinator {
                coordinator.abort();
            }
            if let Some(backend) = embeddings_backend.as_ref() {
                backend.stop();
            }
            if let Some(backend) = rerank_backend.as_ref() {
                backend.stop();
            }
            close_partial_presence(
                &control,
                realtime_hub,
                server.shutdown_timeout(),
                local_login.as_ref(),
                local_password.as_ref(),
            )
            .await;
            return Err(error);
        }
    };
    let mesh_task = mesh.map(|(store, catalog)| tokio::spawn(reconcile_mesh(store, catalog)));
    // Every replica flushes its own last-use times and counters and sweeps the shared cache.
    let cache_task = embedding_cache.clone().map(|cache| {
        tokio::spawn(async move {
            cache.run().await;
        })
    });
    let ready = Arc::new(AtomicBool::new(false));
    let ready_route = ready.clone();
    let ready_control = control.clone();
    let router = Router::new()
        .route(
            "/favicon.svg",
            get(|| async {
                (
                    [
                        ("content-type", "image/svg+xml; charset=utf-8"),
                        ("cache-control", "public, max-age=31536000, immutable"),
                        ("x-content-type-options", "nosniff"),
                    ],
                    include_bytes!("../assets/favicon.svg").as_slice(),
                )
            }),
        )
        // Liveness: the process answers HTTP, also while it drains.
        .route("/healthz", get(|| async { probe(StatusCode::OK, "ok") }))
        // Readiness: accepting work and the database answers within the probe budget.
        .route(
            "/readyz",
            get(move || {
                let ready = ready_route.clone();
                let control = ready_control.clone();
                async move {
                    if !ready.load(Ordering::Acquire) {
                        return probe(StatusCode::SERVICE_UNAVAILABLE, "draining");
                    }
                    match control.db().ping(Instant::now() + READY_PROBE).await {
                        Ok(()) => probe(StatusCode::OK, "ready"),
                        Err(_) => probe(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
                    }
                }
            }),
        )
        .route(
            "/v1/oidc/keys",
            get(move || {
                let keys = jwks.clone();
                async move { Json(keys) }
            }),
        )
        .merge(routes)
        .layer(RequestBodyTimeoutLayer::new(server.read_timeout()))
        .layer(ResponseBodyTimeoutLayer::new(server.write_timeout()));
    let listener =
        match tokio::time::timeout_at(startup.into(), TcpListener::bind(server.address)).await {
            Ok(Ok(listener)) if Instant::now() < startup => listener,
            result => {
                let error = if matches!(result, Ok(Err(_))) {
                    ServerError::Bind
                } else {
                    ServerError::Startup
                };
                if let Some(coordinator) = &coordinator {
                    coordinator.abort();
                }
                if let Some(task) = &cache_task {
                    task.abort();
                }
                if let Some(task) = &mesh_task {
                    task.abort();
                }
                if let Some(backend) = embeddings_backend.as_ref() {
                    backend.stop();
                }
                if let Some(backend) = rerank_backend.as_ref() {
                    backend.stop();
                }
                let end = Instant::now()
                    .checked_add(server.shutdown_timeout())
                    .ok_or(ServerError::Configuration)?;
                let _ = shutdown_realtime(realtime_hub, end).await;
                close_partial(&control, local_login.as_ref(), local_password.as_ref()).await;
                return Err(error);
            }
        };
    let (http_stop, http_stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    ready.store(true, Ordering::Release);
    tokio::pin!(shutdown);
    let outcome = loop {
        tokio::select! {
            result=&mut shutdown => break result,
            accepted=listener.accept() => {
                let (socket,peer) = match accepted {Ok(value)=>value,Err(_)=>break Err(ServerError::Listener)};
                let mut io=TimeoutStream::new(socket);
                io.set_read_timeout(Some(server.idle_timeout()));
                io.set_write_timeout(Some(server.write_timeout()));
                let io=TokioIo::new(Box::pin(io));
                let mut builder=http1::Builder::new();
                builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
                let connection=builder.serve_connection(io,TowerToHyperService::new(router.clone().layer(axum::Extension(broker_presence::PeerAddr(peer.ip()))))).with_upgrades();
                // Subscribe before spawning so shutdown reaches a just accepted connection.
                let mut stopped=http_stopped.clone();
                connections.spawn(async move {
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = &mut connection => {},
                        _ = stopped.changed() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {},
        }
    };
    ready.store(false, Ordering::Release);
    if let Some(coordinator) = coordinator {
        coordinator.abort();
        let _ = coordinator.await;
    }
    drop(listener);
    drop(router);
    let end = Instant::now()
        .checked_add(server.shutdown_timeout())
        .ok_or(ServerError::Configuration)?;
    if let Some(backend) = embeddings_backend.as_ref() {
        backend.stop();
    }
    if let Some(backend) = rerank_backend.as_ref() {
        backend.stop();
    }
    if let Some(local) = &local_login {
        local.stop_admission();
    }
    let _ = http_stop.send(true);
    drop(http_stop);
    drop(http_stopped);
    let (http_result, realtime_result) = tokio::join!(
        tokio::time::timeout_at(end.into(), async {
            while connections.join_next().await.is_some() {}
        }),
        shutdown_realtime(realtime_hub, end),
    );
    if http_result.is_err() {
        connections.abort_all();
    }
    while connections.join_next().await.is_some() {}
    if let Some(task) = cache_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = mesh_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(cache) = &embedding_cache
        && let Err(error) = cache.flush().await
    {
        eprintln!("embedding cache flush: {}", error.code);
    }
    close_local(local_login.as_ref(), local_password.as_ref()).await;
    let db_result = control.close().await;
    drop(control);
    if http_result.is_err() || realtime_result.is_err() || db_result.is_err() {
        return Err(ServerError::Shutdown);
    }
    outcome
}

/// Bounds a mesh request, a push's recomputation of the whole mesh included.
const MESH_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Every replica checks each minute whether a project with mesh documents joined or left the
/// Hub catalogue (or was renamed there) and recomputes the mesh when one did.
async fn reconcile_mesh(
    mesh: Arc<broker_control::Mesh>,
    catalog: Arc<dyn broker_control::MeshCatalog>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if let Err(error) = mesh.reconcile(&*catalog).await {
            eprintln!("mesh reconcile: {}", error.code);
        }
    }
}

/// The coordinator loop every replica runs: the reaper requeues jobs whose lease expired
/// and revokes their tokens; the reconcile scans repositories not scanned within the
/// interval; payloads past their grace get `gc` jobs; repositories whose deletion with
/// retirement is done are removed; old webhook deliveries are pruned. Every step is a compare-and-set or a
/// coalesced enqueue, so replicas may run it concurrently.
async fn coordinate(indexing: Arc<broker_control::Indexing>) {
    let mut ticks: u64 = 0;
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if let Err(error) = indexing.reap().await {
            eprintln!("indexing reaper: {}", error.code);
        }
        if ticks.is_multiple_of(4) {
            if let Err(error) = indexing.reconcile().await {
                eprintln!("indexing reconcile: {}", error.code);
            }
            if let Err(error) = indexing.collect_garbage().await {
                eprintln!("indexing payload collection: {}", error.code);
            }
            if let Err(error) = indexing.finish_deletions().await {
                eprintln!("indexing repository deletion: {}", error.code);
            }
        }
        if ticks.is_multiple_of(240)
            && let Err(error) = indexing.prune_deliveries().await
        {
            eprintln!("indexing delivery pruning: {}", error.code);
        }
        ticks = ticks.wrapping_add(1);
    }
}
