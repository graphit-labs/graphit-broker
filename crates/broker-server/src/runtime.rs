use crate::config::PreparedPresenceAuthentication;
use crate::{PreparedConfig, ServerError};
use axum::{Json, Router, http::StatusCode, routing::get};
use broker_control::{Control, LocalLogin, LocalPasswordEngine};
use broker_presence::{
    AdminHttp, AdminHttpConfig, AdminLocalLoginHttpConfig, AdminUpstreamLoginHttpConfig,
    HttpConfig, HubCatalogHttpConfig, InstructionHttpConfig, OidcHttp, OidcUpstreamLoginHttpConfig,
    PresenceHttp, RealtimeServerRuntime, StorageCredentialsHttpConfig, StorageHttp,
    UpstreamLoginHttpConfig,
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

async fn shutdown_realtime(
    runtime: Option<RealtimeServerRuntime>,
    end: Instant,
) -> Result<(), ServerError> {
    let Some(runtime) = runtime else {
        return Ok(());
    };
    let shutdown = runtime.shutdown();
    tokio::pin!(shutdown);
    match tokio::time::timeout_at(end.into(), &mut shutdown).await {
        Ok(result) => result.map_err(|_| ServerError::Shutdown),
        Err(_) => {
            // Keep the started shutdown and confirm its joins before SQL closes.
            // Draining cleanup does not renew the expired operation's budget.
            let _ = shutdown.await;
            Err(ServerError::Shutdown)
        }
    }
}
async fn close_partial_presence(
    control: &Control,
    runtime: Option<RealtimeServerRuntime>,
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
    let mut config = config;
    let native_sdk = config.native_sdk.take();
    let result = serve_inner(config, shutdown).await;
    let cancel = graphit_core::file_lock::Cancellation::default();
    let end = Instant::now()
        .checked_add(timeout)
        .ok_or(ServerError::Configuration)?;
    let context = graphit_ai::context::InferenceContext::new(&cancel, end);
    let (a, b) = tokio::join!(
        async {
            match &embeddings {
                Some(backend) => backend
                    .shutdown(context)
                    .await
                    .map_err(|_| ServerError::Shutdown),
                None => Ok(()),
            }
        },
        async {
            match &rerank {
                Some(backend) => backend
                    .shutdown(context)
                    .await
                    .map_err(|_| ServerError::Shutdown),
                None => Ok(()),
            }
        },
    );
    drop(embeddings);
    drop(rerank);
    drop(native_sdk);
    a?;
    b?;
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
        native_sdk: _,
    } = config;
    let embeddings_backend = embeddings.as_ref().map(|e| e.backend.clone());
    let embeddings_http = embeddings.as_ref().map(|e| e.http.clone());
    let rerank_backend = rerank.as_ref().map(|r| r.backend.clone());
    let rerank_http = rerank.as_ref().map(|r| r.http.clone());
    let storage_enabled = storage.enabled && credentials.is_some();
    let services_metadata = if oidc.is_none() {
        crate::discovery::services_discovery_router(
            server.public_url(),
            embeddings_http.as_ref(),
            rerank_http.as_ref(),
            storage_enabled,
        )
    } else {
        Router::new()
    };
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
        Ok(control) => control
            .with_native(verifier.clone())
            .with_upstream(upstream.clone()),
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
    let realtime_runtime = match presence.as_ref() {
        Some(config) => {
            match RealtimeServerRuntime::new(config.heartbeat_timeout, config.broadcast_capacity) {
                Ok(runtime) => Some(runtime),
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
                instructions: Some(InstructionHttpConfig {
                    file: instruction_overrides_file,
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
                },
            }),
            None => None,
        };
        let presence = match presence {
            Some(config) => {
                let (local_audience, list) = match config.authentication {
                    PreparedPresenceAuthentication::BrokerJwt => (None, None),
                    PreparedPresenceAuthentication::LocalOpaque { audience, list } => {
                        (Some(audience), Some(list))
                    }
                };
                Some(PresenceHttp {
                    local_audience,
                    publish: config.publish,
                    read: config.read,
                    list,
                    realtime: config.realtime,
                    runtime: realtime_runtime
                        .as_ref()
                        .ok_or(ServerError::Configuration)?,
                })
            }
            None => None,
        };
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
                    audience,
                    default_route,
                    query_bytes: storage.head_bytes,
                    request_timeout: storage.request_timeout(),
                },
                object_bytes: server.body_bytes(),
            },
            upstream_login,
            oidc,
            embeddings: embeddings.map(|e| (e.http, e.backend)),
            rerank: rerank.map(|r| (r.http, r.backend)),
            administration,
            project_access,
            presence,
            local_login: local_login.clone(),
        };
        broker_presence::app(control.clone(), http)
            .map(|app| app.merge(services_metadata))
            .map_err(|_| ServerError::Configuration)
    })();
    let routes = match prepared {
        Ok(routes) => routes,
        Err(error) => {
            if let Some(backend) = embeddings_backend.as_ref() {
                backend.stop();
            }
            if let Some(backend) = rerank_backend.as_ref() {
                backend.stop();
            }
            close_partial_presence(
                &control,
                realtime_runtime,
                server.shutdown_timeout(),
                local_login.as_ref(),
                local_password.as_ref(),
            )
            .await;
            return Err(error);
        }
    };
    let ready = Arc::new(AtomicBool::new(false));
    let ready_route = ready.clone();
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
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({"status":"ok"})) }),
        )
        .route(
            "/readyz",
            get(move || {
                let ready = ready_route.clone();
                async move {
                    if ready.load(Ordering::Acquire) {
                        (StatusCode::OK, Json(serde_json::json!({"status":"ready"})))
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({"status":"not_ready"})),
                        )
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
                if let Some(backend) = embeddings_backend.as_ref() {
                    backend.stop();
                }
                if let Some(backend) = rerank_backend.as_ref() {
                    backend.stop();
                }
                let end = Instant::now()
                    .checked_add(server.shutdown_timeout())
                    .ok_or(ServerError::Configuration)?;
                let _ = shutdown_realtime(realtime_runtime, end).await;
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
                let (socket,_) = match accepted {Ok(value)=>value,Err(_)=>break Err(ServerError::Listener)};
                let mut io=TimeoutStream::new(socket);
                io.set_read_timeout(Some(server.idle_timeout()));
                io.set_write_timeout(Some(server.write_timeout()));
                let io=TokioIo::new(Box::pin(io));
                let mut builder=http1::Builder::new();
                builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
                let connection=builder.serve_connection(io,TowerToHyperService::new(router.clone())).with_upgrades();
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
        shutdown_realtime(realtime_runtime, end),
    );
    if http_result.is_err() {
        connections.abort_all();
    }
    while connections.join_next().await.is_some() {}
    close_local(local_login.as_ref(), local_password.as_ref()).await;
    let db_result = control.close().await;
    drop(control);
    if http_result.is_err() || realtime_result.is_err() || db_result.is_err() {
        return Err(ServerError::Shutdown);
    }
    outcome
}
