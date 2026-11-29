//! The one router the server mounts: every route group over one shared [`Control`].
use crate::{
    AdminHttpConfig, AdminLocalLoginHttpConfig, BrokerProjectAuthorizationHttpConfig,
    EmbeddingBackend, EmbeddingsHttpConfig, HubCatalogHttpConfig, InstructionHttpConfig,
    InventoryListConfig, InventoryPublishConfig, InventoryReadConfig, OidcBrowserHttpConfig,
    OidcDeviceHttpConfig, OidcEndSessionHttpConfig, OidcIntrospectionHttpConfig,
    OidcRegistrationHttpConfig, OidcRevocationHttpConfig, OidcTokenHttpConfig,
    OidcUserInfoHttpConfig, RealtimeHttpConfig, RealtimeServerRuntime, RerankBackend,
    RerankHttpConfig, StorageCredentialsHttpConfig, UpstreamLoginHttpConfig,
};
use axum::{Router, http::Uri};
use broker_control::{Control, Error, LocalLogin, LocalPasswordEngine};
use broker_storage::{HubCatalogReader, StorageCredentialsService};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use tower_http::cors::CorsLayer;

/// Storage credentials and, with a credentials service, the Hub catalog.
pub struct StorageHttp {
    /// Without a service the credential route answers `capability_disabled`.
    pub service: Option<Arc<StorageCredentialsService>>,
    pub credentials: StorageCredentialsHttpConfig,
    pub catalog: HubCatalogHttpConfig,
    /// Caps each object the catalog reads.
    pub object_bytes: NonZeroUsize,
}
/// The OpenID Provider routes.
pub struct OidcHttp {
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
    pub cookie_secure: bool,
    pub verification_uri: Uri,
    pub token: OidcTokenHttpConfig,
    pub registration: OidcRegistrationHttpConfig,
    /// The discovery documents, which the server builds.
    pub discovery: Router,
    pub cors: Option<CorsLayer>,
}
/// The administration API, its local sign-in and the agent-instruction overrides.
pub struct AdminHttp {
    pub api: AdminHttpConfig,
    pub passwords: Arc<LocalPasswordEngine>,
    pub local_login: AdminLocalLoginHttpConfig,
    /// Served with cookie sessions only.
    pub instructions: Option<InstructionHttpConfig>,
}
/// Instance inventory and the realtime socket.
pub struct PresenceHttp<'a> {
    /// Local opaque bearers for this audience instead of Broker JWTs.
    pub local_audience: Option<String>,
    pub publish: InventoryPublishConfig,
    pub read: InventoryReadConfig,
    pub list: Option<InventoryListConfig>,
    pub realtime: RealtimeHttpConfig,
    pub runtime: &'a RealtimeServerRuntime,
}
/// Every route group the server serves; an absent group is not routed.
pub struct HttpConfig<'a> {
    pub storage: StorageHttp,
    pub upstream_login: UpstreamLoginHttpConfig,
    pub oidc: Option<OidcHttp>,
    pub embeddings: Option<(EmbeddingsHttpConfig, Arc<EmbeddingBackend>)>,
    pub rerank: Option<(RerankHttpConfig, Arc<RerankBackend>)>,
    pub administration: Option<AdminHttp>,
    pub project_access: Option<BrokerProjectAuthorizationHttpConfig>,
    pub presence: Option<PresenceHttp<'a>>,
    /// Local sign-in for the browser, device and admin login routes.
    pub local_login: Option<Arc<LocalLogin>>,
}

/// All Broker routes over `control`. Any invalid group configuration is `configuration`.
pub fn app(control: Arc<Control>, config: HttpConfig<'_>) -> Result<Router, Error> {
    let HttpConfig {
        storage,
        upstream_login,
        oidc,
        embeddings,
        rerank,
        administration,
        project_access,
        presence,
        local_login,
    } = config;
    let catalog = match &storage.service {
        Some(service) => crate::hub_catalog_router(
            control.clone(),
            Arc::new(HubCatalogReader::new(service.clone(), storage.object_bytes)),
            storage.catalog,
        )?
        .reset_fallback(),
        None => Router::new(),
    };
    let mut app =
        crate::storage_credentials_router(control.clone(), storage.service, storage.credentials)?
            .merge(catalog)
            .merge(crate::upstream_login_router(
                control.clone(),
                upstream_login,
            )?);
    if let Some(oidc) = oidc {
        let (request_timeout, body_bytes) = (oidc.request_timeout, oidc.body_bytes);
        let router = crate::oidc_token_router(control.clone(), oidc.token)
            .merge(crate::oidc_introspection_router(
                control.clone(),
                OidcIntrospectionHttpConfig {
                    request_timeout,
                    body_bytes,
                },
            )?)
            .merge(crate::oidc_userinfo_router(
                control.clone(),
                OidcUserInfoHttpConfig {
                    request_timeout,
                    body_bytes,
                },
            )?)
            .merge(crate::oidc_revocation_router(
                control.clone(),
                OidcRevocationHttpConfig {
                    request_timeout,
                    body_bytes,
                },
            )?)
            .merge(crate::oidc_end_session_router(
                control.clone(),
                OidcEndSessionHttpConfig {
                    request_timeout,
                    body_bytes,
                },
            )?)
            .merge(crate::oidc_registration_router(
                control.clone(),
                oidc.registration,
            ))
            .merge(crate::oidc_browser_router(
                control.clone(),
                OidcBrowserHttpConfig {
                    body_bytes,
                    request_timeout,
                    cookie_secure: oidc.cookie_secure,
                },
                local_login.clone(),
            )?)
            .merge(crate::oidc_device_router(
                control.clone(),
                OidcDeviceHttpConfig {
                    verification_uri: oidc.verification_uri,
                    body_bytes,
                    request_timeout,
                },
                local_login.clone(),
            )?)
            .merge(oidc.discovery);
        app = app.merge(match oidc.cors {
            Some(cors) => router.layer(cors),
            None => router,
        });
    }
    if let Some(admin) = administration {
        let instructions = match admin.instructions {
            Some(config) if admin.local_login.cookie.is_some() => {
                crate::instruction_overrides_router(control.clone(), config)
            }
            _ => Router::new(),
        };
        let login = admin.local_login.cookie.and(local_login.clone());
        app = app
            .merge(crate::admin_router(
                control.clone(),
                admin.passwords,
                admin.api,
            )?)
            .merge(crate::admin_local_login_router(
                control.clone(),
                admin.local_login,
                login,
            )?)
            .merge(instructions);
    }
    if let Some(config) = project_access {
        app = app.merge(
            crate::broker_project_authorization_router(control.clone(), config)?.reset_fallback(),
        );
    }
    app = app
        .merge(match embeddings {
            Some((config, backend)) => crate::embeddings_router(control.clone(), config, backend)?,
            None => crate::disabled_embeddings_router(),
        })
        .merge(match rerank {
            Some((config, backend)) => crate::rerank_router(control.clone(), config, backend)?,
            None => crate::disabled_rerank_router(),
        });
    if let Some(presence) = presence {
        app = app
            .merge(
                crate::inventory_router(
                    control.clone(),
                    presence.local_audience.clone(),
                    presence.publish,
                    presence.read,
                    presence.list,
                )?
                .reset_fallback(),
            )
            .merge(
                crate::realtime_router(
                    control,
                    presence.local_audience,
                    presence.realtime,
                    presence.runtime,
                )
                .map_err(|_| Error::configuration())?,
            );
    }
    Ok(app)
}
