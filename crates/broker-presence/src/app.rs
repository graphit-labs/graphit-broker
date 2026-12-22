//! The one router the server mounts: every route group over one shared [`Control`].
use crate::{
    AdminHttpConfig, AdminLocalLoginHttpConfig, BrokerProjectAuthorizationHttpConfig,
    DocumentHttpConfig, EmbeddingsHttpConfig, HubCatalogHttpConfig, InventoryPublishConfig,
    OidcBrowserHttpConfig, OidcDeviceHttpConfig, OidcEndSessionHttpConfig,
    OidcIntrospectionHttpConfig, OidcRegistrationHttpConfig, OidcRevocationHttpConfig,
    OidcTokenHttpConfig, OidcUserInfoHttpConfig, RealtimeHttpConfig, RealtimeHub, RerankHttpConfig,
    StorageCredentialsHttpConfig, UpstreamLoginHttpConfig,
};
use axum::{Router, http::Uri};
use broker_control::{Control, EmbeddingCache, Error, LocalLogin, LocalPasswordEngine};
use broker_models::{EmbeddingBackend, RerankBackend};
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
/// The administration API, its local sign-in, the agent-instruction overrides and the
/// required Hub artifacts.
pub struct AdminHttp {
    pub api: AdminHttpConfig,
    pub passwords: Arc<LocalPasswordEngine>,
    pub local_login: AdminLocalLoginHttpConfig,
    /// Served with cookie sessions only.
    pub instructions: Option<DocumentHttpConfig>,
    /// Served with cookie sessions only.
    pub required_artifacts: Option<DocumentHttpConfig>,
}
/// Usage reports from Graphit installations, their settings and the console's dashboard.
pub struct UsageHttp {
    pub settings: DocumentHttpConfig,
}
/// Instance inventory and the realtime socket.
pub struct PresenceHttp {
    /// Broker JWTs are accepted.
    pub native: bool,
    /// Local opaque bearers of this audience are accepted: the Broker API audience beside
    /// JWTs (service credentials of signed-in installations), or another one instead of them.
    pub local_audience: Option<String>,
    pub publish: InventoryPublishConfig,
    pub realtime: RealtimeHttpConfig,
    /// The live Now view; the server closes it on shutdown.
    pub hub: Arc<RealtimeHub>,
}
/// Every route group the server serves; an absent group is not routed.
pub struct HttpConfig {
    pub storage: StorageHttp,
    pub upstream_login: UpstreamLoginHttpConfig,
    pub oidc: Option<OidcHttp>,
    /// The embeddings service over its cache, which the server flushes and sweeps.
    pub embeddings: Option<(
        EmbeddingsHttpConfig,
        Arc<EmbeddingBackend>,
        Arc<EmbeddingCache>,
    )>,
    pub rerank: Option<(RerankHttpConfig, Arc<RerankBackend>)>,
    pub administration: Option<AdminHttp>,
    pub project_access: Option<BrokerProjectAuthorizationHttpConfig>,
    pub presence: Option<PresenceHttp>,
    /// Local sign-in for the browser, device and admin login routes.
    pub local_login: Option<Arc<LocalLogin>>,
    /// The worker job API and repository webhooks.
    pub indexing: Option<(Arc<broker_control::Indexing>, crate::IndexingHttpConfig)>,
    /// The service mesh API; it needs the Hub catalogue, so storage.
    pub mesh: Option<crate::MeshHttp>,
    /// Usage reports and their settings.
    pub usage: Option<UsageHttp>,
}

/// All Broker routes over `control`. Any invalid group configuration is `configuration`.
pub fn app(control: Arc<Control>, config: HttpConfig) -> Result<Router, Error> {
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
        indexing,
        mesh,
        usage,
    } = config;
    let reader = storage
        .service
        .as_ref()
        .map(|service| Arc::new(HubCatalogReader::new(service.clone(), storage.object_bytes)));
    let catalog = match &reader {
        Some(reader) => {
            crate::hub_catalog_router(control.clone(), reader.clone(), storage.catalog)?
                .reset_fallback()
        }
        None => Router::new(),
    };
    let identity = crate::identity_router(
        control.clone(),
        crate::IdentityHttpConfig {
            audience: storage.credentials.audience.clone(),
            request_timeout: storage.credentials.request_timeout,
        },
    )?
    .reset_fallback();
    let ai_keys = crate::ai_keys_router(
        control.clone(),
        crate::AiKeysHttpConfig {
            audience: storage.credentials.audience.clone(),
            request_timeout: storage.credentials.request_timeout,
        },
    )?
    .reset_fallback();
    let mut app =
        crate::storage_credentials_router(control.clone(), storage.service, storage.credentials)?
            .merge(catalog)
            .merge(identity)
            .merge(ai_keys)
            .merge(match usage {
                Some(usage) => crate::usage_router(
                    control.clone(),
                    crate::UsageHttpConfig {
                        settings: usage.settings,
                    },
                )?,
                None => Router::new(),
            })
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
    if let Some(mut admin) = administration {
        let platform = &mut admin.api.platform;
        platform.catalog = reader.map(|reader| crate::AdminCatalog {
            reader,
            routes: admin.api.routes.names().map(str::to_owned).collect(),
        });
        platform.embeddings = embeddings.as_ref().map(|(_, backend, _)| backend.clone());
        platform.embedding_cache = embeddings
            .as_ref()
            .map(|(config, backend, cache)| (cache.clone(), config.cache_space(backend)));
        platform.rerank = rerank.as_ref().map(|(_, backend)| backend.clone());
        platform.realtime = presence.as_ref().map(|presence| presence.hub.clone());
        platform.local_login = local_login.clone();
        let mut documents = Router::new();
        if admin.local_login.cookie.is_some() {
            if let Some(config) = admin.instructions {
                documents =
                    documents.merge(crate::instruction_overrides_router(control.clone(), config));
            }
            if let Some(config) = admin.required_artifacts {
                documents =
                    documents.merge(crate::required_artifacts_router(control.clone(), config));
            }
        }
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
            .merge(documents);
    }
    if let Some(mesh) = mesh {
        app = app.merge(crate::mesh_router(control.clone(), mesh)?.reset_fallback());
    }
    if let Some((indexing, config)) = indexing {
        app = app.merge(crate::indexing_router(indexing, config)?.reset_fallback());
    }
    if let Some(config) = project_access {
        app = app.merge(
            crate::broker_project_authorization_router(control.clone(), config)?.reset_fallback(),
        );
    }
    app = app
        .merge(match embeddings {
            Some((config, backend, cache)) => {
                crate::embeddings_router(control.clone(), config, backend, cache)?
            }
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
                    presence.native,
                    presence.local_audience.clone(),
                    presence.publish,
                )?
                .reset_fallback(),
            )
            .merge(crate::realtime_router(
                control,
                presence.native,
                presence.local_audience,
                presence.realtime,
                presence.hub,
            )?);
    }
    Ok(app)
}
