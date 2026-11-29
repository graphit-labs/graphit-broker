//! The Broker's control plane: authentication, authorization, administration and local
//! sign-in over one database layer for SQLite, PostgreSQL, MySQL and MariaDB.

#[cfg(test)]
extern crate self as broker_control;
// Unit tests compile this crate twice over, so they include the shared fixture source
// instead of linking broker-test-support (whose broker_control would be a distinct crate).
#[cfg(test)]
#[path = "../../broker-test-support/src/command.rs"]
mod command;
#[cfg(test)]
#[path = "../../broker-test-support/src/postgres.rs"]
#[allow(
    dead_code,
    reason = "shared owned PostgreSQL fixture for private CAPTCHA protocol tests"
)]
mod support;

mod admin;
mod admin_grants;
mod admin_rbac;
mod admin_read;
mod admin_users;
pub use admin::{
    ADMIN_COOKIE_MAX_LIFETIME, AdminAccess, AdminCookie, AdminCredential, AdminSession,
    csrf_failed, new_admin_request_id,
};
pub use admin_grants::{
    AdminGrantInput, AdminGrantRequest, AdminGrantRoutes, parse_grant_if_match,
};
pub use admin_read::{AdminDocument, AdminReadKind, AdminReadRequest, grants_document};
pub use admin_users::{
    AdminServiceCredentialInput, AdminUserInput, IssuedCredential, ServiceCredential,
};
/// The errors of local user administration, for request bodies that fail to parse.
pub mod admin_errors {
    pub use crate::admin_users::{
        credential_create_failed, credential_revoke_failed, credentials_read_failed,
        invalid_credential, mfa_reset_failed, user_create_failed, user_delete_failed,
        user_update_failed,
    };
}

mod model_admission;
pub use model_admission::{ModelAdmission, ModelKind};
mod embedding_cache;
pub use embedding_cache::{
    EmbeddingCacheEntry, EmbeddingCacheKey, EmbeddingCacheLimits, EmbeddingCacheProvenance,
    EmbeddingCacheWrite,
};

mod upstream_oidc;
pub use jsonwebtoken::Algorithm as UpstreamSignatureAlgorithm;
pub use upstream_oidc::{
    IssuedUpstreamAuthorization, SessionProfile, UpstreamAccessPolicy, UpstreamBearerVerifier,
    UpstreamBrowserClaimsSource, UpstreamBrowserClient, UpstreamBrowserOption,
    UpstreamClaimPredicate, UpstreamClaimSelectors, UpstreamError, UpstreamLogin,
    UpstreamLoginCallback, UpstreamLoginError, UpstreamLoginFailure, UpstreamProviderConfig,
    UpstreamReadLimits,
};
mod login_flow;
pub use login_flow::{UPSTREAM_LOGIN_STATE_BYTES, upstream_login_purpose_hint};

mod config;
mod control;
pub use control::{
    Accept, Action, Capability, Control, Module, NativeClaims, PresenceOp, Principal, UpstreamUser,
};
pub mod db;
mod error;
mod flow;
mod hub_access;
mod identity;
mod instance_registry;
mod instances;
mod local_bearer;
mod local_users;
mod mysql;
mod oidc;
mod oidc_principal;
mod resource_grants;
mod resource_policy;
mod storage_admission;
mod storage_policy;
pub use config::{
    ConnectionLimits, PoolConfig, PostgresConfig, PostgresCredentials, PostgresEndpoint,
};
pub use error::{ControlError, Error, ErrorKind};
pub use flow::{FlowContinuation, FlowLimits, FlowPurpose, OidcFlow};
pub use hub_access::HubAccess;
pub use identity::{LocalIdentityKind, SystemAction, SystemPermission};
pub use instance_registry::{
    InstanceInventory, InstanceOwner, InstanceProjectVersions, RegistrationChange,
    RegistrationResult,
};
pub use instances::{InstanceList, InstanceListItem, InstanceListQuery, StoredInstanceInventory};
pub use local_bearer::{LocalBearerKind, LocalUser};
pub use oidc::{Oidc, oauth as oauth_error};
pub use resource_grants::{ResourceGrantRule, ResourceGrantSnapshot};
pub use resource_policy::{HubProjectSelector, Policy};
pub use storage_admission::{StorageGrant, StorageOperation, StorageScope};
mod store;
pub use store::{PostgresControlStore, SqliteControlStore};

pub use mysql::{
    CleanupReason, MySqlControlConfig, MySqlControlError, MysqlAdmissionLimits, MysqlBudgets,
    MysqlCatalogLimits, MysqlConnectionLimits, MysqlCredentials, MysqlEndpoint, RequiredCapability,
    SchemaReason, UnprovenReason,
};

mod broker_access;
pub use broker_access::{BrokerAccessError, BrokerAccessVerifier};

mod broker_access_issuer;
mod oidc_end_session;
mod oidc_introspection;
mod oidc_refresh;
mod oidc_revocation;
pub use oidc_end_session::OidcEndSessionInput;
pub use oidc_introspection::OidcIntrospection;
mod oidc_userinfo;
pub use oidc_userinfo::OidcUserInfo;
mod oidc_token_exchange;
pub use broker_access_issuer::{
    BrokerAccessIssueError, BrokerAccessIssuer, BrokerAccessTokenInput, BrokerIdTokenInput,
};
pub use oidc_refresh::OidcRefreshInput;
pub use oidc_revocation::OidcRevocationInput;
pub use oidc_token_exchange::{
    OidcTokenExchangeInput, OidcTokenExchangePolicy, OidcTokenExchangeResult,
};

mod local_administrator;
mod local_auth;
mod local_captcha;
mod local_login;
mod local_password;
mod local_password_admission;
pub use local_administrator::validate_initial_administrator_password;
pub use local_auth::{
    CompletedLocalLogin, LocalAuthPolicy, LocalAuthStage, LocalAuthStep, LocalMfaAttemptLimiter,
    LocalMfaAttemptPolicy, LoginError, OidcLoginPreparationError, PendingLocalAuth,
    PreparedOidcLogin,
};
pub use local_captcha::{
    LocalCaptcha, LocalCaptchaChallenge, LocalCaptchaConfiguration, LocalCaptchaProvider,
};
pub use local_login::LocalLogin;
pub use local_password::LocalPasswordEngine;
pub use local_password_admission::{LocalPasswordAdmission, LocalPasswordAdmissionPolicy};

mod oidc_registration;
pub use oidc_registration::{
    OIDC_REGISTRATION_BODY_BYTES, OidcRegistrationError, RegisteredOidcClient,
};

mod oidc_authorization;
pub use oidc_authorization::{
    BrowserOidcAuthorization, OidcAuthorizationCode, OidcAuthorizationConfiguration,
    OidcAuthorizationError, OidcAuthorizationInput, OidcAuthorizationLimits,
    OidcAuthorizationPolicy, OidcAuthorizationRejectionCode, OidcAuthorizationRequestInfo,
    OidcAuthorizationResponseMode, OidcAuthorizationResponseTarget, PendingOidcAuthorization,
    RejectedOidcAuthorization,
};

mod now_channel;
pub use now_channel::{NowChannelAccess, NowProjectAccess, NowReadMask, PresenceChannel};

mod device;
pub use device::{
    DEVICE_GRANT_TYPE, DeviceAccessToken, DeviceAuthorizationCodes, DeviceAuthorizationPolicy,
    DeviceConsent, normalize_device_user_code,
};

mod sqlite;
pub use sqlite::{SqliteControlConfig, SqliteControlError};
