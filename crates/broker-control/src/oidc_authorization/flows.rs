//! Pending authorization requests and their codes, stored in `oidc_auth_requests`.
use super::{
    BrowserOidcAuthorization, ClientData, OidcAuthorizationCode, OidcAuthorizationError,
    OidcAuthorizationInput, OidcAuthorizationRejectionCode, OidcAuthorizationRequestInfo,
    PendingFields, PendingOidcAuthorization, RejectedOidcAuthorization, completion::CodeGrant,
    parse_pending,
};
use crate::{
    Control, FlowContinuation, PreparedOidcLogin, UpstreamLogin,
    db::{Row, Sql, Tx},
    error::Error,
    flow::now,
    oidc::{clock, current_principal, malformed, oauth, secret, within},
    oidc_principal::OidcPrincipal,
};
use broker_security::{LocalAuthBinding, TokenKind, validate_local_auth_challenge};

static CLIENT: Sql = Sql::new(
    "SELECT client_id,client_name,redirect_uris_json,scopes_json,application_type,created_at \
     FROM oauth_dynamic_clients WHERE client_id=$1",
);
static REQUEST: Sql = Sql::new(
    "SELECT identity_subject,request_json,code_hash,expires_at,created_at \
     FROM oidc_auth_requests WHERE request_hash=$1",
);
static REQUEST_LOCKED: Sql = Sql::new(
    "SELECT identity_subject,request_json,code_hash,expires_at,created_at \
     FROM oidc_auth_requests WHERE request_hash=$1 FOR UPDATE",
);
static INSERT_REQUEST: Sql = Sql::new(
    "INSERT INTO oidc_auth_requests(request_hash,identity_subject,request_json,code_hash,\
     expires_at,created_at) VALUES($1,'',$2,NULL,$3,$4)",
);
static AUTHORIZE: Sql = Sql::new(
    "UPDATE oidc_auth_requests SET identity_subject=$1,request_json=$2,code_hash=$3 \
     WHERE request_hash=$4 AND identity_subject='' AND code_hash IS NULL AND expires_at>$5",
);

impl From<OidcAuthorizationError> for Error {
    fn from(error: OidcAuthorizationError) -> Self {
        use OidcAuthorizationError as E;
        match error {
            E::InvalidRequest => oauth("invalid_request"),
            E::InvalidClient => oauth("invalid_client"),
            E::InvalidScope => oauth("invalid_scope"),
            E::InvalidTarget => oauth("invalid_target"),
            E::LoginRequired => Error::invalid("login_required", "the user must sign in"),
            E::InvalidRedirect => Error::invalid("invalid_redirect", "invalid redirect URI"),
            E::InvalidLogin => {
                Error::invalid("invalid_login", "the sign-in does not match this request")
            }
            E::MalformedStored => malformed(),
            E::ReadLimitExceeded => crate::oidc::too_large(),
            E::Credential => crate::oidc::credential(),
            E::Random => crate::oidc::random(),
            E::InvalidConfiguration | E::InvalidLimits => {
                Error::internal("configuration", "invalid OIDC authorization settings")
            }
            E::Control(error) => error.into(),
        }
    }
}
fn invalid_login() -> Error {
    OidcAuthorizationError::InvalidLogin.into()
}

/// One `oidc_auth_requests` row.
#[derive(PartialEq, Eq)]
struct Stored {
    identity: String,
    json: String,
    code: Option<String>,
    expires_at: i64,
    created_at: i64,
}
impl Stored {
    fn decode(mut row: Row) -> Result<Self, Error> {
        Ok(Self {
            identity: row.take_text(0)?,
            json: row.take_text(1)?,
            code: row.opt_text(2)?.map(str::to_owned),
            expires_at: row.int(3)?,
            created_at: row.int(4)?,
        })
    }
    fn pending(&self) -> bool {
        self.identity.is_empty() && self.code.is_none()
    }
}

/// Who completes a pending request.
enum Signer<'a> {
    Local(&'a crate::CompletedLocalLogin),
    Upstream(Box<OidcPrincipal>),
}

impl Control {
    /// The registered client `id`: the configured CLI client or a dynamic registration.
    pub(crate) async fn oidc_client(&self, tx: &mut Tx, id: &str) -> Result<ClientData, Error> {
        let policy = &self.oidc()?.authorization;
        if id == policy.cli_client_id {
            return Ok(ClientData {
                id: id.into(),
                redirects: vec![policy.cli_redirect.clone()],
                native: true,
            });
        }
        if !policy.dynamic_registration {
            return Err(oauth("invalid_client"));
        }
        let mut row = tx
            .one(&CLIENT, &[id.into()])
            .await?
            .ok_or_else(|| oauth("invalid_client"))?;
        let cap = policy.limits.json_bytes;
        let name = row.text(1)?;
        let created_at = row.int(5)?;
        if name.trim() != name
            || name.chars().count() > 256
            || name.contains('\0')
            || created_at <= 0
            || created_at > now()?
        {
            return Err(malformed());
        }
        within(row.text(2)?, cap)?;
        within(row.text(3)?, cap)?;
        let redirects: Vec<String> = serde_json::from_str(row.text(2)?).map_err(|_| malformed())?;
        let scopes: Vec<String> = serde_json::from_str(row.text(3)?).map_err(|_| malformed())?;
        let unique = |values: &[String]| {
            values
                .iter()
                .enumerate()
                .all(|(i, v)| !values[..i].contains(v))
        };
        if scopes.is_empty()
            || !unique(&scopes)
            || !unique(&redirects)
            || scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope.contains(' ')
                    || scope
                        .parse::<oxide_auth::primitives::scope::Scope>()
                        .is_err()
            })
        {
            return Err(malformed());
        }
        let client = ClientData {
            native: match row.text(4)? {
                "native" => true,
                "web" => false,
                _ => return Err(malformed()),
            },
            id: row.take_text(0)?,
            redirects,
        };
        if client.id != id {
            return Err(malformed());
        }
        client.validate_registration()?;
        Ok(client)
    }

    /// Stores a pending authorization request and returns its opaque handle.
    pub async fn create_oidc_authorization(
        &self,
        input: OidcAuthorizationInput<'_>,
    ) -> Result<PendingOidcAuthorization, Error> {
        let policy = &self.oidc()?.authorization;
        let deadline = self.deadline();
        policy.bound(&input, deadline)?;
        let mut tx = self.db().write(deadline).await?;
        let client = self.oidc_client(&mut tx, input.client_id).await?;
        let fields = policy.admit(&input, &client, deadline)?;
        self.insert_pending(tx, fields).await
    }

    /// Admits a browser's authorization request. A semantic refusal for a known client and
    /// redirect comes back as a [`RejectedOidcAuthorization`] to send to that redirect.
    pub async fn admit_oidc_authorization<'a>(
        &self,
        input: OidcAuthorizationInput<'a>,
    ) -> Result<BrowserOidcAuthorization<'a>, Error> {
        let policy = &self.oidc()?.authorization;
        let deadline = self.deadline();
        policy.bound(&input, deadline)?;
        if input.state.len() > 512
            || (input.response_mode == Some("form_post")
                && input.state.contains(['\0', '\r', '\n']))
        {
            return Err(oauth("invalid_request"));
        }
        let mut tx = self.db().write(deadline).await?;
        let client = self.oidc_client(&mut tx, input.client_id).await?;
        client.admit_redirect(input.redirect_uri)?;
        match policy.admit(&input, &client, deadline) {
            Ok(fields) => Ok(BrowserOidcAuthorization::Pending(Box::new(
                self.insert_pending(tx, fields).await?,
            ))),
            Err(error) => {
                let code = OidcAuthorizationRejectionCode::from_error(error)?;
                tx.commit().await?;
                let rejected =
                    RejectedOidcAuthorization::confirmed(code, &input, &client, deadline)?;
                Ok(BrowserOidcAuthorization::Rejected(rejected))
            }
        }
    }

    async fn insert_pending(
        &self,
        mut tx: Tx,
        fields: PendingFields,
    ) -> Result<PendingOidcAuthorization, Error> {
        let policy = &self.oidc()?.authorization;
        let request = secret()?;
        let hash = self.digest(TokenKind::OidcAuthRequest, &request)?;
        let json = serde_json::to_string(&fields).map_err(|_| malformed())?;
        within(&json, policy.limits.json_bytes)?;
        let created_at = now()?;
        let expires_at = created_at
            .checked_add(policy.ttl_micros)
            .ok_or_else(clock)?;
        tx.exec(
            &INSERT_REQUEST,
            &[
                hash.into(),
                json.into(),
                expires_at.into(),
                created_at.into(),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(PendingOidcAuthorization {
            request,
            info: OidcAuthorizationRequestInfo {
                fields,
                created_at,
                expires_at,
            },
        })
    }

    /// The pending request `raw` names, revalidated against its current client; `None` when
    /// it is unknown, expired or already completed.
    pub async fn load_oidc_authorization(
        &self,
        raw: &str,
    ) -> Result<Option<OidcAuthorizationRequestInfo>, Error> {
        validate_local_auth_challenge(raw).map_err(|_| oauth("invalid_request"))?;
        let hash = self.digest(TokenKind::OidcAuthRequest, raw)?;
        let mut tx = self.db().read(self.deadline()).await?;
        let Some(row) = tx.one(&REQUEST, &[hash.into()]).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let stored = Stored::decode(row)?;
        if !stored.pending() || stored.expires_at <= now()? {
            tx.commit().await?;
            return Ok(None);
        }
        let (fields, _) = self.revalidate_pending(&mut tx, &stored).await?;
        tx.commit().await?;
        Ok(
            (stored.expires_at > now()?).then_some(OidcAuthorizationRequestInfo {
                fields,
                created_at: stored.created_at,
                expires_at: stored.expires_at,
            }),
        )
    }

    async fn revalidate_pending(
        &self,
        tx: &mut Tx,
        stored: &Stored,
    ) -> Result<(PendingFields, ClientData), Error> {
        let policy = &self.oidc()?.authorization;
        within(&stored.json, policy.limits.json_bytes)?;
        if stored.created_at <= 0
            || stored.created_at > now()?
            || stored.expires_at.checked_sub(stored.created_at) != Some(policy.ttl_micros)
        {
            return Err(malformed());
        }
        let fields = parse_pending(&stored.json)?;
        let client = self.oidc_client(tx, &fields.client_id).await?;
        policy.revalidate(&fields, &client, self.deadline())?;
        Ok((fields, client))
    }

    /// Completes the pending request `raw` for a local sign-in bound to it and issues its
    /// authorization code. Each request completes once.
    pub async fn complete_oidc_authorization(
        &self,
        raw: &str,
        login: PreparedOidcLogin,
    ) -> Result<OidcAuthorizationCode, Error> {
        validate_local_auth_challenge(raw).map_err(|_| oauth("invalid_request"))?;
        let PreparedOidcLogin { login } = login;
        login
            .verify_binding(
                self.digester(),
                LocalAuthBinding::OauthAuthorize(raw.as_bytes()),
            )
            .map_err(|_| invalid_login())?;
        self.authorize_request(raw, Signer::Local(&login)).await
    }

    /// Completes the pending request an upstream OAuth login continues.
    pub async fn complete_upstream_oidc_authorization(
        &self,
        login: UpstreamLogin,
    ) -> Result<OidcAuthorizationCode, Error> {
        let verifier = self.upstream().ok_or_else(invalid_login)?;
        let FlowContinuation::OAuth { request_id, .. } = login.continuation() else {
            return Err(invalid_login());
        };
        validate_local_auth_challenge(request_id).map_err(|_| oauth("invalid_request"))?;
        let principal = OidcPrincipal::from_upstream(&login, verifier).ok_or_else(invalid_login)?;
        self.authorize_request(request_id, Signer::Upstream(Box::new(principal)))
            .await
    }

    async fn authorize_request(
        &self,
        raw: &str,
        signer: Signer<'_>,
    ) -> Result<OidcAuthorizationCode, Error> {
        let cap = self.oidc()?.authorization.limits.json_bytes;
        let hash = self.digest(TokenKind::OidcAuthRequest, raw)?;
        let key = [hash.clone().into()];
        let mut tx = self.db().write(self.deadline()).await?;
        let initial = Stored::decode(
            tx.one(&REQUEST, &key)
                .await?
                .ok_or_else(|| oauth("invalid_request"))?,
        )?;
        if !initial.pending() || initial.expires_at <= now()? {
            return Err(oauth("invalid_request"));
        }
        // Lock the user before the request, the order every writer of a user follows.
        let (principal, amr, signed_in) = match signer {
            Signer::Local(login) => {
                let observed = login.observed_at.as_i64();
                if initial.created_at > observed || observed <= 0 || observed > now()? {
                    return Err(invalid_login());
                }
                let principal = current_principal(
                    &mut tx,
                    &login.subject,
                    &login.username,
                    login.revision,
                    cap,
                    true,
                )
                .await?
                .ok_or_else(invalid_login)?;
                let amr = if login.factor_verified {
                    vec!["pwd".into(), "otp".into()]
                } else {
                    vec!["pwd".into()]
                };
                (principal, amr, observed)
            }
            Signer::Upstream(principal) => {
                if !principal.current_trust(self.upstream().map(|u| &**u)) {
                    return Err(invalid_login());
                }
                (*principal, vec!["federated".into()], initial.created_at)
            }
        };
        let current = Stored::decode(
            tx.one(&REQUEST_LOCKED, &key)
                .await?
                .ok_or_else(|| oauth("invalid_request"))?,
        )?;
        if current != initial {
            return Err(oauth("invalid_request"));
        }
        let (fields, _) = self.revalidate_pending(&mut tx, &current).await?;
        let oidc_subject = self.oidc_subject(&principal)?;
        let code = secret()?;
        let code_hash = self.digest(TokenKind::OidcAuthorizationCode, &code)?;
        let auth_time = now()?;
        if auth_time < signed_in {
            return Err(clock());
        }
        let grant = CodeGrant::new(fields, principal, oidc_subject, amr, auth_time);
        let json = serde_json::to_string(&grant).map_err(|_| malformed())?;
        within(&json, cap)?;
        let changed = tx
            .exec(
                &AUTHORIZE,
                &[
                    grant.principal.subject().into(),
                    json.into(),
                    code_hash.into(),
                    hash.into(),
                    now()?.into(),
                ],
            )
            .await?;
        if changed != 1 {
            return Err(oauth("invalid_request"));
        }
        tx.commit().await?;
        if current.expires_at <= now()? {
            return Err(oauth("invalid_request"));
        }
        let info = OidcAuthorizationRequestInfo {
            fields: grant.request(),
            created_at: current.created_at,
            expires_at: current.expires_at,
        };
        Ok(OidcAuthorizationCode {
            code,
            info,
            oidc_subject: grant.oidc_subject,
            amr: grant.amr,
            auth_time,
        })
    }
}
