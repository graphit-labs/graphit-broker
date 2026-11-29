//! The device authorization grant (RFC 8628): a device polls with its device code while
//! the user approves its user code in a browser after a local sign-in.
use crate::{
    CompletedLocalLogin, Control,
    db::{Row, Sql, Tx},
    error::Error,
    flow::now,
    identity::valid_identity_subject,
    oidc::{NewToken, clock, current_principal, malformed, oauth, secret, within},
    oidc_token_exchange::remaining_seconds,
};
use broker_security::{
    CredentialDigest, LocalAuthBinding, LocalRecoveryCodes, TokenKind,
    validate_local_auth_challenge,
};
use std::{fmt, time::Duration};
use zeroize::Zeroizing;

pub const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Startup supplies lifetimes. This value has no inferred defaults.
#[derive(Debug)]
pub struct DeviceAuthorizationPolicy {
    pub(crate) ttl_micros: i64,
    pub(crate) interval_seconds: i64,
    pub(crate) access_micros: i64,
}
impl DeviceAuthorizationPolicy {
    pub fn new(
        code_ttl: Duration,
        poll_interval: Duration,
        access_ttl: Duration,
    ) -> Result<Self, Error> {
        if !(Duration::from_secs(300)..=Duration::from_secs(1800)).contains(&code_ttl)
            || !(Duration::from_secs(1)..=Duration::from_secs(30)).contains(&poll_interval)
            || !(Duration::from_secs(60)..=Duration::from_secs(3600)).contains(&access_ttl)
            || code_ttl.subsec_nanos() != 0
            || poll_interval.subsec_nanos() != 0
        {
            return Err(Error::invalid(
                "configuration",
                "invalid device authorization lifetimes",
            ));
        }
        Ok(Self {
            ttl_micros: code_ttl.as_micros() as i64,
            interval_seconds: poll_interval.as_secs() as i64,
            access_micros: access_ttl.as_micros() as i64,
        })
    }
}
/// Canonical data for binding a LOCAL challenge; it proves no authentication.
pub fn normalize_device_user_code(raw: &str) -> Option<String> {
    let mut value = String::with_capacity(8);
    for byte in raw.trim().bytes().filter(|b| *b != b'-') {
        let byte = byte.to_ascii_uppercase();
        if value.len() == 8 || !b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&byte) {
            return None;
        }
        value.push(byte as char);
    }
    (value.len() == 8).then_some(value)
}
/// Whole seconds until `expires_at`; `expired_token` once it passed.
fn remaining(expires_at: i64) -> Result<u64, Error> {
    let now = now()?;
    if now >= expires_at {
        return Err(oauth("expired_token"));
    }
    u64::try_from((expires_at - now) / 1_000_000).map_err(|_| clock())
}

/// Committed secrets. No wire serializer or externally constructible authority.
pub struct DeviceAuthorizationCodes {
    pub(crate) device: Zeroizing<String>,
    pub(crate) user: String,
    pub(crate) expires_at: i64,
    pub(crate) interval: u64,
}
impl fmt::Debug for DeviceAuthorizationCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceAuthorizationCodes([REDACTED])")
    }
}
impl DeviceAuthorizationCodes {
    pub fn device_code(&self) -> &str {
        &self.device
    }
    pub fn user_code(&self) -> &str {
        &self.user
    }
    pub fn expires_in(&self) -> Result<u64, Error> {
        remaining(self.expires_at)
    }
    pub fn interval_seconds(&self) -> u64 {
        self.interval
    }
}
/// A genuine LOCAL login prepared for one explicit consent decision. Not approval.
pub struct DeviceConsent {
    pub(crate) secret: Zeroizing<String>,
    pub(crate) recovery: Option<LocalRecoveryCodes>,
    pub(crate) user_code: String,
    pub(crate) client: String,
    pub(crate) scope: String,
    pub(crate) expires_at: i64,
}
impl fmt::Debug for DeviceConsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceConsent([REDACTED])")
    }
}
impl DeviceConsent {
    /// The consent form's secret, once any recovery codes were taken and shown.
    pub fn secret(&self) -> Result<&str, Error> {
        remaining(self.expires_at)?;
        if self.recovery.is_some() {
            return Err(oauth("invalid_grant"));
        }
        Ok(&self.secret)
    }
    pub fn take_recovery_codes(&mut self) -> Option<LocalRecoveryCodes> {
        self.recovery.take()
    }
    pub fn user_code(&self) -> &str {
        &self.user_code
    }
    pub fn client_id(&self) -> &str {
        &self.client
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
}
/// One committed JWT access bearer; this grant produces neither ID nor refresh token.
pub struct DeviceAccessToken {
    pub(crate) access: Zeroizing<String>,
    pub(crate) scope: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
}
impl fmt::Debug for DeviceAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceAccessToken([REDACTED])")
    }
}
impl DeviceAccessToken {
    pub fn access_token(&self) -> &str {
        &self.access
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
    pub fn expires_in(&self) -> Result<u64, Error> {
        remaining_seconds(self.issued_at, self.expires_at, now()?)
    }
}

static INSERT_DEVICE: Sql = Sql::new(
    "INSERT INTO oauth_device_codes(device_hash,user_hash,client_id,scopes_json,subject,\
     local_user_revision,status,interval_seconds,last_poll_at,expires_at,created_at) \
     VALUES($1,$2,$3,'[]','',0,'pending',$4,NULL,$5,$6)",
);
static BY_DEVICE: Sql = Sql::new(
    "SELECT device_hash,user_hash,client_id,scopes_json,subject,local_user_revision,status,\
     interval_seconds,last_poll_at,expires_at,created_at FROM oauth_device_codes \
     WHERE device_hash=$1",
);
static BY_DEVICE_LOCKED: Sql = Sql::new(
    "SELECT device_hash,user_hash,client_id,scopes_json,subject,local_user_revision,status,\
     interval_seconds,last_poll_at,expires_at,created_at FROM oauth_device_codes \
     WHERE device_hash=$1 FOR UPDATE",
);
static BY_USER_LOCKED: Sql = Sql::new(
    "SELECT device_hash,user_hash,client_id,scopes_json,subject,local_user_revision,status,\
     interval_seconds,last_poll_at,expires_at,created_at FROM oauth_device_codes \
     WHERE user_hash=$1 FOR UPDATE",
);
static INSERT_CONSENT: Sql = Sql::new(
    "INSERT INTO local_auth_challenges(challenge_hash,subject,local_user_revision,purpose,\
     binding_hash,stage,secret_ciphertext,expires_at,created_at) \
     VALUES($1,$2,$3,'device-approve',$4,'device_consent','',$5,$6)",
);
static CONSENT: Sql = Sql::new(
    "SELECT subject,local_user_revision,purpose,binding_hash,stage,secret_ciphertext,expires_at,\
     created_at FROM local_auth_challenges WHERE challenge_hash=$1",
);
static CONSENT_LOCKED: Sql = Sql::new(
    "SELECT subject,local_user_revision,purpose,binding_hash,stage,secret_ciphertext,expires_at,\
     created_at FROM local_auth_challenges WHERE challenge_hash=$1 FOR UPDATE",
);
static DECIDE: Sql = Sql::new(
    "UPDATE oauth_device_codes SET subject=$1,local_user_revision=$2,status=$3 \
     WHERE device_hash=$4 AND status='pending' AND expires_at>$5",
);
static DELETE_CONSENT: Sql = Sql::new("DELETE FROM local_auth_challenges WHERE challenge_hash=$1");
static USERNAME: Sql = Sql::new("SELECT username FROM local_users WHERE subject=$1");
static SLOW_DOWN: Sql = Sql::new(
    "UPDATE oauth_device_codes SET interval_seconds=$1,last_poll_at=$2 WHERE device_hash=$3",
);
static POLLED: Sql = Sql::new("UPDATE oauth_device_codes SET last_poll_at=$1 WHERE device_hash=$2");
static DELETE_DEVICE: Sql = Sql::new("DELETE FROM oauth_device_codes WHERE device_hash=$1");

/// One `oauth_device_codes` row.
#[derive(PartialEq, Eq)]
struct Device {
    hash: String,
    user_hash: String,
    client: String,
    subject: String,
    revision: i64,
    status: String,
    interval: i64,
    last_poll: Option<i64>,
    expires: i64,
    created: i64,
}
impl Device {
    fn decode(mut row: Row, policy: &DeviceAuthorizationPolicy, cap: i64) -> Result<Self, Error> {
        within(row.text(3)?, cap)?;
        let scopes: Vec<String> = serde_json::from_str(row.text(3)?).map_err(|_| malformed())?;
        let d = Self {
            hash: row.take_text(0)?,
            user_hash: row.take_text(1)?,
            client: row.take_text(2)?,
            subject: row.take_text(4)?,
            revision: row.int(5)?,
            status: row.take_text(6)?,
            interval: row.int(7)?,
            last_poll: row.opt_int(8)?,
            expires: row.int(9)?,
            created: row.int(10)?,
        };
        let now = now()?;
        let digest = |s: &str| CredentialDigest::parse_sql_hex(s).is_ok();
        let invalid = !scopes.is_empty()
            || !digest(&d.hash)
            || !digest(&d.user_hash)
            || d.created <= 0
            || d.created > now
            || d.expires.checked_sub(d.created) != Some(policy.ttl_micros)
            || d.interval < policy.interval_seconds
            || (d.interval - policy.interval_seconds) % 5 != 0
            || d.interval > i64::MAX / 1_000_000
            || d.last_poll.is_some_and(|v| v < d.created || v > now)
            || match d.status.as_str() {
                "pending" => !d.subject.is_empty() || d.revision != 0,
                "approved" | "denied" => !valid_identity_subject(&d.subject, 512) || d.revision < 1,
                _ => true,
            };
        if invalid {
            return Err(malformed());
        }
        Ok(d)
    }
}
/// One device-consent `local_auth_challenges` row.
#[derive(PartialEq, Eq)]
struct Consent {
    subject: String,
    revision: i64,
    expires: i64,
    created: i64,
}
impl Consent {
    fn decode(mut row: Row, binding: &str) -> Result<Self, Error> {
        let valid = row.text(2)? == "device-approve"
            && row.text(3)? == binding
            && row.text(4)? == "device_consent"
            && row.text(5)?.is_empty();
        let consent = Self {
            subject: row.take_text(0)?,
            revision: row.int(1)?,
            expires: row.int(6)?,
            created: row.int(7)?,
        };
        let now = now()?;
        if !valid
            || consent.revision < 1
            || !valid_identity_subject(&consent.subject, 512)
            || consent.created <= 0
            || consent.created > now
            || consent.expires <= consent.created
        {
            return Err(oauth("invalid_grant"));
        }
        if consent.expires <= now {
            return Err(oauth("expired_token"));
        }
        Ok(consent)
    }
}
fn display_code(normalized: &str) -> String {
    format!("{}-{}", &normalized[..4], &normalized[4..])
}

impl Control {
    fn device_policy(&self) -> Result<&DeviceAuthorizationPolicy, Error> {
        self.oidc()?.device.as_ref().ok_or_else(|| {
            Error::unavailable("device_unavailable", "device authorization is not offered")
        })
    }
    /// Device authorization is only for the configured CLI client.
    fn device_client(&self, client: &str, values: &[&str]) -> Result<(), Error> {
        let policy = &self.oidc()?.authorization;
        crate::oidc_token_exchange::bounded(
            values.iter().copied(),
            None,
            policy.limits.parameter_bytes(),
        )?;
        if client.is_empty() {
            return Err(oauth("invalid_request"));
        }
        if client != policy.cli_client_id {
            return Err(oauth("invalid_client"));
        }
        Ok(())
    }
    async fn device(&self, tx: &mut Tx, sql: &'static Sql, hash: &str) -> Result<Device, Error> {
        let policy = self.device_policy()?;
        let authorization = &self.oidc()?.authorization;
        let row = tx
            .one(sql, &[hash.into()])
            .await?
            .ok_or_else(|| oauth("invalid_grant"))?;
        let d = Device::decode(row, policy, authorization.limits.json_bytes)?;
        if (d.hash != hash && d.user_hash != hash) || d.client != authorization.cli_client_id {
            return Err(malformed());
        }
        Ok(d)
    }
    fn consent_binding(&self, user: &str) -> Result<String, Error> {
        self.digester()
            .local_auth_binding(LocalAuthBinding::DeviceApprove(user.as_bytes()))
            .map(|digest| digest.to_sql_hex())
            .map_err(|_| crate::oidc::credential())
    }

    /// Starts a device authorization (RFC 8628 §3.1) for the CLI client.
    pub async fn issue_device_code(
        &self,
        client: &str,
        scope: &str,
    ) -> Result<DeviceAuthorizationCodes, Error> {
        let policy = self.device_policy()?;
        if !scope.is_empty() {
            return Err(oauth("invalid_scope"));
        }
        self.device_client(client, &[client])?;
        let device = Zeroizing::new(format!("gb_dc_{}", secret()?.as_str()));
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|_| crate::oidc::random())?;
        let user: String = random
            .into_iter()
            .map(|v| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(v & 31) as usize] as char)
            .collect();
        let created = now()?;
        let expires = created.checked_add(policy.ttl_micros).ok_or_else(clock)?;
        let mut tx = self.db().write(self.deadline()).await?;
        tx.exec(
            &INSERT_DEVICE,
            &[
                self.digest(TokenKind::DeviceCode, &device)?.into(),
                self.digest(TokenKind::DeviceUserCode, &user)?.into(),
                client.into(),
                policy.interval_seconds.into(),
                expires.into(),
                created.into(),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(DeviceAuthorizationCodes {
            device,
            user: display_code(&user),
            expires_at: expires,
            interval: policy.interval_seconds as u64,
        })
    }

    /// Records a consent challenge for a local sign-in bound to `user_code`. This does not
    /// approve the device; [`Control::decide_device`] does.
    pub async fn prepare_device_consent(
        &self,
        user_code: &str,
        mut login: CompletedLocalLogin,
    ) -> Result<DeviceConsent, Error> {
        self.device_policy()?;
        let cap = self.oidc()?.authorization.limits.json_bytes;
        crate::oidc_token_exchange::bounded(
            [user_code],
            None,
            self.oidc()?.authorization.limits.parameter_bytes(),
        )?;
        let user = normalize_device_user_code(user_code).ok_or_else(|| oauth("invalid_request"))?;
        login
            .verify_binding(
                self.digester(),
                LocalAuthBinding::DeviceApprove(user.as_bytes()),
            )
            .map_err(|_| oauth("invalid_grant"))?;
        let user_hash = self.digest(TokenKind::DeviceUserCode, &user)?;
        let binding = self.consent_binding(&user)?;
        let consent = secret()?;
        let mut tx = self.db().write(self.deadline()).await?;
        // The user before the device and its challenge, the order of local invalidators.
        current_principal(
            &mut tx,
            &login.subject,
            &login.username,
            login.revision,
            cap,
            true,
        )
        .await?
        .ok_or_else(|| oauth("invalid_grant"))?;
        let d = self.device(&mut tx, &BY_USER_LOCKED, &user_hash).await?;
        let created = now()?;
        if d.expires <= created {
            return Err(oauth("expired_token"));
        }
        let observed = login.observed_at.as_i64();
        if d.status != "pending" || observed < d.created || observed > created {
            return Err(oauth("invalid_grant"));
        }
        tx.exec(
            &INSERT_CONSENT,
            &[
                self.digest(TokenKind::LocalAuthChallenge, &consent)?.into(),
                login.subject.as_str().into(),
                login.revision.into(),
                binding.into(),
                d.expires.into(),
                created.into(),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(DeviceConsent {
            secret: consent,
            recovery: login.take_recovery_codes(),
            user_code: display_code(&user),
            client: d.client,
            scope: String::new(),
            expires_at: d.expires,
        })
    }

    /// Approves or denies the device behind `user_code` with the consent `secret`.
    pub async fn decide_device(
        &self,
        user_code: &str,
        client: &str,
        secret: &str,
        allow: bool,
    ) -> Result<(), Error> {
        self.device_policy()?;
        let cap = self.oidc()?.authorization.limits.json_bytes;
        self.device_client(client, &[user_code, client, secret])?;
        let user = normalize_device_user_code(user_code).ok_or_else(|| oauth("invalid_request"))?;
        validate_local_auth_challenge(secret).map_err(|_| oauth("invalid_grant"))?;
        let hash = self.digest(TokenKind::LocalAuthChallenge, secret)?;
        let user_hash = self.digest(TokenKind::DeviceUserCode, &user)?;
        let binding = self.consent_binding(&user)?;
        let key = [hash.clone().into()];
        let mut tx = self.db().write(self.deadline()).await?;
        let initial = Consent::decode(
            tx.one(&CONSENT, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
            &binding,
        )?;
        let username = tx
            .one(&USERNAME, &[initial.subject.as_str().into()])
            .await?
            .ok_or_else(|| oauth("invalid_grant"))?
            .take_text(0)?;
        current_principal(
            &mut tx,
            &initial.subject,
            &username,
            initial.revision,
            cap,
            true,
        )
        .await?
        .ok_or_else(|| oauth("invalid_grant"))?;
        let d = self.device(&mut tx, &BY_USER_LOCKED, &user_hash).await?;
        let current = Consent::decode(
            tx.one(&CONSENT_LOCKED, &key)
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?,
            &binding,
        )?;
        let now = now()?;
        if d.expires <= now {
            return Err(oauth("expired_token"));
        }
        if initial != current
            || d.status != "pending"
            || d.client != client
            || current.created < d.created
            || current.expires != d.expires
        {
            return Err(oauth("invalid_grant"));
        }
        let status = if allow { "approved" } else { "denied" };
        let decided = tx
            .exec(
                &DECIDE,
                &[
                    current.subject.as_str().into(),
                    current.revision.into(),
                    status.into(),
                    d.hash.into(),
                    now.into(),
                ],
            )
            .await?;
        if decided != 1 {
            return Err(oauth("invalid_grant"));
        }
        tx.exec(&DELETE_CONSENT, &key).await?;
        tx.commit().await
    }

    /// One device poll (RFC 8628 §3.4): an access token once approved, otherwise
    /// `authorization_pending`, `slow_down`, `access_denied` or `expired_token`. A
    /// decided or expired device code is deleted; polling faster than the interval
    /// lengthens it by five seconds.
    pub async fn poll_device(
        &self,
        client: &str,
        device: &str,
    ) -> Result<DeviceAccessToken, Error> {
        let policy = self.device_policy()?;
        let authorization = &self.oidc()?.authorization;
        let cap = authorization.limits.json_bytes;
        self.device_client(client, &[client, device])?;
        let suffix = device
            .strip_prefix("gb_dc_")
            .ok_or_else(|| oauth("invalid_grant"))?;
        validate_local_auth_challenge(suffix).map_err(|_| oauth("invalid_grant"))?;
        let hash = self.digest(TokenKind::DeviceCode, device)?;
        let mut tx = self.db().write(self.deadline()).await?;
        let initial = self.device(&mut tx, &BY_DEVICE, &hash).await?;
        // The user before the device row, the order every writer of a user follows.
        let principal = if initial.status == "approved" && initial.expires > now()? {
            let username = tx
                .one(&USERNAME, &[initial.subject.as_str().into()])
                .await?
                .ok_or_else(|| oauth("invalid_grant"))?
                .take_text(0)?;
            current_principal(
                &mut tx,
                &initial.subject,
                &username,
                initial.revision,
                cap,
                true,
            )
            .await?
        } else {
            None
        };
        let d = self.device(&mut tx, &BY_DEVICE_LOCKED, &hash).await?;
        if d.client != client {
            return Err(oauth("invalid_grant"));
        }
        let now = now()?;
        if d.expires > now
            && d.status == "approved"
            && (initial.subject != d.subject || initial.revision != d.revision)
        {
            // Approved while this poll waited: the next poll reads the current user.
            return Err(oauth("authorization_pending"));
        }
        let key = [d.hash.as_str().into()];
        let outcome = if d.expires <= now {
            tx.exec(&DELETE_DEVICE, &key).await?;
            Err(oauth("expired_token"))
        } else if d.status == "denied" {
            tx.exec(&DELETE_DEVICE, &key).await?;
            Err(oauth("access_denied"))
        } else if d
            .last_poll
            .is_some_and(|last| now - last < d.interval.saturating_mul(1_000_000))
        {
            let next = d.interval.checked_add(5).ok_or_else(malformed)?;
            tx.exec(
                &SLOW_DOWN,
                &[next.into(), now.into(), d.hash.as_str().into()],
            )
            .await?;
            Err(oauth("slow_down"))
        } else if d.status == "pending" {
            tx.exec(&POLLED, &[now.into(), d.hash.as_str().into()])
                .await?;
            Err(oauth("authorization_pending"))
        } else {
            let principal = principal.ok_or_else(|| oauth("invalid_grant"))?;
            let oidc_subject = self.oidc_subject(&principal)?;
            let expires_at =
                now.checked_add(policy.access_micros).ok_or_else(clock)? / 1_000_000 * 1_000_000;
            let jti = secret()?;
            let principal_json = serde_json::to_string(&principal).map_err(|_| malformed())?;
            within(&principal_json, cap)?;
            let token = NewToken {
                principal: &principal,
                oidc_subject: &oidc_subject,
                client_id: client,
                audience: &authorization.api_audience,
                resource: None,
                principal_json: &principal_json,
                scopes_json: "[]",
                family: "",
                auth_time: now,
                created_at: now,
            };
            let access = self.sign_access(&token, "", &jti, expires_at)?;
            token
                .insert(
                    &mut tx,
                    self.digest(TokenKind::OidcStoredAccess, &jti)?,
                    &jti,
                    "oidc_access",
                    expires_at,
                )
                .await?;
            tx.exec(&DELETE_DEVICE, &key).await?;
            Ok(DeviceAccessToken {
                access,
                scope: String::new(),
                issued_at: now,
                expires_at,
            })
        };
        tx.commit().await?;
        let token = outcome?;
        token.expires_in()?;
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_and_canonical_user_code() {
        assert!(
            DeviceAuthorizationPolicy::new(
                Duration::from_secs(600),
                Duration::from_secs(5),
                Duration::from_secs(600)
            )
            .is_ok()
        );
        for (ttl, poll, access) in [
            (299, 5, 600),
            (1801, 5, 600),
            (600, 0, 600),
            (600, 31, 600),
            (600, 5, 59),
            (600, 5, 3601),
        ] {
            assert!(
                DeviceAuthorizationPolicy::new(
                    Duration::from_secs(ttl),
                    Duration::from_secs(poll),
                    Duration::from_secs(access)
                )
                .is_err()
            );
        }
        assert!(
            DeviceAuthorizationPolicy::new(
                Duration::from_secs(600),
                Duration::from_millis(1500),
                Duration::from_secs(600)
            )
            .is_err()
        );
        assert_eq!(
            normalize_device_user_code(" abcd-2345 ").as_deref(),
            Some("ABCD2345")
        );
        for raw in [
            "",
            "ABCD1234",
            "ABCD234I",
            "ABCD234O",
            "ABCD23456",
            "ABCD 2345",
            "ＡBCD2345",
        ] {
            assert!(normalize_device_user_code(raw).is_none());
        }
    }
}
