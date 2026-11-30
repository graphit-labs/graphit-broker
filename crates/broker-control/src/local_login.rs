//! Local sign-in for administration, OAuth authorization and device approval.
//!
//! A login starts with a username and password ([`LocalLogin::password`]) and then walks
//! the stages the user still owes: a mandatory password change, TOTP enrolment or a TOTP
//! (or recovery) code. Each pending stage is a stored challenge bound to the browser flow
//! that started it. Argon2id runs on the bounded password workers outside any database
//! transaction; the transaction after it re-reads the user and only proceeds when nothing
//! changed in between.
use crate::{
    CompletedLocalLogin, Control, LocalAuthPolicy, LocalAuthStage, LocalAuthStep,
    LocalCaptchaChallenge, LocalMfaAttemptLimiter, LocalPasswordAdmission, LocalPasswordEngine,
    LoginError, PendingLocalAuth,
    db::{self, Row, Sql, Tx},
    error::Error,
    flow::now,
    identity::{safe_identity_segment, valid_identity_subject},
    local_captcha::CaptchaFailure,
    local_users::{self, Key, LocalUserRow},
};
use broker_security::{
    CredentialDigest, LOCAL_PASSWORD_MAX_BYTES, LocalAuthBinding, LocalAuthPurpose,
    LocalMfaProtector, LocalRecoveryCodes, TokenKind, new_local_auth_challenge,
    normalize_local_recovery_code, validate_local_auth_challenge,
};
use broker_store::time::TimestampMicros;
use std::{fmt, sync::Arc};
use zeroize::Zeroizing;

/// The password workers, admission, TOTP keys and login policy of one server.
pub struct LocalLogin {
    engine: Arc<LocalPasswordEngine>,
    admission: LocalPasswordAdmission,
    mfa: LocalMfaProtector,
    policy: LocalAuthPolicy,
    limiter: LocalMfaAttemptLimiter,
}
impl fmt::Debug for LocalLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalLogin([REDACTED])")
    }
}

pub(crate) fn purpose_sql(purpose: LocalAuthPurpose) -> &'static str {
    match purpose {
        LocalAuthPurpose::AdminLogin => "admin-login",
        LocalAuthPurpose::OauthAuthorize => "oauth-authorize",
        LocalAuthPurpose::DeviceApprove => "device-approve",
    }
}
fn crypto<E>(_: E) -> LoginError {
    LoginError::Failed(Error::internal("mfa", "local MFA is unavailable"))
}
fn valid_new_password(password: &str) -> bool {
    password.len() <= LOCAL_PASSWORD_MAX_BYTES && password.chars().count() >= 15
}

static CHALLENGE: Sql = Sql::new(
    "SELECT challenge_hash,subject,local_user_revision,purpose,binding_hash,stage,\
     secret_ciphertext,expires_at,created_at FROM local_auth_challenges WHERE challenge_hash=$1",
);
static CHALLENGE_LOCKED: Sql = Sql::new(
    "SELECT challenge_hash,subject,local_user_revision,purpose,binding_hash,stage,\
     secret_ciphertext,expires_at,created_at FROM local_auth_challenges WHERE challenge_hash=$1 \
     FOR UPDATE",
);
static CLEAR_CHALLENGES: Sql =
    Sql::new("DELETE FROM local_auth_challenges WHERE subject=$1 AND purpose=$2");
static INSERT_CHALLENGE: Sql = Sql::new(
    "INSERT INTO local_auth_challenges(challenge_hash,subject,local_user_revision,purpose,\
     binding_hash,stage,secret_ciphertext,expires_at,created_at) \
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
);
static DELETE_CHALLENGE: Sql = Sql::new(
    "DELETE FROM local_auth_challenges WHERE challenge_hash=$1 AND local_user_revision=$2",
);
static FACTOR: Sql = Sql::new(
    "SELECT secret_ciphertext,last_totp_step,confirmed_at FROM local_mfa WHERE subject=$1",
);
static FACTOR_LOCKED: Sql = Sql::new(
    "SELECT secret_ciphertext,last_totp_step,confirmed_at FROM local_mfa WHERE subject=$1 \
     FOR UPDATE",
);
static ORPHAN_CODES: Sql =
    Sql::new("SELECT code_hash FROM local_mfa_recovery_codes WHERE subject=$1");
static CHANGE_PASSWORD: Sql = Sql::new(
    "UPDATE local_users SET password_hash=$1,password_change_required=0,revision=$2,updated_at=$3 \
     WHERE subject=$4 AND revision=$5 AND password_change_required=1",
);
static ENROLL_REVISION: Sql = Sql::new(
    "UPDATE local_users SET revision=$1,updated_at=$2 WHERE subject=$3 AND revision=$4 \
     AND password_change_required=0",
);
static INSERT_FACTOR: Sql = Sql::new(
    "INSERT INTO local_mfa(subject,secret_ciphertext,last_totp_step,confirmed_at) \
     VALUES($1,$2,$3,$4)",
);
static INSERT_CODE: Sql =
    Sql::new("INSERT INTO local_mfa_recovery_codes(subject,code_hash,created_at) VALUES($1,$2,$3)");
static ADVANCE_STEP: Sql = Sql::new(
    "UPDATE local_mfa SET last_totp_step=$1 WHERE subject=$2 AND last_totp_step=$3 \
     AND last_totp_step<$1",
);
static USE_CODE: Sql =
    Sql::new("DELETE FROM local_mfa_recovery_codes WHERE subject=$1 AND code_hash=$2");
static REVOKE_TOKENS: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE subject=$2 AND local_user_revision>=1 \
     AND revoked_at IS NULL",
);
static AUTH_REQUESTS: Sql = Sql::new(
    "SELECT request_hash,request_json FROM oidc_auth_requests WHERE identity_subject=$1 \
     FOR UPDATE",
);
static DELETE_AUTH_REQUEST: Sql =
    Sql::new("DELETE FROM oidc_auth_requests WHERE request_hash=$1 AND identity_subject=$2");
static ALL_CHALLENGES: Sql = Sql::new("DELETE FROM local_auth_challenges WHERE subject=$1");
static DEVICE_CODES: Sql = Sql::new("DELETE FROM oauth_device_codes WHERE subject=$1");

/// The challenge row `hash` names, through `sql` (plain or locking).
async fn read_challenge(
    tx: &mut Tx,
    sql: &'static Sql,
    hash: &str,
) -> Result<Challenge, LoginError> {
    tx.one(sql, &[hash.into()])
        .await?
        .map(Challenge::decode)
        .transpose()?
        .ok_or(LoginError::Denied)
}
/// A stored challenge row.
#[derive(Eq, PartialEq)]
struct Challenge {
    hash: String,
    subject: String,
    revision: i64,
    purpose: String,
    binding: String,
    stage: LocalAuthStage,
    cipher: Zeroizing<String>,
    expires: i64,
    created: i64,
}
impl Challenge {
    fn decode(mut row: Row) -> Result<Self, LoginError> {
        let stage = LocalAuthStage::parse(row.text(5)?).ok_or(LoginError::Denied)?;
        let challenge = Self {
            cipher: Zeroizing::new(row.take_text(6)?),
            hash: row.take_text(0)?,
            subject: row.take_text(1)?,
            revision: row.int(2)?,
            purpose: row.take_text(3)?,
            binding: row.take_text(4)?,
            stage,
            expires: row.int(7)?,
            created: row.int(8)?,
        };
        let valid = valid_identity_subject(&challenge.subject, 512)
            && challenge.revision >= 1
            && challenge.created > 0
            && challenge.expires > challenge.created
            && (challenge.stage == LocalAuthStage::Enrollment) == (challenge.cipher.len() == 90)
            && (challenge.stage == LocalAuthStage::Enrollment || challenge.cipher.is_empty());
        if valid {
            Ok(challenge)
        } else {
            Err(LoginError::Denied)
        }
    }
}

impl LocalLogin {
    pub fn new(
        engine: Arc<LocalPasswordEngine>,
        admission: LocalPasswordAdmission,
        mfa: LocalMfaProtector,
        policy: LocalAuthPolicy,
        limiter: LocalMfaAttemptLimiter,
    ) -> Result<Self, Error> {
        if !admission.matches_engine(&engine) {
            return Err(Error::invalid(
                "configuration",
                "password admission must share the password engine",
            ));
        }
        Ok(Self {
            engine,
            admission,
            mfa,
            policy,
            limiter,
        })
    }
    /// Whether a completed login must have verified a second factor.
    pub fn mfa_required(&self) -> bool {
        self.policy.required
    }
    pub fn challenge(&self, purpose: LocalAuthPurpose) -> Option<LocalCaptchaChallenge> {
        self.admission.challenge(purpose)
    }
    /// The CAPTCHA the next password attempt would need at the current load, if any.
    pub fn next_password_challenge(
        &self,
        purpose: LocalAuthPurpose,
    ) -> Result<Option<LocalCaptchaChallenge>, Error> {
        self.admission.next_password_challenge(purpose)
    }
    pub fn stop_admission(&self) {
        self.admission.close();
    }
    /// Stops new work and waits for running password workers; call before closing the
    /// database.
    pub async fn close(&self) {
        self.stop_admission();
        self.engine.close().await;
    }

    /// The first step: check `username` and `password` and start the stages the user owes.
    pub async fn password(
        &self,
        control: &Control,
        username: &str,
        password: &str,
        captcha: Option<&str>,
        binding: LocalAuthBinding<'_>,
    ) -> Result<LocalAuthStep, LoginError> {
        let username = username.trim();
        if !safe_identity_segment(username, 128)
            || password.is_empty()
            || password.len() > LOCAL_PASSWORD_MAX_BYTES
        {
            return Err(LoginError::Denied);
        }
        let deadline = control.deadline();
        let (lease, occupancy) = self.admission.admit(Some(username), deadline)?;
        if self.admission.captcha.required(occupancy) {
            let purpose = binding.purpose();
            self.admission
                .captcha
                .verify(purpose, captcha, deadline)
                .await
                .map_err(|failure| match failure {
                    CaptchaFailure::Failed(error) => LoginError::Failed(error),
                    CaptchaFailure::Required => match self.admission.challenge(purpose) {
                        Some(challenge) => LoginError::CaptchaRequired(challenge),
                        None => LoginError::Denied,
                    },
                })?;
        }
        let mut tx = control.db().read(deadline).await?;
        let initial = local_users::read(&mut tx, Key::Username(username), false).await?;
        tx.commit().await?;
        let initial = initial.filter(|user| user.enabled && user.human());
        let matched = self
            .engine
            .verify_admitted(
                password,
                initial.as_ref().map(|user| user.password_hash.as_str()),
                Arc::clone(&lease),
                deadline,
            )
            .await?;
        let Some(initial) = initial.filter(|_| matched) else {
            lease.incorrect();
            return Err(LoginError::Denied);
        };
        let mut tx = control.db().write(control.deadline()).await?;
        let current = local_users::read(&mut tx, Key::Subject(&initial.subject), true)
            .await?
            .filter(|user| {
                user.enabled
                    && user.human()
                    && user.username == initial.username
                    && user.revision == initial.revision
                    && user.password_hash == initial.password_hash
            })
            .ok_or(LoginError::Denied)?;
        let step = self.advance(control, &mut tx, &current, binding).await?;
        tx.commit().await?;
        lease.succeeded();
        Ok(step)
    }

    /// Replaces a password the user must change, then continues the login.
    pub async fn change_password(
        &self,
        control: &Control,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        new_password: &str,
    ) -> Result<LocalAuthStep, LoginError> {
        if !valid_new_password(new_password) {
            return Err(LoginError::InvalidPassword);
        }
        let deadline = control.deadline();
        let (lease, _) = self.admission.admit(None, deadline)?;
        let hash = self.challenge_hash(control, raw)?;
        let mut tx = control.db().read(deadline).await?;
        let (challenge, user) = self
            .pending(control, &mut tx, &hash, raw, binding, false)
            .await?;
        tx.commit().await?;
        if challenge.stage != LocalAuthStage::PasswordChange || !user.password_change_required {
            return Err(LoginError::Denied);
        }
        let unchanged = self
            .engine
            .verify_admitted(
                new_password,
                Some(user.password_hash.as_str()),
                Arc::clone(&lease),
                deadline,
            )
            .await?;
        if unchanged {
            return Err(LoginError::InvalidPassword);
        }
        let new_hash = self
            .engine
            .hash_admitted(new_password, Arc::clone(&lease), deadline)
            .await?;
        let mut tx = control.db().write(control.deadline()).await?;
        let (locked, mut current) = self
            .pending(control, &mut tx, &hash, raw, binding, true)
            .await?;
        if locked != challenge
            || current.revision != user.revision
            || current.password_hash != user.password_hash
            || !current.password_change_required
        {
            return Err(LoginError::Denied);
        }
        let now = now()?;
        let revision = current.revision + 1;
        let changed = tx
            .exec(
                &CHANGE_PASSWORD,
                &[
                    new_hash.as_str().into(),
                    revision.into(),
                    now.into(),
                    current.subject.as_str().into(),
                    current.revision.into(),
                ],
            )
            .await?;
        if changed != 1 {
            return Err(LoginError::Denied);
        }
        let device = matches!(binding.purpose(), LocalAuthPurpose::DeviceApprove);
        invalidate_local_user(&mut tx, &current.subject, device, now).await?;
        current.revision = revision;
        current.password_change_required = false;
        let step = self.advance(control, &mut tx, &current, binding).await?;
        tx.commit().await?;
        Ok(step)
    }

    /// Checks a TOTP code (or, at the MFA stage, a recovery code). Enrolment stores the
    /// factor and returns fresh recovery codes once. A wrong code keeps the stage pending.
    pub async fn mfa(
        &self,
        control: &Control,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        code: &str,
    ) -> Result<LocalAuthStep, LoginError> {
        if code.len() > 64 {
            return Err(LoginError::Denied);
        }
        let hash = self.challenge_hash(control, raw)?;
        let mut tx = control.db().write(control.deadline()).await?;
        let (challenge, mut user) = self
            .pending(control, &mut tx, &hash, raw, binding, true)
            .await?;
        if challenge.stage == LocalAuthStage::PasswordChange || user.password_change_required {
            return Err(LoginError::Denied);
        }
        let factor = tx
            .one(&FACTOR_LOCKED, &[user.subject.as_str().into()])
            .await?;
        let (cipher, last_step) = match (challenge.stage, factor) {
            (LocalAuthStage::Enrollment, None) => {
                // Recovery codes without a factor would be a half-written enrolment.
                if tx
                    .one(&ORPHAN_CODES, &[user.subject.as_str().into()])
                    .await?
                    .is_some()
                {
                    return Err(LoginError::Denied);
                }
                (challenge.cipher.clone(), -1)
            }
            (LocalAuthStage::Mfa, Some(mut row)) => {
                let step = row.int(1)?;
                if step < 0 || row.int(2)? <= 0 || row.text(0)?.len() != 90 {
                    return Err(LoginError::Denied);
                }
                (Zeroizing::new(row.take_text(0)?), step)
            }
            _ => return Err(LoginError::Denied),
        };
        let mut attempt = self.limiter.admit(&user.subject)?;
        let now = now()?;
        let seconds = u64::try_from(now / 1_000_000).map_err(db::corrupt)?;
        let accepted = self
            .mfa
            .verify(&user.subject, &cipher, code, seconds, last_step)
            .map_err(crypto)?;
        let subject = user.subject.clone();
        let mut recovery_codes = None;
        let verified = match (challenge.stage, accepted) {
            (LocalAuthStage::Enrollment, Some(step)) => {
                let revision = user.revision + 1;
                let changed = tx
                    .exec(
                        &ENROLL_REVISION,
                        &[
                            revision.into(),
                            now.into(),
                            subject.as_str().into(),
                            user.revision.into(),
                        ],
                    )
                    .await?;
                if changed != 1 {
                    return Err(LoginError::Denied);
                }
                let cipher = self.mfa.reencrypt(&subject, &cipher).map_err(crypto)?;
                tx.exec(
                    &INSERT_FACTOR,
                    &[
                        subject.as_str().into(),
                        cipher.as_str().into(),
                        step.into(),
                        now.into(),
                    ],
                )
                .await?;
                let codes = LocalRecoveryCodes::generate().map_err(crypto)?;
                for code in codes.iter() {
                    let normalized =
                        normalize_local_recovery_code(code).ok_or_else(|| crypto(()))?;
                    let digest = control
                        .digester()
                        .recovery(subject.as_bytes(), normalized.as_bytes())
                        .map_err(crypto)?
                        .to_sql_hex();
                    tx.exec(
                        &INSERT_CODE,
                        &[subject.as_str().into(), digest.into(), now.into()],
                    )
                    .await?;
                }
                let device = matches!(binding.purpose(), LocalAuthPurpose::DeviceApprove);
                invalidate_local_user(&mut tx, &subject, device, now).await?;
                user.revision = revision;
                recovery_codes = Some(codes);
                true
            }
            (LocalAuthStage::Enrollment, None) => false,
            (_, Some(step)) => {
                let changed = tx
                    .exec(
                        &ADVANCE_STEP,
                        &[step.into(), subject.as_str().into(), last_step.into()],
                    )
                    .await?;
                if changed != 1 {
                    return Err(LoginError::Denied);
                }
                true
            }
            (_, None) => match normalize_local_recovery_code(code) {
                Some(normalized) => {
                    let digest = control
                        .digester()
                        .recovery(subject.as_bytes(), normalized.as_bytes())
                        .map_err(crypto)?
                        .to_sql_hex();
                    tx.exec(&USE_CODE, &[subject.as_str().into(), digest.into()])
                        .await?
                        == 1
                }
                None => false,
            },
        };
        if !verified {
            let enrollment = if challenge.stage == LocalAuthStage::Enrollment {
                Some(
                    self.mfa
                        .load(&subject, &cipher, &self.policy.issuer_label, &user.username)
                        .map_err(crypto)?,
                )
            } else {
                None
            };
            tx.commit().await?;
            attempt.failure()?;
            return Ok(LocalAuthStep::Pending(PendingLocalAuth {
                stage: challenge.stage,
                challenge: Zeroizing::new(raw.to_owned()),
                enrollment,
            }));
        }
        if challenge.stage == LocalAuthStage::Mfa
            && tx
                .exec(
                    &DELETE_CHALLENGE,
                    &[hash.as_str().into(), user.revision.into()],
                )
                .await?
                != 1
        {
            return Err(LoginError::Denied);
        }
        tx.commit().await?;
        attempt.success()?;
        Ok(LocalAuthStep::Complete(CompletedLocalLogin {
            username: user.username,
            subject,
            revision: user.revision,
            observed_at: TimestampMicros::new(now).map_err(db::corrupt)?,
            purpose: binding.purpose(),
            binding: self.binding(control, binding)?,
            factor_verified: true,
            recovery_codes,
        }))
    }

    /// Reloads a pending stage, e.g. to show the enrolment QR code again.
    pub async fn load(
        &self,
        control: &Control,
        raw: &str,
        binding: LocalAuthBinding<'_>,
    ) -> Result<PendingLocalAuth, LoginError> {
        let hash = self.challenge_hash(control, raw)?;
        let mut tx = control.db().read(control.deadline()).await?;
        let (challenge, user) = self
            .pending(control, &mut tx, &hash, raw, binding, false)
            .await?;
        let factor = tx
            .one(&FACTOR, &[user.subject.as_str().into()])
            .await?
            .is_some();
        tx.commit().await?;
        let consistent = match challenge.stage {
            LocalAuthStage::PasswordChange => user.password_change_required,
            LocalAuthStage::Mfa => !user.password_change_required && factor,
            LocalAuthStage::Enrollment => !user.password_change_required && !factor,
        };
        if !consistent {
            return Err(LoginError::Denied);
        }
        let enrollment = match challenge.stage {
            LocalAuthStage::Enrollment => Some(
                self.mfa
                    .load(
                        &user.subject,
                        &challenge.cipher,
                        &self.policy.issuer_label,
                        &user.username,
                    )
                    .map_err(crypto)?,
            ),
            _ => None,
        };
        Ok(PendingLocalAuth {
            stage: challenge.stage,
            challenge: Zeroizing::new(raw.to_owned()),
            enrollment,
        })
    }

    fn challenge_hash(&self, control: &Control, raw: &str) -> Result<String, LoginError> {
        validate_local_auth_challenge(raw).map_err(|_| LoginError::Denied)?;
        Ok(control
            .digester()
            .token(TokenKind::LocalAuthChallenge, raw.as_bytes())
            .map_err(|_| LoginError::Denied)?
            .to_sql_hex())
    }
    fn binding(
        &self,
        control: &Control,
        binding: LocalAuthBinding<'_>,
    ) -> Result<CredentialDigest, LoginError> {
        control
            .digester()
            .local_auth_binding(binding)
            .map_err(|_| LoginError::Denied)
    }

    /// The live challenge `raw` names for this browser binding, and its current user.
    /// With `lock`, both rows are locked in the order of the local invalidators: the user,
    /// then its challenge (read unlocked first, then re-read `FOR UPDATE`).
    async fn pending(
        &self,
        control: &Control,
        tx: &mut Tx,
        hash: &str,
        raw: &str,
        binding: LocalAuthBinding<'_>,
        lock: bool,
    ) -> Result<(Challenge, LocalUserRow), LoginError> {
        let challenge = read_challenge(tx, &CHALLENGE, hash).await?;
        let now = now()?;
        let digester = control.digester();
        let matches = challenge.purpose == purpose_sql(binding.purpose())
            && challenge.created <= now
            && challenge.expires > now
            && CredentialDigest::parse_sql_hex(&challenge.hash).is_ok_and(|digest| {
                digester
                    .verify_token(TokenKind::LocalAuthChallenge, raw.as_bytes(), &digest)
                    .is_ok()
            })
            && CredentialDigest::parse_sql_hex(&challenge.binding)
                .is_ok_and(|digest| digester.verify_local_auth_binding(binding, &digest).is_ok());
        if !matches {
            return Err(LoginError::Denied);
        }
        let user = local_users::read(tx, Key::Subject(&challenge.subject), lock)
            .await?
            .filter(|user| user.enabled && user.human() && user.revision == challenge.revision)
            .ok_or(LoginError::Denied)?;
        if lock && read_challenge(tx, &CHALLENGE_LOCKED, hash).await? != challenge {
            return Err(LoginError::Denied);
        }
        Ok((challenge, user))
    }

    /// Completes the login, or stores the challenge for the next stage the user owes.
    async fn advance(
        &self,
        control: &Control,
        tx: &mut Tx,
        user: &LocalUserRow,
        binding: LocalAuthBinding<'_>,
    ) -> Result<LocalAuthStep, LoginError> {
        let factor = tx
            .one(&FACTOR, &[user.subject.as_str().into()])
            .await?
            .is_some();
        let stage = if user.password_change_required {
            LocalAuthStage::PasswordChange
        } else if !self.policy.required {
            return Ok(LocalAuthStep::Complete(CompletedLocalLogin {
                username: user.username.clone(),
                subject: user.subject.clone(),
                revision: user.revision,
                observed_at: TimestampMicros::new(now()?).map_err(db::corrupt)?,
                purpose: binding.purpose(),
                binding: self.binding(control, binding)?,
                factor_verified: false,
                recovery_codes: None,
            }));
        } else if factor {
            LocalAuthStage::Mfa
        } else {
            LocalAuthStage::Enrollment
        };
        let (cipher, enrollment) = match stage {
            LocalAuthStage::Enrollment => {
                let (cipher, enrollment) = self
                    .mfa
                    .prepare(&user.subject, &self.policy.issuer_label, &user.username)
                    .map_err(crypto)?
                    .into_parts();
                (cipher, Some(enrollment))
            }
            _ => (Zeroizing::new(String::new()), None),
        };
        let raw = new_local_auth_challenge().map_err(crypto)?;
        let hash = control
            .digester()
            .token(TokenKind::LocalAuthChallenge, raw.as_bytes())
            .map_err(crypto)?
            .to_sql_hex();
        let now = now()?;
        let ttl = i64::try_from(self.policy.challenge_ttl.as_micros()).map_err(db::corrupt)?;
        let purpose = purpose_sql(binding.purpose());
        tx.exec(
            &CLEAR_CHALLENGES,
            &[user.subject.as_str().into(), purpose.into()],
        )
        .await?;
        tx.exec(
            &INSERT_CHALLENGE,
            &[
                hash.into(),
                user.subject.as_str().into(),
                user.revision.into(),
                purpose.into(),
                self.binding(control, binding)?.to_sql_hex().into(),
                stage.sql().into(),
                cipher.as_str().into(),
                (now + ttl).into(),
                now.into(),
            ],
        )
        .await?;
        Ok(LocalAuthStep::Pending(PendingLocalAuth {
            stage,
            challenge: raw,
            enrollment,
        }))
    }
}

/// Revokes a local user's tokens, pending local logins, non-federated OAuth requests and,
/// unless `preserve_device`, their device codes. Runs whenever the user's credentials or
/// identity change.
pub(crate) async fn invalidate_local_user(
    tx: &mut Tx,
    subject: &str,
    preserve_device: bool,
    now: i64,
) -> Result<(), Error> {
    tx.exec(&REVOKE_TOKENS, &[now.into(), subject.into()])
        .await?;
    for row in tx.all(&AUTH_REQUESTS, &[subject.into()]).await? {
        let json = Zeroizing::new(row.text(1)?.to_owned());
        if !preserve_federated_request(&json)? {
            tx.exec(&DELETE_AUTH_REQUEST, &[row.text(0)?.into(), subject.into()])
                .await?;
        }
    }
    tx.exec(&ALL_CHALLENGES, &[subject.into()]).await?;
    if !preserve_device {
        tx.exec(&DEVICE_CODES, &[subject.into()]).await?;
    }
    Ok(())
}

// Only the fields that decide invalidation; the request itself is never authority.
#[derive(serde::Deserialize)]
struct AuthorizationInvalidation<'a> {
    #[serde(borrow)]
    format: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    phase: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    principal: InvalidationPrincipal<'a>,
}
#[derive(serde::Deserialize)]
struct InvalidationPrincipal<'a> {
    #[serde(borrow)]
    issuer: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    auth_method: std::borrow::Cow<'a, str>,
    local_user_revision: i64,
}
/// Whether a stored OAuth request was authorized by an upstream login (and so survives a
/// local credential change). Malformed JSON is a storage error.
pub(crate) fn preserve_federated_request(raw: &str) -> Result<bool, Error> {
    // Validate all syntax even when the projection fails early on shape.
    let mut syntax = serde_json::Deserializer::from_str(raw);
    <serde::de::IgnoredAny as serde::Deserialize>::deserialize(&mut syntax)
        .map_err(|_| Error::storage())?;
    syntax.end().map_err(|_| Error::storage())?;
    Ok(
        serde_json::from_str::<AuthorizationInvalidation<'_>>(raw).is_ok_and(|p| {
            p.format == "rust-broker-authorization-v1"
                && p.phase == "authorized"
                && p.principal.issuer != "local"
                && crate::oidc_principal::canonical(p.principal.issuer.as_ref())
                && p.principal.auth_method == "oidc"
                && p.principal.local_user_revision == 0
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn only_authorized_federated_requests_survive_local_invalidation() {
        let value = json!({"format":"rust-broker-authorization-v1","phase":"authorized","principal":{"issuer":"https://issuer.example","auth_method":"oidc","local_user_revision":0},"state":"state\0","nonce":"nonce\0"});
        assert!(preserve_federated_request(&value.to_string()).unwrap());
        for raw in ["{}", "[]", "null", r#"{"principal":null}"#] {
            assert!(!preserve_federated_request(raw).unwrap());
        }
        for raw in ["{", "{}{}", r#"{"format":1,"ignored":[}"#] {
            assert_eq!(preserve_federated_request(raw).unwrap_err().code, "storage");
        }
        for (field, replacement) in [
            ("issuer", json!("local")),
            ("issuer", json!("")),
            ("auth_method", json!("local-token")),
            ("local_user_revision", json!(1)),
            ("local_user_revision", json!("0")),
            ("local_user_revision", json!(0.0)),
        ] {
            let mut wrong = value.clone();
            wrong["principal"][field] = replacement;
            assert!(!preserve_federated_request(&wrong.to_string()).unwrap());
        }
        let duplicate = r#"{"format":"rust-broker-authorization-v1","format":"rust-broker-authorization-v1","phase":"authorized","principal":{"issuer":"https://issuer.example","auth_method":"oidc","local_user_revision":0}}"#;
        assert!(!preserve_federated_request(duplicate).unwrap());
    }
}
