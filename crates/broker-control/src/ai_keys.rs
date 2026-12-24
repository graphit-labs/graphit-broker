//! People's own AI credentials, kept for the Graphit Code servers they sign in to: an API key,
//! a subscription token or the login file an agent writes when its owner signs in.
//!
//! Every operation takes two authorities: the server's (a service identity granted `ai_keys`)
//! and the person's own access token. A person's token alone is not enough, because tokens
//! issued to other clients of theirs, such as web MCP connectors, also name the Broker API.
//! Credentials are sealed with AES-256-GCM for one owner and one provider; each person keeps one
//! per provider or agent account.
use crate::{Capability, Control, Error, Principal, admin_read::rfc3339, db::Sql, flow::now};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The longest secret accepted, in bytes: a login file. Keys and tokens are shorter.
pub const AI_KEY_MAX_BYTES: usize = 64 * 1024;
const TOKEN_MAX_BYTES: usize = 8 * 1024;
/// The most credentials one person may keep.
const MAX_KEYS: i64 = 32;
/// The secret's ending shown to its owner, in characters.
const HINT: usize = 4;

static LIST: Sql = Sql::new(
    "SELECT provider,kind,hint,updated_at FROM ai_credentials WHERE owner=$1 ORDER BY provider",
);
static SECRETS: Sql = Sql::new(
    "SELECT provider,kind,secret_ciphertext FROM ai_credentials WHERE owner=$1 ORDER BY provider",
);
static OTHERS: Sql =
    Sql::new("SELECT count(*) FROM ai_credentials WHERE owner=$1 AND provider<>$2");
static UPSERT: Sql = Sql::with_mysql(
    "INSERT INTO ai_credentials(owner,provider,kind,secret_ciphertext,hint,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6,$6) ON CONFLICT(owner,provider) DO UPDATE SET \
     kind=excluded.kind,secret_ciphertext=excluded.secret_ciphertext,hint=excluded.hint,\
     updated_at=excluded.updated_at",
    "INSERT INTO ai_credentials(owner,provider,kind,secret_ciphertext,hint,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6,$6) ON DUPLICATE KEY UPDATE kind=VALUES(kind),\
     secret_ciphertext=VALUES(secret_ciphertext),hint=VALUES(hint),updated_at=VALUES(updated_at)",
);
static DELETE: Sql = Sql::new("DELETE FROM ai_credentials WHERE owner=$1 AND provider=$2");
pub(crate) static DELETE_OWNED: Sql = Sql::new("DELETE FROM ai_credentials WHERE owner=$1");

/// What a stored secret is. Graphit Code decides which agent takes which kind, and how.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AiKeyKind {
    /// A provider's pay-per-use API key.
    ApiKey,
    /// A token an agent issues for its subscription (`claude setup-token`, a GitHub token).
    SubscriptionToken,
    /// The login file an agent writes when its owner signs in (Codex's `auth.json`), or the
    /// session it prints (`auggie token print`).
    AuthFile,
}
impl AiKeyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::SubscriptionToken => "subscription_token",
            Self::AuthFile => "auth_file",
        }
    }
    pub fn parse(value: &str) -> Result<Self, Error> {
        Ok(match value {
            "api_key" => Self::ApiKey,
            "subscription_token" => Self::SubscriptionToken,
            "auth_file" => Self::AuthFile,
            _ => {
                return Err(
                    Error::invalid("invalid_ai_key_kind", "invalid credential kind")
                        .on_field("kind", "invalid"),
                );
            }
        })
    }
    /// `secret` as stored, or why it is not one of this kind.
    fn normalize(self, secret: &str) -> Result<String, Error> {
        let invalid = || {
            Error::invalid("invalid_ai_key", "enter one credential of the chosen kind")
                .on_field("key", "invalid")
        };
        let secret = secret.trim();
        match self {
            Self::ApiKey | Self::SubscriptionToken => {
                let valid = !secret.is_empty()
                    && secret.len() <= TOKEN_MAX_BYTES
                    && secret.chars().all(|c| c.is_ascii_graphic());
                valid.then(|| secret.to_owned()).ok_or_else(invalid)
            }
            // The file as the agent wrote it (JSON for most, TOML for some); Graphit Code checks
            // its shape for the agent that takes it.
            Self::AuthFile => {
                let valid = !secret.is_empty()
                    && secret.len() <= AI_KEY_MAX_BYTES
                    && secret
                        .chars()
                        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
                valid.then(|| secret.to_owned()).ok_or_else(invalid)
            }
        }
    }
    /// What is ever shown of `secret`: the ending of a key or token, unless that would show more
    /// than a quarter of it; for a login file, the ending of its SHA-256, since its own ending is
    /// JSON punctuation.
    fn hint(self, secret: &str) -> String {
        match self {
            Self::AuthFile => {
                let digest = Sha256::digest(secret.as_bytes());
                digest[digest.len() - HINT / 2..]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            }
            Self::ApiKey | Self::SubscriptionToken if secret.len() >= HINT * 4 => {
                secret[secret.len() - HINT..].to_owned()
            }
            Self::ApiKey | Self::SubscriptionToken => String::new(),
        }
    }
}

/// A stored credential as its owner sees it: never the secret.
pub struct AiKeyView {
    pub provider: String,
    pub kind: AiKeyKind,
    /// See [`AiKeyKind::hint`]; empty for a key too short to show any.
    pub hint: String,
    pub updated_at: String,
}
/// A stored credential, for one agent run.
pub struct AiKeySecret {
    pub provider: String,
    pub kind: AiKeyKind,
    pub key: Zeroizing<String>,
}
broker_security::redacted!(AiKeySecret);

/// The person whose credentials a request may use, proven by [`Control::ai_key_owner`].
pub struct AiKeyOwner(String);
broker_security::redacted!(AiKeyOwner);

fn unavailable(error: Error) -> Error {
    error.context("ai_keys_unavailable")
}
fn sealing() -> Error {
    Error::unavailable("ai_keys_unavailable", "AI credentials are unavailable")
}
/// A provider or agent account slug. Graphit Code knows them; the Broker only stores them.
fn provider(value: &str) -> Result<&str, Error> {
    let valid = !value.is_empty()
        && value.len() <= 32
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    valid.then_some(value).ok_or_else(|| {
        Error::invalid("invalid_provider", "invalid AI provider").on_field("provider", "invalid")
    })
}
/// A kind read back from the database.
fn stored_kind(value: &str) -> Result<AiKeyKind, Error> {
    AiKeyKind::parse(value)
        .map_err(|_| Error::internal("ai_keys_unavailable", "unknown credential kind"))
}

impl Control {
    /// The owner of `user`, a person's Broker access JWT, for `server`, a service identity
    /// that holds `ai_keys`.
    pub async fn ai_key_owner(&self, server: &Principal, user: &str) -> Result<AiKeyOwner, Error> {
        if !server.is_service() {
            return Err(Error::denied());
        }
        self.authorize(server, None, Capability::AiKeys).await?;
        let accept = crate::Accept {
            native: true,
            ..crate::Accept::default()
        };
        let person = self.authenticate(user, &accept).await.map_err(|e| {
            if e.code == "unauthenticated" {
                Error::unauthenticated("user_unauthenticated", "the person's token is not valid")
            } else {
                e
            }
        })?;
        Ok(AiKeyOwner(person.subject().to_owned()))
    }

    pub async fn ai_keys(&self, owner: &AiKeyOwner) -> Result<Vec<AiKeyView>, Error> {
        let mut tx = self.db().read(self.deadline()).await.map_err(unavailable)?;
        let rows = tx
            .all(&LIST, &[owner.0.as_str().into()])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        rows.into_iter()
            .map(|mut row| {
                Ok(AiKeyView {
                    provider: row.take_text(0)?,
                    kind: stored_kind(row.text(1)?)?,
                    hint: row.take_text(2)?,
                    updated_at: rfc3339(row.int(3)?).ok_or_else(Error::clock)?,
                })
            })
            .collect()
    }

    /// Every key of `owner`, decrypted. A key sealed under another pepper is
    /// `ai_key_unreadable`: its owner has to save it again.
    pub async fn ai_key_secrets(&self, owner: &AiKeyOwner) -> Result<Vec<AiKeySecret>, Error> {
        let mut tx = self.db().read(self.deadline()).await.map_err(unavailable)?;
        let rows = tx
            .all(&SECRETS, &[owner.0.as_str().into()])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        let protector = self.digester().ai_keys().map_err(|_| sealing())?;
        rows.into_iter()
            .map(|mut row| {
                let provider = row.take_text(0)?;
                let kind = stored_kind(row.text(1)?)?;
                let key = protector
                    .open(&owner.0, &provider, row.text(2)?)
                    .map_err(|_| {
                        Error::conflict(
                            "ai_key_unreadable",
                            "a stored AI credential cannot be decrypted; save it again",
                        )
                    })?;
                Ok(AiKeySecret {
                    provider,
                    kind,
                    key,
                })
            })
            .collect()
    }

    pub async fn set_ai_key(
        &self,
        owner: &AiKeyOwner,
        name: &str,
        kind: AiKeyKind,
        secret: &str,
    ) -> Result<(), Error> {
        let name = provider(name)?;
        let key = Zeroizing::new(kind.normalize(secret)?);
        let key = key.as_str();
        let sealed = self
            .digester()
            .ai_keys()
            .and_then(|protector| protector.seal(&owner.0, name, key))
            .map_err(|_| sealing())?;
        let mut tx = self
            .db()
            .write(self.deadline())
            .await
            .map_err(unavailable)?;
        let others = tx
            .one(&OTHERS, &[owner.0.as_str().into(), name.into()])
            .await
            .map_err(unavailable)?
            .ok_or_else(sealing)?
            .int(0)?;
        if others >= MAX_KEYS {
            return Err(Error::conflict("too_many_ai_keys", "too many stored keys"));
        }
        tx.exec(
            &UPSERT,
            &[
                owner.0.as_str().into(),
                name.into(),
                kind.as_str().into(),
                sealed.as_str().into(),
                kind.hint(key).into(),
                now()?.into(),
            ],
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
    }

    /// Deletes one key; deleting a key that is not there succeeds.
    pub async fn delete_ai_key(&self, owner: &AiKeyOwner, name: &str) -> Result<(), Error> {
        let name = provider(name)?;
        let mut tx = self
            .db()
            .write(self.deadline())
            .await
            .map_err(unavailable)?;
        tx.exec(&DELETE, &[owner.0.as_str().into(), name.into()])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_are_slugs_and_hints_show_little() {
        for ok in ["openai", "zai-coding-plan", "x1"] {
            assert!(provider(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(33);
        for bad in ["", "OpenAI", "1x", "a/b", "a_b", "a\0b", &long] {
            assert!(provider(bad).is_err(), "{bad}");
        }
        assert_eq!(AiKeyKind::ApiKey.hint("sk-ant-0123456789"), "6789");
        assert_eq!(AiKeyKind::SubscriptionToken.hint("short-key"), "");
        let file = AiKeyKind::AuthFile.hint("{\"tokens\":{\"access_token\":\"secret\"}}");
        assert_eq!(file.len(), 4);
        assert!(file.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn each_kind_takes_its_own_shape() {
        use AiKeyKind::*;
        for kind in [ApiKey, SubscriptionToken, AuthFile] {
            assert_eq!(AiKeyKind::parse(kind.as_str()).unwrap(), kind);
        }
        assert!(AiKeyKind::parse("password").is_err());
        assert_eq!(ApiKey.normalize("  sk-1\n").unwrap(), "sk-1");
        for bad in ["", "two words", "sk-é", "a\nb"] {
            assert!(SubscriptionToken.normalize(bad).is_err(), "{bad}");
        }
        assert!(ApiKey.normalize(&"k".repeat(TOKEN_MAX_BYTES + 1)).is_err());
        assert_eq!(
            AuthFile.normalize("\n{\n  \"a\": 1\n}\n").unwrap(),
            "{\n  \"a\": 1\n}"
        );
        assert!(
            AuthFile
                .normalize("token = \"x\"\r\n\tname = \"é\"")
                .is_ok()
        );
        for bad in ["", " \n", "a\0b", "a\u{1b}b"] {
            assert!(AuthFile.normalize(bad).is_err(), "{bad:?}");
        }
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(AI_KEY_MAX_BYTES));
        assert!(AuthFile.normalize(&big).is_err());
    }
}
