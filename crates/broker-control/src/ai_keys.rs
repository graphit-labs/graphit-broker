//! People's own AI provider keys, kept for the Graphit Code servers they sign in to.
//!
//! Every operation takes two authorities: the server's (a service identity granted `ai_keys`)
//! and the person's own access token. A person's token alone is not enough, because tokens
//! issued to other clients of theirs, such as web MCP connectors, also name the Broker API.
//! Keys are sealed with AES-256-GCM for one owner and one provider.
use crate::{Capability, Control, Error, Principal, admin_read::rfc3339, db::Sql, flow::now};
use zeroize::Zeroizing;

/// The longest key accepted, in bytes.
pub const AI_KEY_MAX_BYTES: usize = 4096;
/// The most keys one person may keep.
const MAX_KEYS: i64 = 32;
/// The key's ending shown to its owner, in characters.
const HINT: usize = 4;

static LIST: Sql = Sql::new(
    "SELECT provider,hint,updated_at FROM ai_provider_keys WHERE owner=$1 ORDER BY provider",
);
static SECRETS: Sql = Sql::new(
    "SELECT provider,key_ciphertext FROM ai_provider_keys WHERE owner=$1 ORDER BY provider",
);
static OTHERS: Sql =
    Sql::new("SELECT count(*) FROM ai_provider_keys WHERE owner=$1 AND provider<>$2");
static UPSERT: Sql = Sql::with_mysql(
    "INSERT INTO ai_provider_keys(owner,provider,key_ciphertext,hint,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$5) ON CONFLICT(owner,provider) DO UPDATE SET \
     key_ciphertext=excluded.key_ciphertext,hint=excluded.hint,updated_at=excluded.updated_at",
    "INSERT INTO ai_provider_keys(owner,provider,key_ciphertext,hint,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$5) ON DUPLICATE KEY UPDATE key_ciphertext=VALUES(key_ciphertext),\
     hint=VALUES(hint),updated_at=VALUES(updated_at)",
);
static DELETE: Sql = Sql::new("DELETE FROM ai_provider_keys WHERE owner=$1 AND provider=$2");
pub(crate) static DELETE_OWNED: Sql = Sql::new("DELETE FROM ai_provider_keys WHERE owner=$1");

/// A stored key as its owner sees it: never the key.
pub struct AiKeyView {
    pub provider: String,
    /// The key's last characters; empty for a key too short to show any.
    pub hint: String,
    pub updated_at: String,
}
/// A stored key, for one agent run.
pub struct AiKeySecret {
    pub provider: String,
    pub key: Zeroizing<String>,
}
broker_security::redacted!(AiKeySecret);

/// The person whose keys a request may use, proven by [`Control::ai_key_owner`].
pub struct AiKeyOwner(String);
broker_security::redacted!(AiKeyOwner);

fn unavailable(error: Error) -> Error {
    error.context("ai_keys_unavailable")
}
fn sealing() -> Error {
    Error::unavailable("ai_keys_unavailable", "AI provider keys are unavailable")
}
/// A provider slug. Graphit Code knows the providers; the Broker only stores them.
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
/// The ending of `key`, unless that would show more than a quarter of it.
fn hint(key: &str) -> &str {
    if key.len() >= HINT * 4 {
        &key[key.len() - HINT..]
    } else {
        ""
    }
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
                    hint: row.take_text(1)?,
                    updated_at: rfc3339(row.int(2)?).ok_or_else(Error::clock)?,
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
                let key = protector
                    .open(&owner.0, &provider, row.text(1)?)
                    .map_err(|_| {
                        Error::conflict(
                            "ai_key_unreadable",
                            "a stored AI provider key cannot be decrypted; save it again",
                        )
                    })?;
                Ok(AiKeySecret { provider, key })
            })
            .collect()
    }

    pub async fn set_ai_key(&self, owner: &AiKeyOwner, name: &str, key: &str) -> Result<(), Error> {
        let name = provider(name)?;
        let key = key.trim();
        if key.is_empty()
            || key.len() > AI_KEY_MAX_BYTES
            || !key.chars().all(|c| c.is_ascii_graphic())
        {
            return Err(
                Error::invalid("invalid_ai_key", "enter one AI provider key")
                    .on_field("key", "invalid"),
            );
        }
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
                sealed.as_str().into(),
                hint(key).into(),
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
        assert_eq!(hint("sk-ant-0123456789"), "6789");
        assert_eq!(hint("short-key"), "");
    }
}
