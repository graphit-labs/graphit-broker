//! People's AI credentials (API keys, subscription tokens and login files), encrypted at rest for one owner and one provider.
use crate::sealed::{SealError, Sealer};
use std::fmt;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"graphit-broker ai provider key v1";
const PREFIX: &str = "aik1.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AiKeyError {
    /// The stored value does not decrypt for this owner, provider and pepper.
    Unreadable,
    Crypto,
}
impl fmt::Display for AiKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "the stored AI credential cannot be read",
            Self::Crypto => "AI credential encryption failed",
        })
    }
}
impl std::error::Error for AiKeyError {}
impl From<SealError> for AiKeyError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::InvalidCiphertext => Self::Unreadable,
            SealError::InvalidPepper | SealError::Random | SealError::Crypto => Self::Crypto,
        }
    }
}

/// Seals and opens AI credentials; made by [`crate::CredentialDigester::ai_keys`].
pub struct AiKeyProtector(Sealer);
impl fmt::Debug for AiKeyProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AiKeyProtector([REDACTED])")
    }
}
impl AiKeyProtector {
    pub(crate) fn new(pepper: &[u8]) -> Result<Self, AiKeyError> {
        Ok(Self(Sealer::new(pepper, DOMAIN, PREFIX)?))
    }
    pub fn seal(
        &self,
        owner: &str,
        provider: &str,
        key: &str,
    ) -> Result<Zeroizing<String>, AiKeyError> {
        Ok(self.0.seal(&subject(owner, provider), key.as_bytes())?)
    }
    pub fn open(
        &self,
        owner: &str,
        provider: &str,
        ciphertext: &str,
    ) -> Result<Zeroizing<String>, AiKeyError> {
        Ok(self.0.open(&subject(owner, provider), ciphertext)?)
    }
}
/// Neither part contains NUL: owners are OIDC subjects and providers are slugs.
fn subject(owner: &str, provider: &str) -> String {
    format!("{owner}\0{provider}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_open_only_for_their_owner_provider_and_pepper() {
        let protector = AiKeyProtector::new(&[7; 32]).unwrap();
        let sealed = protector.seal("alice", "openai", "sk-secret-1234").unwrap();
        assert!(sealed.starts_with("aik1.") && !sealed.contains("secret"));
        assert_ne!(
            *sealed,
            *protector.seal("alice", "openai", "sk-secret-1234").unwrap()
        );
        let opened = protector.open("alice", "openai", &sealed).unwrap();
        assert_eq!(opened.as_str(), "sk-secret-1234");
        for (owner, provider) in [("bob", "openai"), ("alice", "anthropic")] {
            assert_eq!(
                protector.open(owner, provider, &sealed).unwrap_err(),
                AiKeyError::Unreadable
            );
        }
        let other = AiKeyProtector::new(&[8; 32]).unwrap();
        for (protector, value) in [(&other, sealed.as_str()), (&protector, "sk-secret-1234")] {
            assert_eq!(
                protector.open("alice", "openai", value).unwrap_err(),
                AiKeyError::Unreadable
            );
        }
        assert!(AiKeyProtector::new(&[7; 31]).is_err());
        assert_eq!(format!("{protector:?}"), "AiKeyProtector([REDACTED])");
    }
}
