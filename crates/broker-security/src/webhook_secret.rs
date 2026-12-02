//! Repository webhook secrets and Git provider API tokens: generated or entered, encrypted at
//! rest, and checked the ways Git hosts sign their deliveries.
//!
//! The key is HMAC-SHA256(pepper, domain); the AAD binds each ciphertext to the domain and
//! its subject (a repository ID for a webhook secret, `api-token:…` for a provider token), so a
//! ciphertext copied to another row does not decrypt.
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"graphit-broker indexing webhook v1";
const PREFIX: &str = "whs1.";
const SECRET_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebhookSecretError {
    InvalidPepper,
    InvalidCiphertext,
    Random,
    Crypto,
}
impl fmt::Display for WebhookSecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPepper => "invalid webhook secret pepper",
            Self::InvalidCiphertext => "invalid webhook secret ciphertext",
            Self::Random => "webhook secret randomness failed",
            Self::Crypto => "webhook secret encryption failed",
        })
    }
}
impl std::error::Error for WebhookSecretError {}

/// A plaintext webhook secret: the text the Git host signs with.
pub struct WebhookSecret(Zeroizing<String>);
impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret([REDACTED])")
    }
}
impl WebhookSecret {
    pub fn expose(&self) -> &str {
        &self.0
    }
    /// Whether `signature` (`sha256=<hex>`, or bare hex) is HMAC-SHA-256 of `body` under this
    /// secret. The comparison is constant time.
    pub fn verifies(&self, body: &[u8], signature: &str) -> bool {
        let hex = signature
            .trim()
            .strip_prefix("sha256=")
            .unwrap_or(signature.trim());
        let Ok(expected) = hex::decode(hex) else {
            return false;
        };
        let Ok(mut mac) = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_bytes()) else {
            return false;
        };
        mac.update(body);
        mac.verify_slice(&expected).is_ok()
    }
    /// Whether `token` is this secret, compared in constant time: GitLab's `X-Gitlab-Token`.
    pub fn matches_token(&self, token: &str) -> bool {
        use subtle::ConstantTimeEq;
        let ours = <Sha256 as sha2::Digest>::digest(self.0.as_bytes());
        let theirs = <Sha256 as sha2::Digest>::digest(token.trim().as_bytes());
        bool::from(ours.as_slice().ct_eq(theirs.as_slice()))
    }
    /// The signing token GitLab is configured with: `whsec_` and the base64 of the key, which is
    /// this secret's text, so every provider signs with the same key bytes.
    pub fn gitlab_signing_token(&self) -> String {
        format!("whsec_{}", STANDARD.encode(self.0.as_bytes()))
    }
    /// Whether `signatures` (`webhook-signature`: space-separated `v1,<base64>`) holds the
    /// HMAC-SHA-256 of `{id}.{timestamp}.{body}`, as GitLab's signed webhooks (Standard
    /// Webhooks) send it. The caller checks the timestamp's age.
    pub fn verifies_standard(
        &self,
        id: &str,
        timestamp: &str,
        body: &[u8],
        signatures: &str,
    ) -> bool {
        signatures.split_whitespace().any(|entry| {
            let Some(encoded) = entry.strip_prefix("v1,") else {
                return false;
            };
            let Ok(expected) = STANDARD.decode(encoded) else {
                return false;
            };
            let Ok(mut mac) = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_bytes())
            else {
                return false;
            };
            mac.update(id.as_bytes());
            mac.update(b".");
            mac.update(timestamp.as_bytes());
            mac.update(b".");
            mac.update(body);
            mac.verify_slice(&expected).is_ok()
        })
    }
    /// `sha256=<hex>` of `body`, as a sender signs it.
    pub fn sign(&self, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }
}

/// Owns the cipher; no key export or Clone.
pub struct WebhookSecretProtector {
    cipher: Aes256Gcm,
}
impl fmt::Debug for WebhookSecretProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecretProtector([REDACTED])")
    }
}
impl WebhookSecretProtector {
    pub fn new(pepper: Zeroizing<Box<[u8]>>) -> Result<Self, WebhookSecretError> {
        if pepper.len() < 32 {
            return Err(WebhookSecretError::InvalidPepper);
        }
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&pepper)
            .map_err(|_| WebhookSecretError::InvalidPepper)?;
        mac.update(DOMAIN);
        let key = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        let cipher =
            Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| WebhookSecretError::Crypto)?;
        Ok(Self { cipher })
    }
    /// A new random secret for `repository` and its ciphertext.
    pub fn generate(
        &self,
        repository: &str,
    ) -> Result<(WebhookSecret, Zeroizing<String>), WebhookSecretError> {
        let mut bytes = Zeroizing::new([0u8; SECRET_BYTES]);
        getrandom::fill(bytes.as_mut()).map_err(|_| WebhookSecretError::Random)?;
        let secret = WebhookSecret(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())));
        let ciphertext = self.encrypt(repository, secret.0.as_bytes())?;
        Ok((secret, ciphertext))
    }
    /// Encrypts a provider API token for `subject` (`api-token:repository:<id>` or
    /// `api-token:host:<host>`).
    pub fn seal_token(
        &self,
        subject: &str,
        token: &str,
    ) -> Result<Zeroizing<String>, WebhookSecretError> {
        self.encrypt(subject, token.as_bytes())
    }
    /// The plaintext of a token sealed for `subject`.
    pub fn open_token(
        &self,
        subject: &str,
        ciphertext: &str,
    ) -> Result<Zeroizing<String>, WebhookSecretError> {
        Ok(self.decrypt(subject, ciphertext)?.0)
    }
    fn encrypt(
        &self,
        subject: &str,
        plain: &[u8],
    ) -> Result<Zeroizing<String>, WebhookSecretError> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| WebhookSecretError::Random)?;
        let encrypted = self
            .cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plain,
                    aad: &aad(subject),
                },
            )
            .map_err(|_| WebhookSecretError::Crypto)?;
        let mut bytes = Zeroizing::new(nonce.to_vec());
        bytes.extend_from_slice(&encrypted);
        Ok(Zeroizing::new(format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&*bytes)
        )))
    }
    pub fn decrypt(
        &self,
        repository: &str,
        ciphertext: &str,
    ) -> Result<WebhookSecret, WebhookSecretError> {
        let encoded = ciphertext
            .strip_prefix(PREFIX)
            .ok_or(WebhookSecretError::InvalidCiphertext)?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| WebhookSecretError::InvalidCiphertext)?,
        );
        if bytes.len() <= 12 {
            return Err(WebhookSecretError::InvalidCiphertext);
        }
        let nonce: [u8; 12] = bytes[..12]
            .try_into()
            .map_err(|_| WebhookSecretError::InvalidCiphertext)?;
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &bytes[12..],
                        aad: &aad(repository),
                    },
                )
                .map_err(|_| WebhookSecretError::InvalidCiphertext)?,
        );
        let text =
            String::from_utf8(plain.to_vec()).map_err(|_| WebhookSecretError::InvalidCiphertext)?;
        Ok(WebhookSecret(Zeroizing::new(text)))
    }
}
fn aad(repository: &str) -> Vec<u8> {
    let mut aad = DOMAIN.to_vec();
    aad.push(0);
    aad.extend_from_slice(repository.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protector(byte: u8) -> WebhookSecretProtector {
        WebhookSecretProtector::new(Zeroizing::new(vec![byte; 32].into_boxed_slice())).unwrap()
    }

    #[test]
    fn secrets_round_trip_only_for_their_repository_and_pepper() {
        let protector = protector(7);
        let (secret, ciphertext) = protector.generate("repo-a").unwrap();
        assert_eq!(secret.expose().len(), 43);
        let back = protector.decrypt("repo-a", &ciphertext).unwrap();
        assert_eq!(back.expose(), secret.expose());
        assert!(protector.decrypt("repo-b", &ciphertext).is_err());
        assert!(
            super::tests::protector(8)
                .decrypt("repo-a", &ciphertext)
                .is_err()
        );
        assert!(protector.decrypt("repo-a", "whs1.AAAA").is_err());
        assert!(protector.decrypt("repo-a", "plain").is_err());
        assert_eq!(format!("{secret:?}"), "WebhookSecret([REDACTED])");
        assert!(
            WebhookSecretProtector::new(Zeroizing::new(vec![1; 31].into_boxed_slice())).is_err()
        );
    }

    #[test]
    fn tokens_are_sealed_per_subject_and_gitlab_checks_hold() {
        let protector = protector(7);
        let sealed = protector
            .seal_token("api-token:host:gitlab.com", "glpat-x")
            .unwrap();
        assert_eq!(
            protector
                .open_token("api-token:host:gitlab.com", &sealed)
                .unwrap()
                .as_str(),
            "glpat-x"
        );
        assert!(
            protector
                .open_token("api-token:host:github.com", &sealed)
                .is_err()
        );
        let secret = WebhookSecret(Zeroizing::new("s3cret".into()));
        assert!(secret.matches_token(" s3cret"));
        assert!(!secret.matches_token("s3cret2"));
        assert!(!secret.matches_token(""));
        // Standard Webhooks: base64 HMAC of `id.timestamp.body`, keyed with the base64-decoded
        // signing token, here the secret's own bytes.
        let token = secret.gitlab_signing_token();
        assert_eq!(token, "whsec_czNjcmV0");
        let key = STANDARD.decode(token.trim_start_matches("whsec_")).unwrap();
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).unwrap();
        mac.update(b"msg_1.1700000000.{}");
        let good = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));
        assert!(secret.verifies_standard("msg_1", "1700000000", b"{}", &good));
        assert!(secret.verifies_standard("msg_1", "1700000000", b"{}", &format!("v1,AAAA {good}")));
        assert!(!secret.verifies_standard("msg_2", "1700000000", b"{}", &good));
        assert!(!secret.verifies_standard("msg_1", "1700000001", b"{}", &good));
        assert!(!secret.verifies_standard("msg_1", "1700000000", b"{}", &good[3..]));
    }

    #[test]
    fn signatures_verify_the_exact_body() {
        // GitHub's documented example: secret "It's a Secret to Everybody", body "Hello, World!".
        let secret = WebhookSecret(Zeroizing::new("It's a Secret to Everybody".into()));
        let expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert_eq!(secret.sign(b"Hello, World!"), expected);
        assert!(secret.verifies(b"Hello, World!", expected));
        assert!(secret.verifies(b"Hello, World!", &expected[7..]));
        assert!(!secret.verifies(b"Hello, World?", expected));
        assert!(!secret.verifies(b"Hello, World!", "sha256=00"));
        assert!(!secret.verifies(b"Hello, World!", "sha256=zz"));
        assert!(!secret.verifies(b"Hello, World!", ""));
    }
}
