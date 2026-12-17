//! Secrets encrypted at rest with AES-256-GCM.
//!
//! The key is HMAC-SHA256(pepper, domain); the AAD binds each ciphertext to the domain and its
//! subject, so a ciphertext copied to another row does not decrypt.
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealError {
    InvalidPepper,
    InvalidCiphertext,
    Random,
    Crypto,
}

/// One domain's cipher; no key export or Clone.
pub(crate) struct Sealer {
    cipher: Aes256Gcm,
    domain: &'static [u8],
    prefix: &'static str,
}
impl Sealer {
    pub(crate) fn new(
        pepper: &[u8],
        domain: &'static [u8],
        prefix: &'static str,
    ) -> Result<Self, SealError> {
        if pepper.len() < 32 {
            return Err(SealError::InvalidPepper);
        }
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(pepper)
            .map_err(|_| SealError::InvalidPepper)?;
        mac.update(domain);
        let key = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| SealError::Crypto)?;
        Ok(Self {
            cipher,
            domain,
            prefix,
        })
    }
    /// `<prefix><base64url(nonce || ciphertext)>` of `plain`, bound to `subject`.
    pub(crate) fn seal(&self, subject: &str, plain: &[u8]) -> Result<Zeroizing<String>, SealError> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
        let encrypted = self
            .cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plain,
                    aad: &self.aad(subject),
                },
            )
            .map_err(|_| SealError::Crypto)?;
        let mut bytes = Zeroizing::new(nonce.to_vec());
        bytes.extend_from_slice(&encrypted);
        Ok(Zeroizing::new(format!(
            "{}{}",
            self.prefix,
            URL_SAFE_NO_PAD.encode(&*bytes)
        )))
    }
    /// The text sealed for `subject`.
    pub(crate) fn open(
        &self,
        subject: &str,
        ciphertext: &str,
    ) -> Result<Zeroizing<String>, SealError> {
        let invalid = SealError::InvalidCiphertext;
        let encoded = ciphertext.strip_prefix(self.prefix).ok_or(invalid)?;
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid)?);
        if bytes.len() <= 12 {
            return Err(invalid);
        }
        let nonce: [u8; 12] = bytes[..12].try_into().map_err(|_| invalid)?;
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &bytes[12..],
                        aad: &self.aad(subject),
                    },
                )
                .map_err(|_| invalid)?,
        );
        std::str::from_utf8(&plain)
            .map(|text| Zeroizing::new(text.to_owned()))
            .map_err(|_| invalid)
    }
    fn aad(&self, subject: &str) -> Vec<u8> {
        let mut aad = self.domain.to_vec();
        aad.push(0);
        aad.extend_from_slice(subject.as_bytes());
        aad
    }
}
