#[cfg(not(feature = "rsa-aes"))]
use std::convert::Infallible;
#[cfg(feature = "rsa-aes")]
use std::sync::Arc;

#[cfg(feature = "rsa-aes")]
use rsa::{
    PrivateKey, PublicKey, pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePrivateKey,
    traits::PublicKeyParts,
};

#[cfg(feature = "rsa-aes")]
use crate::{ServerKey, rsa_aes};

/// How the server role logs its clients in with RSA-AES. Only the feature `rsa-aes` gives a
/// [`RsaKey`] to make one with.
#[derive(Debug, Clone)]
pub struct RsaAes {
    /// The key the server proves itself with. A client may keep its fingerprint, so give it the same
    /// one every time.
    pub key: RsaKey,
    /// Whether the client is asked for a user name with the password, or for a password alone.
    pub asks_username: bool,
}

/// The private RSA key a server proves itself with in an RSA-AES login, of 1024 to 8192 bits.
/// Clones share the one key, which is overwritten with zeros when the last of them is dropped. Its
/// `Debug` output shows nothing of it.
#[derive(Clone)]
pub struct RsaKey(
    #[cfg(feature = "rsa-aes")] pub(crate) Arc<PrivateKey>,
    #[cfg(not(feature = "rsa-aes"))] Infallible,
);

/// What was given is not an RSA private key of 1024 to 8192 bits in PKCS#8 or PKCS#1, or it is
/// protected by a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRsaKey;

#[cfg(feature = "rsa-aes")]
impl RsaKey {
    /// Reads a key from the contents of a PEM file: `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY`
    /// (PKCS#1).
    pub fn from_pem(pem: &str) -> Result<Self, InvalidRsaKey> {
        Self::checked(
            PrivateKey::from_pkcs8_pem(pem)
                .ok()
                .or_else(|| PrivateKey::from_pkcs1_pem(pem).ok()),
        )
    }

    /// Reads a key from DER, in PKCS#8 or PKCS#1.
    pub fn from_der(der: &[u8]) -> Result<Self, InvalidRsaKey> {
        Self::checked(
            PrivateKey::from_pkcs8_der(der)
                .ok()
                .or_else(|| PrivateKey::from_pkcs1_der(der).ok()),
        )
    }

    /// The public half, as a client is shown it: a host gives its fingerprint to the users who are to
    /// compare it.
    pub fn server_key(&self) -> ServerKey {
        rsa_aes::server_key(&rsa_aes::key_message(&*self.0))
    }

    fn checked(key: Option<PrivateKey>) -> Result<Self, InvalidRsaKey> {
        let key = key.ok_or(InvalidRsaKey)?;
        PublicKey::new(key.n().as_ref().clone(), key.e().clone()).map_err(|_| InvalidRsaKey)?;
        Ok(Self(Arc::new(key)))
    }
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaKey(..)")
    }
}

impl std::fmt::Display for InvalidRsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "not an RSA private key of 1024 to 8192 bits in PKCS#8 or PKCS#1 without a passphrase",
        )
    }
}

impl std::error::Error for InvalidRsaKey {}
