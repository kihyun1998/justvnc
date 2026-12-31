use std::io;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::maybe_tls::assert_the_runtime_can_time_the_close;

/// The certificate a host shows its Viewers over TLS, with its private key. Clones share the one
/// certificate and key. Its `Debug` output shows neither.
#[derive(Clone)]
pub struct ServerCertificate(Arc<ServerConfig>);

/// Why a [`ServerCertificate`] could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidCertificate {
    /// What was given for the certificate holds none.
    NoCertificate,
    /// What was given for the key is not a private key in PKCS#8, PKCS#1 or SEC1, or it is protected
    /// by a passphrase.
    NoKey,
    /// The certificate and the key cannot be used together, for this reason: the key belongs to
    /// another certificate, or one of the two is of a kind that rustls does not take, as a
    /// certificate of X.509 version 1 is.
    Unusable(String),
}

impl ServerCertificate {
    /// Reads the contents of two PEM files. `chain` holds the host's own certificate first, and then
    /// the ones that lead from it to a certificate authority. `key` holds the private key.
    pub fn from_pem(chain: &str, key: &str) -> Result<Self, InvalidCertificate> {
        let chain: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(chain.as_bytes()).collect();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes());
        Self::new(
            chain.map_err(|_| InvalidCertificate::NoCertificate)?,
            key.map_err(|_| InvalidCertificate::NoKey)?,
        )
    }

    /// As [`ServerCertificate::from_pem`], from DER.
    pub fn from_der(chain: &[&[u8]], key: &[u8]) -> Result<Self, InvalidCertificate> {
        let chain = chain.iter().map(|der| CertificateDer::from(der.to_vec()));
        let key = PrivateKeyDer::try_from(key).map_err(|_| InvalidCertificate::NoKey)?;
        Self::new(chain.collect(), key.clone_key())
    }

    fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, InvalidCertificate> {
        if chain.is_empty() {
            return Err(InvalidCertificate::NoCertificate);
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs has cipher suites for the default versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| InvalidCertificate::Unusable(e.to_string()))?;
        Ok(Self(Arc::new(config)))
    }
}

/// Does the TLS handshake over `stream` as the server, showing `certificate`. A client that closes
/// the connection during it gives [`io::ErrorKind::UnexpectedEof`].
///
/// # Panics
///
/// Outside a Tokio runtime, and if the runtime has no timer (`enable_time`), which
/// [`MaybeTls::close`](crate::MaybeTls::close) needs.
pub async fn accept_tls<S>(stream: S, certificate: &ServerCertificate) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    assert_the_runtime_can_time_the_close();
    TlsAcceptor::from(certificate.0.clone())
        .accept(stream)
        .await
}

impl std::fmt::Debug for ServerCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerCertificate(..)")
    }
}

impl std::fmt::Display for InvalidCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCertificate => f.write_str("no certificate was found"),
            Self::NoKey => f.write_str(
                "no private key was found in PKCS#8, PKCS#1 or SEC1 without a passphrase",
            ),
            Self::Unusable(reason) => {
                write!(f, "the certificate cannot be used with the key: {reason}")
            }
        }
    }
}

impl std::error::Error for InvalidCertificate {}
