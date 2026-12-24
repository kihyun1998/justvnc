//! A TLS server for the driver's tests. Its keys are made when a test runs.

use std::sync::Arc;

use rcgen::{CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
use rustls::crypto::aws_lc_rs::{default_provider, sign::any_supported_type};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// A certificate chain and the key the server signs with.
#[derive(Debug)]
pub struct Identity(Arc<CertifiedKey>);

impl Identity {
    pub fn self_signed() -> Self {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Self::new(certificate.der().clone(), &key)
    }

    /// A certificate for `names` that `ca` signed.
    pub fn signed_by(ca: &CertifiedIssuer<'_, KeyPair>, names: Vec<SanType>) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = names;
        let certificate = params.signed_by(&key, ca).unwrap();
        Self::new(certificate.der().clone(), &key)
    }

    /// This certificate, with a key that is not its own.
    pub fn with_another_key(self) -> Self {
        Self::new(self.certificate().clone(), &KeyPair::generate().unwrap())
    }

    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.0.cert[0]
    }

    fn new(certificate: CertificateDer<'static>, key: &KeyPair) -> Self {
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let key = any_supported_type(&key).unwrap();
        Self(Arc::new(CertifiedKey::new(vec![certificate], key)))
    }

    fn acceptor(self, version: &'static SupportedProtocolVersion) -> TlsAcceptor {
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(self));
        TlsAcceptor::from(Arc::new(config))
    }
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn certificate_authority() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// TigerVNC's side of the handshake up to its go-ahead for TLS, offering X509Plain, X509Vnc and
/// X509None.
const UP_TO_TLS: &[u8] = include_bytes!("../fixtures/tigervnc-3.8-vencrypt-x509vnc.server.bin");

/// Plays TigerVNC up to its go-ahead for TLS. Returns the subtype the client chose.
pub async fn up_to_tls(server: &mut DuplexStream) -> u32 {
    server.write_all(UP_TO_TLS).await.unwrap();
    // The version, security type 19 and VeNCrypt's version 0.2, and then the subtype.
    let mut sent = [0; 12 + 1 + 2 + 4];
    server.read_exact(&mut sent).await.unwrap();
    u32::from_be_bytes(*sent.last_chunk().unwrap())
}

/// Plays TigerVNC up to and through the TLS handshake.
pub async fn serve_tls(
    server: DuplexStream,
    identity: Identity,
) -> std::io::Result<TlsStream<DuplexStream>> {
    serve_tls_version(server, identity, &TLS13).await
}

/// As [`serve_tls`], for a server that speaks only `version`.
pub async fn serve_tls_version(
    mut server: DuplexStream,
    identity: Identity,
    version: &'static SupportedProtocolVersion,
) -> std::io::Result<TlsStream<DuplexStream>> {
    up_to_tls(&mut server).await;
    identity.acceptor(version).accept(server).await
}
