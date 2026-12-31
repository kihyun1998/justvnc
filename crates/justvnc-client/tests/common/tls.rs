//! A TLS server for the driver's tests. Its keys are made when a test runs.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use justvnc_tls::ServerCertificate;
use rcgen::{Certificate, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
use rustls::crypto::aws_lc_rs::{default_provider, sign::any_supported_type};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// A stream that takes no more bytes once the flag that comes with it is set, as where the other end
/// has stopped reading.
#[derive(Debug)]
pub struct StreamThatFills {
    stream: DuplexStream,
    full: Arc<AtomicBool>,
}

impl StreamThatFills {
    pub fn new(stream: DuplexStream) -> (Self, Arc<AtomicBool>) {
        let full = Arc::new(AtomicBool::new(false));
        let stream = Self {
            stream,
            full: full.clone(),
        };
        (stream, full)
    }
}

impl AsyncRead for StreamThatFills {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for StreamThatFills {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.full.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A certificate chain and the key the server signs with.
#[derive(Debug)]
pub struct Identity(Arc<CertifiedKey>);

pub fn self_signed() -> (Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    (params.self_signed(&key).unwrap(), key)
}

/// A self-signed certificate for the server role or the Proxy.
pub fn server_certificate() -> ServerCertificate {
    let (certificate, key) = self_signed();
    ServerCertificate::from_pem(&certificate.pem(), &key.serialize_pem()).unwrap()
}

/// Plays a Viewer up to the server's go-ahead for TLS. `more` goes out in one piece with the choice
/// of `subtype`.
pub async fn viewer_up_to_tls(viewer: &mut DuplexStream, subtype: u32, more: &[u8]) {
    // The version, security type 19, VeNCrypt 0.2 and the subtype.
    let mut choices = [&b"RFB 003.008\n"[..], &[19, 0, 2]].concat();
    choices.extend(subtype.to_be_bytes());
    choices.extend(more);
    viewer.write_all(&choices).await.unwrap();
    // The version, one security type, VeNCrypt 0.2, its acceptance, one subtype and the go-ahead.
    let mut up_to_tls = [0; 12 + 2 + 2 + 1 + 5 + 1];
    viewer.read_exact(&mut up_to_tls).await.unwrap();
}

impl Identity {
    pub fn self_signed() -> Self {
        let (certificate, key) = self_signed();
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

/// Plays TigerVNC up to its go-ahead for TLS.
pub async fn up_to_tls(server: &mut DuplexStream) {
    server.write_all(UP_TO_TLS).await.unwrap();
    // The version, security type 19 and VeNCrypt's version 0.2, and then the subtype.
    server.read_exact(&mut [0; 12 + 1 + 2 + 4]).await.unwrap();
}

/// What the other side sent inside TLS, which it has to end with TLS's close_notify.
pub async fn everything_up_to_goodbye(tls: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut sent = Vec::new();
    tls.read_to_end(&mut sent)
        .await
        .expect("TLS ends with close_notify");
    sent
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
