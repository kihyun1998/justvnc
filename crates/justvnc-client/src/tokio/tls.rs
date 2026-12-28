//! TLS for the tokio driver, with rustls: VeNCrypt's certificate subtypes.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use aws_lc_rs::digest;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::{ConnectError, Connection, READ_BUFFER, finish_handshake, next_event};
use crate::{ClientConfig, ClientSession, Event, Host, ServerKey};

/// A server's certificate that the operating system does not trust for the server's name. Many VNC
/// servers have only such a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedCertificate {
    /// The certificate, in DER.
    pub der: Vec<u8>,
    /// Its SHA-256 fingerprint: the digest of `der`.
    pub sha256: [u8; 32],
    /// Why it is not trusted, for a person to read. Control characters from the server are escaped.
    pub reason: String,
}

/// What a server showed to say who it is, where only the caller can tell whether it is the right
/// server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UntrustedIdentity {
    /// A certificate the operating system does not trust.
    Certificate(UntrustedCertificate),
    /// An RSA key (RSA-AES), which nothing ever vouches for. Comes only with the feature
    /// `rsa-aes`.
    ServerKey(ServerKey),
}

/// The stream of a [`connect_tls`] connection: TLS over `S` where the login went through one, and
/// `S` alone otherwise. RSA-AES encrypts over `S` alone, so [`Connection::is_encrypted`] can be
/// `true` for either.
#[derive(Debug)]
pub struct MaybeTls<S>(Transport<S>);

#[derive(Debug)]
enum Transport<S> {
    Plain(S),
    Tls(Box<TlsStream<S>>),
}

/// Runs the client handshake over `stream`, in TLS where the server has a certificate. With the
/// feature `rsa-aes` it takes RSA-AES too, and before TLS where that encrypts the session.
///
/// `server_name` is the DNS name or the IP address the server was reached by, without a port. The
/// certificate is checked for that name against the ones the operating system trusts. Where it does
/// not pass, `accept_untrusted` is asked, and the connection goes on only if it returns `true`. It
/// is asked about every RSA key, since nothing vouches for one. No credential is sent before that,
/// and there is no time limit on the answer: dropping the future ends the connection.
///
/// `accept_untrusted` is not asked about every certificate. One that the operating system trusts
/// for `server_name` is accepted without it, so a stored fingerprint is not compared there. One of
/// X.509 version 1 fails with [`ConnectError::Tls`], no credential sent, because rustls-webpki,
/// which checks that the server holds the certificate's key, takes only version 3.
///
/// Nothing is remembered between connections. A program that accepts a certificate or a key should
/// keep its SHA-256 fingerprint with the server's name, compare it the next time, and treat a
/// changed one as a warning: somebody may be sitting between it and the server.
///
/// A server with neither is logged in to unencrypted, unless [`ClientConfig::encryption`]
/// is [`Encryption::Require`](crate::Encryption::Require). Set that for a server that was encrypted
/// before, since somebody on the network can make it look like one that is not.
///
/// A server that offers VeNCrypt with nothing usable in it fails with
/// [`HandshakeError::NoSupportedVeNCryptSubtype`](crate::HandshakeError::NoSupportedVeNCryptSubtype).
/// Its other security types can then only be tried over a new connection, with
/// [`connect`](super::connect), or `connect_rsa_aes` for RSA-AES.
///
/// It runs on a Tokio runtime, whose blocking threads do the operating system's check and make the
/// client's own RSA key.
pub fn connect_tls<S, F, Fut>(
    stream: S,
    server_name: &str,
    config: ClientConfig,
    accept_untrusted: F,
) -> impl Future<Output = Result<Connection<MaybeTls<S>>, ConnectError>> + use<S, F, Fut>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(UntrustedIdentity) -> Fut,
    Fut: Future<Output = bool>,
{
    let server_name = ServerName::try_from(server_name).map(|name| name.to_owned());
    async move {
        let server_name = server_name.map_err(|_| ConnectError::InvalidServerName)?;
        let mut stream = stream;
        let host = Host {
            tls: true,
            server_keys: true,
        };
        let mut session = ClientSession::with_host(config, host);
        let mut buf = vec![0; READ_BUFFER];
        let stream = match next_event(&mut stream, &mut session, &mut buf).await? {
            Event::StartTls => {
                let stream = start_tls(stream, server_name, accept_untrusted).await?;
                session.tls_started();
                MaybeTls(Transport::Tls(Box::new(stream)))
            }
            #[cfg(feature = "rsa-aes")]
            Event::ServerKey(key) => {
                let accepted = accept_untrusted(UntrustedIdentity::ServerKey(key));
                session = super::rsa_aes::go_on_if_accepted(session, accepted).await?;
                MaybeTls(Transport::Plain(stream))
            }
            Event::Connected(desktop) => {
                return Ok(Connection {
                    stream: MaybeTls(Transport::Plain(stream)),
                    session,
                    desktop,
                    buf,
                });
            }
            event => unreachable!("{event:?} before the handshake ended"),
        };
        finish_handshake(stream, session, buf).await
    }
}

async fn start_tls<S, F, Fut>(
    stream: S,
    server_name: ServerName<'static>,
    accept_untrusted: F,
) -> Result<TlsStream<S>, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(UntrustedIdentity) -> Fut,
    Fut: Future<Output = bool>,
{
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(JudgedLater {
        provider: provider.clone(),
        presented: Mutex::new(None),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has cipher suites for the default versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    config.resumption = Resumption::disabled();

    let stream = TlsConnector::from(Arc::new(config))
        .connect(server_name.clone(), stream)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => ConnectError::Closed,
            _ => ConnectError::Tls(e),
        })?;

    let presented = verifier
        .take_presented()
        .expect("a full TLS handshake shows a certificate");
    let der = presented.certificate.to_vec();
    let Err(reason) = check_with_system(presented, server_name, provider).await else {
        return Ok(stream);
    };
    let untrusted = UntrustedCertificate {
        sha256: digest::digest(&digest::SHA256, &der)
            .as_ref()
            .try_into()
            .expect("SHA-256 gives 32 bytes"),
        der,
        reason: escape_controls(&reason),
    };
    if accept_untrusted(UntrustedIdentity::Certificate(untrusted)).await {
        Ok(stream)
    } else {
        Err(ConnectError::CertificateRefused)
    }
}

async fn check_with_system(
    presented: Presented,
    server_name: ServerName<'static>,
    provider: Arc<CryptoProvider>,
) -> Result<(), String> {
    let check = move || {
        rustls_platform_verifier::Verifier::new(provider)?.verify_server_cert(
            &presented.certificate,
            &presented.intermediates,
            &server_name,
            &presented.ocsp_response,
            UnixTime::now(),
        )
    };
    match tokio::task::spawn_blocking(check).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn escape_controls(text: &str) -> String {
    let mut escaped = String::new();
    for c in text.chars() {
        match c {
            '"' | '\'' => escaped.push(c),
            _ => escaped.extend(c.escape_debug()),
        }
    }
    escaped
}

#[derive(Debug)]
struct Presented {
    certificate: CertificateDer<'static>,
    intermediates: Vec<CertificateDer<'static>>,
    ocsp_response: Vec<u8>,
}

/// Keeps the certificate to be judged after the TLS handshake, since rustls cannot wait for a
/// person there. That the server holds the certificate's key is checked in the handshake.
#[derive(Debug)]
struct JudgedLater {
    provider: Arc<CryptoProvider>,
    presented: Mutex<Option<Presented>>,
}

impl JudgedLater {
    fn take_presented(&self) -> Option<Presented> {
        self.presented
            .lock()
            .expect("nothing panics while it is held")
            .take()
    }
}

impl ServerCertVerifier for JudgedLater {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp_response: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented = Presented {
            certificate: end_entity.clone().into_owned(),
            intermediates: intermediates
                .iter()
                .map(|c| c.clone().into_owned())
                .collect(),
            ocsp_response: ocsp_response.to_vec(),
        };
        *self
            .presented
            .lock()
            .expect("nothing panics while it is held") = Some(presented);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl<S> MaybeTls<S> {
    /// The stream that was given to [`connect_tls`]. Reading or writing it directly breaks TLS.
    pub fn get_ref(&self) -> &S {
        match &self.0 {
            Transport::Plain(stream) => stream,
            Transport::Tls(stream) => stream.get_ref().0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaybeTls<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Transport::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Transport::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaybeTls<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            Transport::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Transport::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Transport::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Transport::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Transport::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Transport::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}
