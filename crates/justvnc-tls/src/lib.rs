//! TLS over a Tokio stream, with rustls, for VeNCrypt's certificate subtypes: what the client role,
//! the server role and the Proxy share.

mod maybe_tls;
mod server;

use std::io;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{self, CertificateDer, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub use maybe_tls::MaybeTls;
pub use server::{InvalidCertificate, ServerCertificate, accept_tls};

/// The DNS name or the IP address a server was reached by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerName(pki_types::ServerName<'static>);

impl ServerName {
    /// `None` where `name` is neither a DNS name nor an IP address. A port is part of neither.
    pub fn new(name: &str) -> Option<Self> {
        let name = pki_types::ServerName::try_from(name).ok()?;
        Some(Self(name.to_owned()))
    }
}

/// The certificate a server showed. The server holds its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The certificate, in DER.
    pub der: Vec<u8>,
    /// Its SHA-256 fingerprint: the digest of `der`.
    pub sha256: [u8; 32],
    /// Whether the operating system trusts it for the server's name, and if not, why, for a person
    /// to read. Control characters from the server are escaped.
    pub system_trust: Result<(), String>,
}

/// Why [`start_tls`] failed.
#[derive(Debug)]
pub enum StartTlsError {
    /// The server closed the connection.
    Closed,
    /// The TLS handshake failed.
    Handshake(io::Error),
}

/// Does the TLS handshake over `stream`. It succeeds with any certificate whose key the server
/// holds: the caller judges the one it gets before it sends a credential.
///
/// A certificate of X.509 version 1 fails the handshake, because rustls-webpki, which checks that
/// the server holds the certificate's key, takes only version 3.
///
/// It runs on a Tokio runtime, whose blocking threads do the operating system's check.
///
/// # Panics
///
/// If the runtime has no timer (`enable_time`), which [`MaybeTls::close`] needs.
pub async fn start_tls<S>(
    stream: S,
    server_name: ServerName,
) -> Result<(TlsStream<S>, Certificate), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    maybe_tls::assert_the_runtime_can_time_the_close();
    let ServerName(server_name) = server_name;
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
            io::ErrorKind::UnexpectedEof => StartTlsError::Closed,
            _ => StartTlsError::Handshake(e),
        })?;

    let presented = verifier
        .take_presented()
        .expect("a full TLS handshake shows a certificate");
    let der = presented.certificate.to_vec();
    let certificate = Certificate {
        sha256: digest::digest(&digest::SHA256, &der)
            .as_ref()
            .try_into()
            .expect("SHA-256 gives 32 bytes"),
        der,
        system_trust: check_with_system(presented, server_name, provider)
            .await
            .map_err(|reason| escape_controls(&reason)),
    };
    Ok((stream, certificate))
}

impl std::fmt::Display for StartTlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Closed => "the server closed the connection",
            Self::Handshake(_) => "the TLS handshake failed",
        })
    }
}

impl std::error::Error for StartTlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Closed => None,
            Self::Handshake(e) => Some(e),
        }
    }
}

async fn check_with_system(
    presented: Presented,
    server_name: pki_types::ServerName<'static>,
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
        _: &pki_types::ServerName<'_>,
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
