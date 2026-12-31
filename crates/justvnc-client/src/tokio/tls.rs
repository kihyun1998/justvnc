//! TLS for the tokio driver, with rustls: VeNCrypt's certificate subtypes.

pub use justvnc_tls::MaybeTls;
use justvnc_tls::{Certificate, ServerName, StartTlsError, start_tls};
use tokio::io::{AsyncRead, AsyncWrite};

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
    let server_name = ServerName::new(server_name);
    async move {
        let server_name = server_name.ok_or(ConnectError::InvalidServerName)?;
        let mut stream = stream;
        let host = Host {
            tls: true,
            server_keys: true,
        };
        let mut session = ClientSession::with_host(config, host);
        let mut buf = vec![0; READ_BUFFER];
        let stream = match next_event(&mut stream, &mut session, &mut buf).await? {
            Event::StartTls => {
                let (stream, certificate) = start_tls(stream, server_name).await?;
                let Certificate {
                    der,
                    sha256,
                    system_trust,
                } = certificate;
                if let Err(reason) = system_trust {
                    let untrusted = UntrustedCertificate {
                        der,
                        sha256,
                        reason,
                    };
                    if !accept_untrusted(UntrustedIdentity::Certificate(untrusted)).await {
                        return Err(ConnectError::CertificateRefused);
                    }
                }
                session.tls_started();
                MaybeTls::tls(stream)
            }
            #[cfg(feature = "rsa-aes")]
            Event::ServerKey(key) => {
                let accepted = accept_untrusted(UntrustedIdentity::ServerKey(key));
                session = super::rsa_aes::go_on_if_accepted(session, accepted).await?;
                MaybeTls::plain(stream)
            }
            Event::Connected(desktop) => {
                return Ok(Connection {
                    stream: MaybeTls::plain(stream),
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

impl From<StartTlsError> for ConnectError {
    fn from(e: StartTlsError) -> Self {
        match e {
            StartTlsError::Closed => Self::Closed,
            StartTlsError::Handshake(e) => Self::Tls(e),
        }
    }
}
