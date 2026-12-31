//! TLS for the tokio driver, with rustls: VeNCrypt's certificate subtypes.

use justvnc_tls::accept_tls as do_tls_handshake;
pub use justvnc_tls::{InvalidCertificate, MaybeTls, ServerCertificate};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Connection, Link, Reached, ServeError};
use crate::{Credentials, Framebuffer, ServerConfig};

/// As [`accept`](super::accept), for the logins over TLS too: `certificate` is what their Viewers
/// are shown. The other logins of `config.security` go on without TLS.
///
/// Make the certificate once and give each connection a clone. To replace it, make a new one and give
/// that to the connections that follow: those already made go on with theirs.
///
/// # Panics
///
/// Where [`ServerSession::new`](crate::ServerSession::new) does.
pub async fn accept_tls<S, F, A, AF>(
    stream: S,
    certificate: ServerCertificate,
    config: ServerConfig,
    framebuffer: &mut F,
    mut authenticate: A,
) -> Result<Connection<MaybeTls<S>>, ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Framebuffer,
    A: FnMut(Credentials) -> AF,
    AF: Future<Output = bool>,
{
    let mut link = Link::new(stream, config);
    let reached = link.log_in(framebuffer, &mut authenticate).await?;
    let (link, stream) = link.with_stream(());
    if let Reached::Connected { shared } = reached {
        let (link, ()) = link.with_stream(MaybeTls::plain(stream));
        return Ok(Connection { link, shared });
    }
    let stream = do_tls_handshake(stream, &certificate)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => ServeError::Closed,
            _ => ServeError::Tls(e),
        })?;
    let (mut link, ()) = link.with_stream(MaybeTls::tls(stream));
    link.session
        .tls_started(framebuffer)
        .map_err(ServeError::Protocol)?;
    match link.log_in(framebuffer, &mut authenticate).await? {
        Reached::Connected { shared } => Ok(Connection { link, shared }),
        Reached::StartTls => unreachable!("the login asks for TLS once"),
    }
}
