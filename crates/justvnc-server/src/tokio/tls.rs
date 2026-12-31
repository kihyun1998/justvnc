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
/// A login that fails inside TLS ends it with TLS's close_notify, which is waited for up to 5 seconds
/// where the Viewer does not read. To end the session that way too, call [`Connection::close`].
/// Dropping the connection, or this future, leaves it out.
///
/// # Panics
///
/// Where [`ServerSession::new`](crate::ServerSession::new) does, and where TLS is to start and the
/// runtime is not Tokio's or has no timer (`enable_time`).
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
    let reached = match link.session.tls_started(framebuffer) {
        Ok(()) => link.log_in(framebuffer, &mut authenticate).await,
        Err(e) => Err(ServeError::Protocol(e)),
    };
    match reached {
        Ok(Reached::Connected { shared }) => Ok(Connection { link, shared }),
        Ok(Reached::StartTls) => unreachable!("the login asks for TLS once"),
        Err(e) => {
            link.stream.close().await;
            Err(e)
        }
    }
}

impl<S> Connection<MaybeTls<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Ends the session, with TLS's close_notify where it is in TLS
    /// ([`MaybeTls::close`]). A Viewer whose connection is only dropped cannot tell the end from a
    /// connection that was cut off. Bytes that a cancelled call left unwritten are not sent.
    pub async fn close(self) {
        self.link.stream.close().await;
    }
}
