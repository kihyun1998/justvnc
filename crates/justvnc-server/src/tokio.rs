//! Drives a [`ServerSession`] over a Tokio stream.

use std::future::Future;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Credentials, Error, Event, Framebuffer, Rect, ServerConfig, ServerSession};

#[cfg(feature = "tls")]
mod tls;

#[cfg(feature = "tls")]
pub use tls::{InvalidCertificate, MaybeTls, ServerCertificate, accept_tls};

const READ_BUFFER: usize = 64 * 1024;

/// A server role whose handshake with a Viewer has completed.
#[derive(Debug)]
pub struct Connection<S> {
    link: Link<S>,
    shared: bool,
}

/// Why accepting or serving the Viewer failed.
#[derive(Debug)]
pub enum ServeError {
    Protocol(Error),
    Io(std::io::Error),
    /// The TLS handshake failed: a Viewer that does not accept the certificate can end it so. No
    /// credential was asked for. Only `accept_tls` (feature `tls`) gives this.
    Tls(std::io::Error),
    /// The Viewer closed the connection.
    Closed,
}

/// The stream and the session, with the bytes taken from the session and not yet written.
#[derive(Debug)]
struct Link<S> {
    stream: S,
    session: ServerSession,
    buf: Vec<u8>,
    outgoing: Vec<u8>,
    written: usize,
}

enum Reached {
    #[cfg(feature = "tls")]
    StartTls,
    Connected {
        shared: bool,
    },
}

/// Runs the server handshake over `stream`, for the logins that need no TLS. `authenticate`
/// decides every one of them that has credentials: from VNC authentication's challenge and response,
/// or from a password and perhaps a user name. A Viewer it rejects is told "Authentication failure",
/// and the error is returned once that has been sent. `authenticate` can wait before it returns
/// `false`, to slow down somebody who guesses passwords.
///
/// An RSA-AES login (feature `rsa-aes`) computes with the host's RSA key on the thread that polls
/// the future.
///
/// # Panics
///
/// If `config.security` holds a login over TLS
/// ([`SecurityType::uses_tls`](crate::SecurityType::uses_tls)), which only `accept_tls` (feature
/// `tls`) can do, and where [`ServerSession::new`] does.
pub async fn accept<S, F, A, AF>(
    stream: S,
    config: ServerConfig,
    framebuffer: &mut F,
    mut authenticate: A,
) -> Result<Connection<S>, ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Framebuffer,
    A: FnMut(Credentials) -> AF,
    AF: Future<Output = bool>,
{
    assert!(
        !config.security.iter().any(|login| login.uses_tls()),
        "a login over TLS needs a certificate: use accept_tls"
    );
    let mut link = Link::new(stream, config);
    match link.log_in(framebuffer, &mut authenticate).await? {
        Reached::Connected { shared } => Ok(Connection { link, shared }),
        #[cfg(feature = "tls")]
        Reached::StartTls => unreachable!("no login over TLS is offered"),
    }
}

impl<S> Connection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Reads what the Viewer sends next and handles it: input goes to `framebuffer`, and
    /// update requests are answered from it. Cancel-safe, like [`Connection::damage`]: bytes a
    /// cancelled call did not write are written by the next call.
    pub async fn serve<F: Framebuffer>(&mut self, framebuffer: &mut F) -> Result<(), ServeError> {
        self.link.flush().await?;
        self.link.read(framebuffer).await
    }

    /// Tells the session that the pixels in `rect` changed, and sends what a waiting request
    /// asked for.
    pub async fn damage<F: Framebuffer>(
        &mut self,
        rect: Rect,
        framebuffer: &F,
    ) -> Result<(), ServeError> {
        self.link.session.damage(rect, framebuffer);
        self.link.flush().await
    }
}

impl<S> Connection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Tells the session that the pixels now in `rect` were moved there from (`src_x`,
    /// `src_y`); see [`ServerSession::copy`].
    pub async fn copy<F: Framebuffer>(
        &mut self,
        rect: Rect,
        src_x: u16,
        src_y: u16,
        framebuffer: &F,
    ) -> Result<(), ServeError> {
        self.link.session.copy(rect, src_x, src_y, framebuffer);
        self.link.flush().await
    }

    /// Tells the session that the framebuffer may have changed size; see
    /// [`ServerSession::resize`].
    pub async fn resize<F: Framebuffer>(&mut self, framebuffer: &F) -> Result<(), ServeError> {
        let resized = self.link.session.resize(framebuffer);
        self.link.flush().await?;
        resized.map_err(ServeError::Protocol)
    }
}

impl<S> Connection<S> {
    /// The Viewer's ClientInit shared-flag.
    pub fn shared(&self) -> bool {
        self.shared
    }

    /// Whether the session is encrypted. A login can protect the credentials and leave the session
    /// unencrypted: [`ServerSession::is_encrypted`] names those that do.
    pub fn is_encrypted(&self) -> bool {
        self.link.session.is_encrypted()
    }

    /// The stream and the session, to keep driving the connection, and bytes taken from the
    /// session that were not written yet.
    pub fn into_parts(self) -> (S, ServerSession, Vec<u8>) {
        let link = self.link;
        let unwritten = link.outgoing[link.written..].to_vec();
        (link.stream, link.session, unwritten)
    }
}

impl<S> Link<S> {
    fn new(stream: S, config: ServerConfig) -> Self {
        Self {
            stream,
            session: ServerSession::new(config),
            buf: vec![0u8; READ_BUFFER],
            outgoing: Vec::new(),
            written: 0,
        }
    }

    #[cfg(feature = "tls")]
    fn with_stream<T>(self, stream: T) -> (Link<T>, S) {
        let link = Link {
            stream,
            session: self.session,
            buf: self.buf,
            outgoing: self.outgoing,
            written: self.written,
        };
        (link, self.stream)
    }
}

impl<S> Link<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn log_in<F, A, AF>(
        &mut self,
        framebuffer: &mut F,
        authenticate: &mut A,
    ) -> Result<Reached, ServeError>
    where
        F: Framebuffer,
        A: FnMut(Credentials) -> AF,
        AF: Future<Output = bool>,
    {
        self.flush().await?;
        loop {
            while let Some(event) = self.session.poll_event() {
                match event {
                    Event::Authenticate(credentials) => {
                        if authenticate(credentials).await {
                            let accepted = self.session.accept(framebuffer);
                            self.flush().await?;
                            accepted.map_err(ServeError::Protocol)?;
                        } else {
                            self.session.reject("Authentication failure");
                            self.flush().await?;
                            let rejected = self.session.receive(&[], framebuffer);
                            return Err(ServeError::Protocol(
                                rejected.expect_err("a rejected session has ended"),
                            ));
                        }
                    }
                    #[cfg(feature = "tls")]
                    Event::StartTls => return Ok(Reached::StartTls),
                    #[cfg(not(feature = "tls"))]
                    Event::StartTls => unreachable!("no login over TLS is offered"),
                    Event::Connected { shared } => return Ok(Reached::Connected { shared }),
                }
            }
            self.read(framebuffer).await?;
        }
    }

    async fn read<F: Framebuffer>(&mut self, framebuffer: &mut F) -> Result<(), ServeError> {
        let n = match self.stream.read(&mut self.buf).await {
            // rustls gives this where the Viewer closes without TLS's close_notify.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            read => read?,
        };
        if n == 0 {
            return Err(ServeError::Closed);
        }
        let result = self.session.receive(&self.buf[..n], framebuffer);
        self.flush().await?;
        result.map_err(ServeError::Protocol)
    }

    async fn flush(&mut self) -> Result<(), ServeError> {
        while let Some(bytes) = self.session.poll_transmit() {
            self.outgoing.extend_from_slice(&bytes);
        }
        while self.written < self.outgoing.len() {
            let n = self.stream.write(&self.outgoing[self.written..]).await?;
            if n == 0 {
                return Err(ServeError::Io(std::io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.outgoing.clear();
        self.written = 0;
        self.stream.flush().await?;
        Ok(())
    }
}

impl From<std::io::Error> for ServeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Tls(_) => f.write_str("the TLS handshake failed"),
            Self::Closed => f.write_str("the Viewer closed the connection"),
        }
    }
}

impl std::error::Error for ServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => e.source(),
            Self::Io(e) => e.source(),
            Self::Tls(e) => Some(e),
            Self::Closed => None,
        }
    }
}
