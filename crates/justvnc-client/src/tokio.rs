//! Drives a [`ClientSession`] over a Tokio stream.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    ClientConfig, ClientSession, ContinuousUpdatesError, CutTextError, DesktopSizeError, Error,
    Event, PixelFormat, Rect, ServerInit,
};

#[cfg(feature = "rsa-aes")]
mod rsa_aes;
#[cfg(feature = "tls")]
mod tls;

#[cfg(feature = "rsa-aes")]
pub use rsa_aes::connect_rsa_aes;
#[cfg(feature = "tls")]
pub use tls::{MaybeTls, UntrustedCertificate, UntrustedIdentity, connect_tls};

const READ_BUFFER: usize = 64 * 1024;

/// A client role connected to a server whose handshake has completed.
#[derive(Debug)]
pub struct Connection<S> {
    stream: S,
    session: ClientSession,
    desktop: ServerInit,
    buf: Vec<u8>,
}

/// Why connecting or driving the connection failed.
#[derive(Debug)]
pub enum ConnectError {
    Protocol(Error),
    Io(std::io::Error),
    /// The server closed the connection.
    Closed,
    /// The server's name is neither a DNS name nor an IP address. Nothing was sent. Only
    /// `connect_tls` (feature `tls`) gives this.
    InvalidServerName,
    /// The TLS handshake failed. No credential was sent. Only `connect_tls` (feature `tls`) gives
    /// this.
    Tls(std::io::Error),
    /// The server's certificate is not trusted, and the caller did not accept it. No credential was
    /// sent. Only `connect_tls` (feature `tls`) gives this.
    CertificateRefused,
    /// The caller did not accept the server's RSA key. No credential was sent. Only
    /// `connect_rsa_aes` and `connect_tls` give this, with the feature `rsa-aes`.
    ServerKeyRefused,
}

/// Why [`Connection::send_cut_text`] failed.
#[derive(Debug)]
pub enum SendCutTextError {
    /// Nothing was sent, and the connection goes on.
    NotSent(CutTextError),
    Connection(ConnectError),
}

/// Why [`Connection::request_desktop_size`] failed.
#[derive(Debug)]
pub enum RequestDesktopSizeError {
    /// Nothing was sent, and the connection goes on.
    NotSent(DesktopSizeError),
    Connection(ConnectError),
}

/// Why [`Connection::enable_continuous_updates`] or [`Connection::disable_continuous_updates`]
/// failed.
#[derive(Debug)]
pub enum SetContinuousUpdatesError {
    /// Nothing was sent, and the connection goes on.
    NotSent(ContinuousUpdatesError),
    Connection(ConnectError),
}

/// Runs the client handshake over `stream`. It cannot do TLS and cannot ask about a server's key, so
/// it never chooses RSA-AES: it logs in unencrypted, and fails where [`ClientConfig::encryption`] is
/// [`Encryption::Require`](crate::Encryption::Require).
pub async fn connect<S>(mut stream: S, config: ClientConfig) -> Result<Connection<S>, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut session = ClientSession::new(config);
    let mut buf = vec![0; READ_BUFFER];
    let desktop = finish_handshake(&mut stream, &mut session, &mut buf).await?;
    Ok(Connection {
        stream,
        session,
        desktop,
        buf,
    })
}

async fn finish_handshake<S>(
    stream: &mut S,
    session: &mut ClientSession,
    buf: &mut [u8],
) -> Result<ServerInit, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        if let Event::Connected(desktop) = next_event(stream, session, buf).await? {
            return Ok(desktop);
        }
    }
}

impl<S> Connection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Asks the server for the contents of `area`: everything, or only what changed.
    pub async fn request_update(
        &mut self,
        incremental: bool,
        area: Rect,
    ) -> Result<(), ConnectError> {
        self.session.request_update(incremental, area);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Tells the server that `keysym` (an X11 keysym) was pressed or released, as
    /// [`ClientSession::key_event`] does: release the keysym that was pressed.
    pub async fn key_event(&mut self, down: bool, keysym: u32) -> Result<(), ConnectError> {
        self.session.key_event(down, keysym);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Tells the server that the key at `position` was pressed or released, as
    /// [`ClientSession::key_event_with_position`] does.
    pub async fn key_event_with_position(
        &mut self,
        down: bool,
        keysym: u32,
        position: u8,
    ) -> Result<(), ConnectError> {
        self.session.key_event_with_position(down, keysym, position);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Tells the server where the pointer is and which buttons are held.
    pub async fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) -> Result<(), ConnectError> {
        self.session.pointer_event(buttons, x, y);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Gives the server new clipboard text. A server that takes UTF-8 may ask for the text only
    /// when a program there pastes it, and [`Connection::next_event`] is what answers. As with
    /// [`ClientSession::send_cut_text`], `Ok` does not mean the text arrived.
    pub async fn send_cut_text(&mut self, text: &str) -> Result<(), SendCutTextError> {
        self.session
            .send_cut_text(text)
            .map_err(SendCutTextError::NotSent)?;
        flush(&mut self.stream, &mut self.session)
            .await
            .map_err(SendCutTextError::Connection)
    }

    /// Turns the clipboard off or on, as [`ClientSession::set_clipboard`] does.
    pub async fn set_clipboard(&mut self, on: bool) -> Result<(), ConnectError> {
        self.session.set_clipboard(on);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Asks for another JPEG quality, as [`ClientSession::set_jpeg_quality`] does.
    #[cfg(feature = "jpeg")]
    pub async fn set_jpeg_quality(&mut self, level: Option<u8>) -> Result<(), ConnectError> {
        self.session.set_jpeg_quality(level);
        flush(&mut self.stream, &mut self.session).await
    }

    /// Asks the server to make its desktop `width` x `height`, as
    /// [`ClientSession::request_desktop_size`] does. `Ok` means that the request was sent: the
    /// answer comes as [`Event::DesktopSizeAnswered`], and only in an update, so keep an
    /// incremental update request outstanding. A server may never answer.
    pub async fn request_desktop_size(
        &mut self,
        width: u16,
        height: u16,
    ) -> Result<(), RequestDesktopSizeError> {
        self.session
            .request_desktop_size(width, height)
            .map_err(RequestDesktopSizeError::NotSent)?;
        flush(&mut self.stream, &mut self.session)
            .await
            .map_err(RequestDesktopSizeError::Connection)
    }

    /// Lets the server send updates of `area` without being asked for each, as
    /// [`ClientSession::enable_continuous_updates`] does. Call it again with the new area after
    /// [`Event::DesktopResized`].
    pub async fn enable_continuous_updates(
        &mut self,
        area: Rect,
    ) -> Result<(), SetContinuousUpdatesError> {
        self.session
            .enable_continuous_updates(area)
            .map_err(SetContinuousUpdatesError::NotSent)?;
        flush(&mut self.stream, &mut self.session)
            .await
            .map_err(SetContinuousUpdatesError::Connection)
    }

    /// Goes back to updates that are asked for one by one, as
    /// [`ClientSession::disable_continuous_updates`] does. Updates may still come until
    /// [`Event::ContinuousUpdatesEnded`].
    pub async fn disable_continuous_updates(&mut self) -> Result<(), SetContinuousUpdatesError> {
        self.session
            .disable_continuous_updates()
            .map_err(SetContinuousUpdatesError::NotSent)?;
        flush(&mut self.stream, &mut self.session)
            .await
            .map_err(SetContinuousUpdatesError::Connection)
    }

    /// Waits for the session's next event, reading from the server and answering it as needed. A
    /// server's fence is answered by the first call after the one that gave the last event before
    /// it, so a host that is slow to call again slows the server down. Where the server sends
    /// something the session cannot read, every event before it still comes first, and then the error.
    /// Where the server no longer takes an answer, the events left come first too.
    /// Cancel-safe: a cancelled call loses no bytes and no events, and the next call on the
    /// connection first sends what is left of an answer cut short.
    pub async fn next_event(&mut self) -> Result<Event, ConnectError> {
        next_event(&mut self.stream, &mut self.session, &mut self.buf).await
    }
}

impl<S> Connection<S> {
    /// The desktop the server described in ServerInit.
    pub fn desktop(&self) -> &ServerInit {
        &self.desktop
    }

    /// Whether the session is encrypted. A login can protect the credentials and leave the session
    /// unencrypted: [`ClientSession::is_encrypted`] names those that do.
    pub fn is_encrypted(&self) -> bool {
        self.session.is_encrypted()
    }

    /// The pixel format rectangles arrive in.
    pub fn pixel_format(&self) -> PixelFormat {
        self.session
            .pixel_format()
            .expect("a Connection exists only after the handshake")
    }

    /// The stream and the session, to keep driving the connection. A stream in TLS is ended with
    /// `MaybeTls::close`.
    pub fn into_parts(self) -> (S, ClientSession) {
        (self.stream, self.session)
    }
}

async fn next_event<S>(
    stream: &mut S,
    session: &mut ClientSession,
    buf: &mut [u8],
) -> Result<Event, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let flushed = flush(stream, session).await;
        if let Some(event) = session.poll_event().map_err(ConnectError::Protocol)? {
            return Ok(event);
        }
        flushed?;
        let n = match stream.read(buf).await {
            // rustls gives this where the server closes without TLS's close_notify.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            read => read?,
        };
        if n == 0 {
            return Err(ConnectError::Closed);
        }
        if session.receive(&buf[..n]).is_err()
            && let Some(event) = session.poll_event().map_err(ConnectError::Protocol)?
        {
            return Ok(event);
        }
    }
}

async fn flush<S>(stream: &mut S, session: &mut ClientSession) -> Result<(), ConnectError>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all_buf(session.unsent()).await?;
    stream.flush().await?;
    Ok(())
}

impl From<std::io::Error> for ConnectError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Closed => f.write_str("the server closed the connection"),
            Self::InvalidServerName => {
                f.write_str("the server's name is neither a DNS name nor an IP address")
            }
            Self::Tls(_) => f.write_str("the TLS handshake failed"),
            Self::CertificateRefused => {
                f.write_str("the server's certificate is not trusted and was not accepted")
            }
            Self::ServerKeyRefused => f.write_str("the server's RSA key was not accepted"),
        }
    }
}

impl std::fmt::Display for SendCutTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(e) => e.fmt(f),
            Self::Connection(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SendCutTextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotSent(e) => e.source(),
            Self::Connection(e) => e.source(),
        }
    }
}

impl std::fmt::Display for RequestDesktopSizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(e) => e.fmt(f),
            Self::Connection(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for RequestDesktopSizeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotSent(e) => e.source(),
            Self::Connection(e) => e.source(),
        }
    }
}

impl std::fmt::Display for SetContinuousUpdatesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSent(e) => e.fmt(f),
            Self::Connection(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SetContinuousUpdatesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotSent(e) => e.source(),
            Self::Connection(e) => e.source(),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => e.source(),
            Self::Io(e) => e.source(),
            Self::Closed => None,
            Self::Tls(e) => Some(e),
            Self::InvalidServerName | Self::CertificateRefused | Self::ServerKeyRefused => None,
        }
    }
}
