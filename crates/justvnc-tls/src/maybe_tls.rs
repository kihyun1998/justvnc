use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsStream;

const CLOSE_LIMIT: Duration = Duration::from_secs(5);

pub(crate) fn assert_the_runtime_can_time_the_close() {
    drop(tokio::time::sleep(CLOSE_LIMIT));
}

/// The stream of a connection whose login may go through TLS: TLS over `S` where it did, and `S`
/// alone otherwise. RSA-AES encrypts over `S` alone, so a session over either can be encrypted.
#[derive(Debug)]
pub struct MaybeTls<S>(Transport<S>);

#[derive(Debug)]
enum Transport<S> {
    Plain(S),
    Tls(Box<TlsStream<S>>),
}

impl<S> MaybeTls<S> {
    /// `stream` as it is.
    pub fn plain(stream: S) -> Self {
        Self(Transport::Plain(stream))
    }

    /// TLS that has been started, by either side.
    pub fn tls(stream: impl Into<TlsStream<S>>) -> Self {
        Self(Transport::Tls(Box::new(stream.into())))
    }

    /// The stream below TLS, or the stream itself. Reading or writing it directly breaks TLS.
    pub fn get_ref(&self) -> &S {
        match &self.0 {
            Transport::Plain(stream) => stream,
            Transport::Tls(stream) => stream.get_ref().0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MaybeTls<S> {
    /// Ends the connection. TLS is closed with its close_notify, which tells the other side that
    /// nothing was cut off (RFC 8446 6.1); dropping the stream leaves that out. It is waited for up
    /// to 5 seconds where the other side does not read, and an error is not reported, since the
    /// connection is over either way. A stream without TLS is only dropped.
    ///
    /// # Panics
    ///
    /// In TLS, if it does not run on a Tokio runtime with a timer (`enable_time`).
    pub async fn close(self) {
        if let Transport::Tls(mut stream) = self.0 {
            let _ = tokio::time::timeout(CLOSE_LIMIT, stream.shutdown()).await;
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
