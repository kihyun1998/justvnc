//! What the interop tests put between them and TigerVNC.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, copy_bidirectional,
    duplex,
};
use tokio::net::TcpStream;

pub async fn server_at(variable: &str) -> TcpStream {
    let addr = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    TcpStream::connect(addr).await.unwrap()
}

#[derive(Debug)]
pub struct ObservedStream<S = TcpStream> {
    stream: S,
    pub received: usize,
    /// What the client sent, readable also after the stream is gone.
    pub sent: Arc<Mutex<Vec<u8>>>,
}

impl<S> ObservedStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            received: 0,
            sent: Arc::default(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.received += buf.filled().len() - before;
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.sent.lock().unwrap().extend(&buf[..written]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// TigerVNC as if it offered `security_types` alone, since our preference would otherwise
/// choose 129 every time.
pub async fn offering_only(security_types: &'static [u8]) -> DuplexStream {
    let mut server = server_at("JUSTVNC_TIGERVNC_RSA_ADDR").await;
    let (client, mut relay) = duplex(1 << 16);
    tokio::spawn(async move {
        let mut version = [0; 12];
        server.read_exact(&mut version).await.unwrap();
        relay.write_all(&version).await.unwrap();
        relay.read_exact(&mut version).await.unwrap();
        server.write_all(&version).await.unwrap();
        let mut offered = vec![0; usize::from(server.read_u8().await.unwrap())];
        server.read_exact(&mut offered).await.unwrap();
        assert!(
            security_types.iter().all(|t| offered.contains(t)),
            "{offered:?}"
        );
        let count = u8::try_from(security_types.len()).unwrap();
        let list = [&[count], security_types].concat();
        relay.write_all(&list).await.unwrap();
        // Fails where either side closes while the other still sends.
        let _ = copy_bidirectional(&mut relay, &mut server).await;
    });
    client
}
