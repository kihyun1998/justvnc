//! Drives a [`ProxySession`] over two Tokio streams.

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    Credentials, Error, Event, Password, ProxyConfig, ProxySession, ServerKey, Tap, TargetFailure,
    TargetLogin,
};

#[cfg(feature = "rsa-aes")]
mod rsa_aes;
#[cfg(feature = "tls")]
mod tls;

#[cfg(feature = "tls")]
use justvnc_tls::MaybeTls;
#[cfg(feature = "tls")]
pub use tls::{InvalidCertificate, ServerCertificate, serve_tls};

const READ_BUFFER: usize = 64 * 1024;

/// How a relayed session ended normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    ViewerClosed,
    TargetClosed,
    /// The Tap ended it, with this reason.
    ByTap(String),
}

/// Why the Proxy stopped before either side closed.
#[derive(Debug)]
pub enum ProxyError {
    Protocol(Error),
    Io(std::io::Error),
    /// The TLS handshake with the Viewer failed: a Viewer that does not accept the certificate can
    /// end it so. No credential was asked for. Only `serve_tls` (feature `tls`) gives this.
    ViewerTls(std::io::Error),
    /// The Viewer closed the connection before the relay started.
    ViewerClosed,
}

/// A connection to a Target and how to log in to it, which `connect` gives [`serve`].
///
/// ```
/// # fn target(stream: tokio::io::DuplexStream) -> justvnc_proxy::tokio::Target<tokio::io::DuplexStream> {
/// use justvnc_proxy::tokio::{Target, TargetIdentity};
///
/// Target {
///     username: Some("alice".into()),
///     password: Some("target-secret".into()),
///     require_encryption: true,
///     ..Target::new(stream, "vnc.example")
/// }
/// .judged_by(|identity| async move { identity.sha256() == &[0; 32] })
/// # }
/// ```
pub struct Target<T> {
    pub stream: T,
    /// The DNS name or the IP address the Target was reached by, without a port. Its certificate is
    /// checked for that name, and a name that is neither fails a login over TLS
    /// ([`TargetFailure::InvalidName`]).
    pub server_name: String,
    /// The user name, for a Target that asks for one with the password: VeNCrypt's X509Plain, and
    /// RSA-AES.
    pub username: Option<String>,
    /// The Target's own password.
    pub password: Option<Password>,
    /// Fail with [`HandshakeError::EncryptionUnavailable`](crate::HandshakeError), before a
    /// credential is sent, where the Target leg would not be encrypted. Off, such a Target is
    /// logged in to all the same, and [`Event::TargetConnected`] says that it is not encrypted.
    /// Somebody on the network can make a Target look like one that has no encryption.
    pub require_encryption: bool,
    /// Decides whether this is the right Target. Without it no encrypted login is chosen.
    pub judge: Option<Judge>,
}

/// Says whether a Target that showed this identity is the right one.
pub type Judge =
    Box<dyn FnOnce(TargetIdentity) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send>;

/// What a Target showed to say who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetIdentity {
    /// A certificate, whose key the Target holds. Comes only with the feature `tls`.
    Certificate(TargetCertificate),
    /// An RSA key (RSA-AES), which nothing ever vouches for. Comes only with the feature
    /// `rsa-aes`.
    Key(ServerKey),
}

/// A Target's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCertificate {
    /// The certificate, in DER.
    pub der: Vec<u8>,
    /// Its SHA-256 fingerprint: the digest of `der`.
    pub sha256: [u8; 32],
    /// Whether the operating system trusts it for [`Target::server_name`], and if not, why, for a
    /// person to read. Control characters from the Target are escaped.
    pub system_trust: Result<(), String>,
}

impl<T> Target<T> {
    /// A Target without credentials, logged in to unencrypted.
    pub fn new(stream: T, server_name: impl Into<String>) -> Self {
        Self {
            stream,
            server_name: server_name.into(),
            username: None,
            password: None,
            require_encryption: false,
            judge: None,
        }
    }

    /// Lets the Proxy log in encrypted: over TLS where the Target has a certificate (feature
    /// `tls`), or with RSA-AES (feature `rsa-aes`). [`TargetLogin`] says which login is taken.
    ///
    /// `judge` is asked about every certificate, also one the operating system trusts, and about
    /// every key, and the login goes on only if it returns `true`. No credential is sent before
    /// that. There is no time limit on the answer; it is no longer waited for once the Viewer
    /// leaves or has sent more than 64 KiB.
    ///
    /// Nothing is remembered between sessions. A program that accepts a certificate or a key should
    /// keep its SHA-256 fingerprint with the Target's name, compare it the next time, and treat a
    /// changed one as a warning: somebody may be sitting between the Proxy and the Target.
    pub fn judged_by<F, Fut>(self, judge: F) -> Self
    where
        F: FnOnce(TargetIdentity) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        Self {
            judge: Some(Box::new(|identity| Box::pin(judge(identity)))),
            ..self
        }
    }
}

impl TargetIdentity {
    /// The SHA-256 fingerprint of the certificate or the key.
    pub fn sha256(&self) -> &[u8; 32] {
        match self {
            Self::Certificate(certificate) => &certificate.sha256,
            Self::Key(key) => &key.sha256,
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Target<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("stream", &self.stream)
            .field("server_name", &self.server_name)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("require_encryption", &self.require_encryption)
            .finish_non_exhaustive()
    }
}

/// Serves one Viewer on `viewer`, with `tap` looking at every relayed message and told every
/// [`Event`]. `authenticate` decides every login that has credentials: from VNC authentication's
/// challenge and response, or from a password and perhaps a user name. A Viewer it rejects is told
/// "Authentication failure", and `authenticate` can wait before it returns `false`, to slow down
/// somebody who guesses passwords. Once the Viewer is through, `connect` connects to the Target and
/// returns the stream and how to log in to it, or the reason the Viewer is refused. Then messages
/// are relayed until either side closes.
///
/// However it ends, the last event `tap` is told is [`Event::Closed`], once. It is not told where
/// the future is dropped before it ends.
///
/// A connection in TLS is ended with TLS's close_notify, which is waited for up to 5 seconds where
/// the other side does not read. Dropping the future leaves it out, and the other side cannot tell
/// that from a connection that was cut off.
///
/// With the feature `tls` or `rsa-aes` it runs on a Tokio runtime, whose blocking threads do the
/// operating system's check of a certificate and make the Proxy's own RSA key. A Viewer's RSA-AES
/// login computes with the host's RSA key on the thread that polls the future.
///
/// # Panics
///
/// If `config.security` holds a login over TLS
/// ([`SecurityType::uses_tls`](crate::SecurityType::uses_tls)), which only `serve_tls` (feature
/// `tls`) can do, and where [`ProxySession::new`] does. Also where a Target is to be logged in to
/// over TLS and the runtime has no timer (`enable_time`).
pub async fn serve<V, T, P, A, AF, C, CF>(
    mut viewer: V,
    config: ProxyConfig,
    tap: P,
    mut authenticate: A,
    connect: C,
) -> Result<Ended, ProxyError>
where
    V: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
    A: FnMut(Credentials) -> AF,
    AF: Future<Output = bool>,
    C: FnOnce() -> CF,
    CF: Future<Output = Result<Target<T>, String>>,
{
    assert!(
        !config.security.iter().any(|login| login.uses_tls()),
        "a login over TLS needs a certificate: use serve_tls"
    );
    let mut session = ProxySession::new(config).with_tap(tap);
    #[cfg(feature = "tls")]
    let mut target_in_tls = None;
    let served = async {
        match log_viewer_in(&mut viewer, &mut session, &mut authenticate).await? {
            #[cfg(not(feature = "tls"))]
            Reached::TargetNeeded => relay(viewer, &mut session, connect).await,
            #[cfg(feature = "tls")]
            Reached::TargetNeeded => relay(viewer, &mut session, connect, &mut target_in_tls).await,
            #[cfg(feature = "tls")]
            Reached::StartTls => unreachable!("no login over TLS is offered"),
        }
    }
    .await;
    let ended = finish(session, served);
    #[cfg(feature = "tls")]
    tls::close(target_in_tls).await;
    ended
}

fn finish<P: Tap>(
    mut session: ProxySession<P>,
    served: Result<Ended, Stopped>,
) -> Result<Ended, ProxyError> {
    let result = served.map_err(|stopped| match stopped {
        Stopped::Protocol(error) => ProxyError::Protocol(error),
        Stopped::ViewerClosed => ProxyError::ViewerClosed,
        Stopped::ViewerLost(error) => {
            session.viewer_lost(&error.to_string());
            ProxyError::Io(error)
        }
        #[cfg(feature = "tls")]
        Stopped::ViewerTls(error) => {
            session.viewer_lost(&error.to_string());
            ProxyError::ViewerTls(error)
        }
        Stopped::TargetLost(error) => {
            session.target_lost(&error.to_string());
            ProxyError::Io(error)
        }
    });
    while next_event(&mut session).is_some() {}
    result
}

enum Stopped {
    Protocol(Error),
    ViewerClosed,
    ViewerLost(std::io::Error),
    #[cfg(feature = "tls")]
    ViewerTls(std::io::Error),
    TargetLost(std::io::Error),
}

enum Reached {
    #[cfg(feature = "tls")]
    StartTls,
    TargetNeeded,
}

async fn log_viewer_in<V, P, A, AF>(
    viewer: &mut V,
    session: &mut ProxySession<P>,
    authenticate: &mut A,
) -> Result<Reached, Stopped>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
    A: FnMut(Credentials) -> AF,
    AF: Future<Output = bool>,
{
    let mut buf = vec![0u8; READ_BUFFER];
    flush_viewer(viewer, session).await?;
    loop {
        while let Some(event) = next_event(session) {
            match event {
                Event::Authenticate(credentials) => {
                    if authenticate(credentials).await {
                        session.accept();
                    } else {
                        session.reject("Authentication failure");
                        flush_viewer(viewer, session).await?;
                        return Err(ended(session));
                    }
                }
                #[cfg(feature = "tls")]
                Event::StartViewerTls => return Ok(Reached::StartTls),
                Event::TargetNeeded => return Ok(Reached::TargetNeeded),
                _ => {}
            }
        }
        let n = read_viewer(viewer, &mut buf).await?;
        if n == 0 {
            session.viewer_closed();
            return Err(Stopped::ViewerClosed);
        }
        let received = session.receive_viewer(&buf[..n]);
        flush_viewer(viewer, session).await?;
        received.map_err(Stopped::Protocol)?;
    }
}

async fn relay<V, T, P, C, CF>(
    mut viewer: V,
    session: &mut ProxySession<P>,
    connect: C,
    #[cfg(feature = "tls")] target_in_tls: &mut Option<MaybeTls<T>>,
) -> Result<Ended, Stopped>
where
    V: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
    C: FnOnce() -> CF,
    CF: Future<Output = Result<Target<T>, String>>,
{
    let target = match connect().await {
        Ok(target) => target,
        Err(reason) => {
            session.refuse(&reason);
            flush_viewer(&mut viewer, session).await?;
            return Err(ended(session));
        }
    };
    let judged = target.judge.is_some();
    session.connect_target(TargetLogin {
        username: target.username,
        password: target.password,
        require_encryption: target.require_encryption,
        tls: cfg!(feature = "tls") && judged,
        server_keys: cfg!(feature = "rsa-aes") && judged,
    });
    let mut relay = Relay {
        viewer,
        session,
        #[cfg(any(feature = "tls", feature = "rsa-aes"))]
        judge: target.judge,
        #[cfg(feature = "tls")]
        in_tls: false,
        viewer_buf: vec![0u8; READ_BUFFER],
        target_buf: vec![0u8; READ_BUFFER],
    };
    let mut stream = target.stream;
    match relay.run(&mut stream).await? {
        Stop::Ended(ended) => Ok(ended),
        #[cfg(feature = "tls")]
        Stop::StartTls => {
            relay
                .run_in_tls(stream, &target.server_name, target_in_tls)
                .await
        }
    }
}

struct Relay<'a, V, P> {
    viewer: V,
    session: &'a mut ProxySession<P>,
    #[cfg(any(feature = "tls", feature = "rsa-aes"))]
    judge: Option<Judge>,
    #[cfg(feature = "tls")]
    in_tls: bool,
    viewer_buf: Vec<u8>,
    target_buf: Vec<u8>,
}

enum Stop {
    Ended(Ended),
    #[cfg(feature = "tls")]
    StartTls,
}

impl<V, P> Relay<'_, V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    async fn run<T>(&mut self, target: &mut T) -> Result<Stop, Stopped>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.flush(target).await?;
        loop {
            // Reads are cancel-safe, so whichever completes first is handled and the other is
            // started again; writes happen outside the select.
            let result = tokio::select! {
                n = read_viewer(&mut self.viewer, &mut self.viewer_buf) => match n? {
                    0 => return Ok(Stop::Ended(self.viewer_closed())),
                    n => self.session.receive_viewer(&self.viewer_buf[..n]),
                },
                n = target.read(&mut self.target_buf) => match closed_without_goodbye(n) {
                    Ok(0) => return Ok(Stop::Ended(self.target_closed().await)),
                    Ok(n) => self.session.receive_target(&self.target_buf[..n]),
                    Err(e) => return Err(self.target_stream_failed(e).await),
                },
            };
            self.flush(target).await?;
            while let Some(event) = next_event(self.session) {
                match event {
                    #[cfg(feature = "tls")]
                    Event::StartTargetTls => return Ok(Stop::StartTls),
                    #[cfg(feature = "rsa-aes")]
                    Event::TargetKey(key) => {
                        if let Some(ended) = self.answer_key(key).await? {
                            return Ok(Stop::Ended(ended));
                        }
                        self.flush(target).await?;
                    }
                    _ => {}
                }
            }
            match result {
                Ok(()) => {}
                Err(Error::Ended(reason)) => return Ok(Stop::Ended(Ended::ByTap(reason))),
                Err(e) => return Err(Stopped::Protocol(e)),
            }
        }
    }

    async fn flush<T: AsyncWrite + Unpin>(&mut self, target: &mut T) -> Result<(), Stopped> {
        flush_viewer(&mut self.viewer, self.session).await?;
        match flush_target(target, self.session).await {
            Ok(()) => Ok(()),
            Err(e) => Err(self.target_stream_failed(e).await),
        }
    }

    async fn target_stream_failed(&mut self, error: std::io::Error) -> Stopped {
        if self.session.target_is_up() {
            return Stopped::TargetLost(error);
        }
        let failure = match error.to_string() {
            #[cfg(feature = "tls")]
            reason if self.in_tls => TargetFailure::Tls(reason),
            reason => TargetFailure::Io(reason),
        };
        self.fail_target(failure).await
    }

    async fn fail_target(&mut self, failure: TargetFailure) -> Stopped {
        self.session.fail_target(failure);
        match flush_viewer(&mut self.viewer, self.session).await {
            Ok(()) => ended(self.session),
            Err(stopped) => stopped,
        }
    }

    fn viewer_closed(&mut self) -> Ended {
        self.session.viewer_closed();
        Ended::ViewerClosed
    }

    async fn target_closed(&mut self) -> Ended {
        self.session.target_closed();
        let _ = flush_viewer(&mut self.viewer, self.session).await;
        Ended::TargetClosed
    }
}

#[cfg(any(feature = "tls", feature = "rsa-aes"))]
impl<V, P> Relay<'_, V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    async fn while_the_viewer_waits<W: Future>(
        &mut self,
        work: W,
    ) -> Result<Option<W::Output>, Stopped> {
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                done = &mut work => return Ok(Some(done)),
                n = read_viewer(&mut self.viewer, &mut self.viewer_buf) => match n? {
                    0 => return Ok(None),
                    n => self
                        .session
                        .receive_viewer(&self.viewer_buf[..n])
                        .map_err(Stopped::Protocol)?,
                },
            }
        }
    }

    async fn judge(&mut self, identity: TargetIdentity) -> Result<Option<bool>, Stopped> {
        let judge = self
            .judge
            .take()
            .expect("a Target shows one identity, and only where there is a judge");
        self.while_the_viewer_waits(judge(identity)).await
    }
}

async fn read_viewer<V>(viewer: &mut V, buf: &mut [u8]) -> Result<usize, Stopped>
where
    V: AsyncRead + Unpin,
{
    closed_without_goodbye(viewer.read(buf).await).map_err(Stopped::ViewerLost)
}

/// rustls gives `UnexpectedEof` where the peer closes without TLS's close_notify.
fn closed_without_goodbye(read: std::io::Result<usize>) -> std::io::Result<usize> {
    match read {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        read => read,
    }
}

/// The session's next event, after the Tap has been told of it.
fn next_event<P: Tap>(session: &mut ProxySession<P>) -> Option<Event> {
    let event = session.poll_event()?;
    session.tap_mut().event(&event);
    Some(event)
}

/// The error a session that has ended returns.
fn ended<P: Tap>(session: &mut ProxySession<P>) -> Stopped {
    Stopped::Protocol(
        session
            .receive_viewer(&[])
            .expect_err("a refused session has ended"),
    )
}

async fn flush_viewer<V, P>(viewer: &mut V, session: &mut ProxySession<P>) -> Result<(), Stopped>
where
    V: AsyncWrite + Unpin,
    P: Tap,
{
    while let Some(bytes) = session.poll_viewer() {
        viewer
            .write_all(&bytes)
            .await
            .map_err(Stopped::ViewerLost)?;
    }
    viewer.flush().await.map_err(Stopped::ViewerLost)
}

async fn flush_target<T, P>(target: &mut T, session: &mut ProxySession<P>) -> std::io::Result<()>
where
    T: AsyncWrite + Unpin,
    P: Tap,
{
    while let Some(bytes) = session.poll_target() {
        target.write_all(&bytes).await?;
    }
    target.flush().await
}

impl From<std::io::Error> for ProxyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::ViewerTls(_) => f.write_str("the TLS handshake with the Viewer failed"),
            Self::ViewerClosed => {
                f.write_str("the Viewer closed the connection before the relay started")
            }
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => e.source(),
            Self::Io(e) => e.source(),
            Self::ViewerTls(e) => Some(e),
            Self::ViewerClosed => None,
        }
    }
}
