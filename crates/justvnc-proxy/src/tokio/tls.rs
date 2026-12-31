use justvnc_tls::{Certificate, MaybeTls, ServerName, StartTlsError, accept_tls, start_tls};
pub use justvnc_tls::{InvalidCertificate, ServerCertificate};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{
    Ended, ProxyError, Reached, Relay, Stop, Stopped, Target, TargetCertificate, TargetIdentity,
    finish, log_viewer_in, relay,
};
use crate::{Credentials, ProxyConfig, ProxySession, Tap, TargetFailure};

/// As [`serve`](super::serve), for the logins over TLS too: `certificate` is what their Viewers are
/// shown. The other logins of `config.security` go on without TLS.
///
/// Make the certificate once and give each connection a clone. To replace it, make a new one and give
/// that to the connections that follow: those already made go on with theirs.
///
/// # Panics
///
/// Where [`ProxySession::new`] does, and where TLS is to start on either side and the runtime is not
/// Tokio's or has no timer (`enable_time`).
pub async fn serve_tls<V, T, P, A, AF, C, CF>(
    mut viewer: V,
    certificate: ServerCertificate,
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
    let mut session = ProxySession::new(config).with_tap(tap);
    let mut viewer_in_tls = None;
    let mut target_in_tls = None;
    let served = async {
        if let Reached::TargetNeeded =
            log_viewer_in(&mut viewer, &mut session, &mut authenticate).await?
        {
            return relay(viewer, &mut session, connect, &mut target_in_tls).await;
        }
        let viewer = match accept_tls(viewer, &certificate).await {
            Ok(viewer) => viewer_in_tls.insert(MaybeTls::tls(viewer)),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                session.viewer_closed();
                return Err(Stopped::ViewerClosed);
            }
            Err(e) => return Err(Stopped::ViewerTls(e)),
        };
        session.viewer_tls_started().map_err(Stopped::Protocol)?;
        match log_viewer_in(viewer, &mut session, &mut authenticate).await? {
            Reached::TargetNeeded => relay(viewer, &mut session, connect, &mut target_in_tls).await,
            Reached::StartTls => unreachable!("the login asks for TLS once"),
        }
    }
    .await;
    let ended = finish(session, served);
    tokio::join!(close(viewer_in_tls), close(target_in_tls));
    ended
}

pub(super) async fn close<S>(stream: Option<MaybeTls<S>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(stream) = stream {
        stream.close().await;
    }
}

impl<V, P> Relay<'_, V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    pub(super) async fn run_in_tls<T>(
        &mut self,
        stream: T,
        server_name: &str,
        in_tls: &mut Option<MaybeTls<T>>,
    ) -> Result<Ended, Stopped>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(server_name) = ServerName::new(server_name) else {
            return Err(self.fail_target(TargetFailure::InvalidName).await);
        };
        let started = self
            .while_the_viewer_waits(start_tls(stream, server_name))
            .await?;
        let (stream, certificate) = match started {
            Some(Ok(started)) => started,
            Some(Err(StartTlsError::Closed)) => return Ok(self.target_closed().await),
            Some(Err(StartTlsError::Handshake(e))) => {
                return Err(self.fail_target(TargetFailure::Tls(e.to_string())).await);
            }
            None => return Ok(self.viewer_closed()),
        };
        let stream = in_tls.insert(MaybeTls::tls(stream));
        match self.judge(certificate.into()).await? {
            Some(true) => {
                self.in_tls = true;
                self.session.target_tls_started();
            }
            Some(false) => return Err(self.fail_target(TargetFailure::CertificateRefused).await),
            None => return Ok(self.viewer_closed()),
        }
        match self.run(stream).await? {
            Stop::Ended(ended) => Ok(ended),
            Stop::StartTls => unreachable!("the login asks for TLS once"),
        }
    }
}

impl From<Certificate> for TargetIdentity {
    fn from(certificate: Certificate) -> Self {
        let Certificate {
            der,
            sha256,
            system_trust,
        } = certificate;
        Self::Certificate(TargetCertificate {
            der,
            sha256,
            system_trust,
        })
    }
}
