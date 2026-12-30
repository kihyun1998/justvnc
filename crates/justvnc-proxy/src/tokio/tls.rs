use justvnc_tls::{Certificate, ServerName, StartTlsError, start_tls};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Ended, ProxyError, Relay, Stop, TargetCertificate, TargetIdentity};
use crate::{Tap, TargetFailure};

impl<V, P> Relay<V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    pub(super) async fn run_in_tls<T>(
        &mut self,
        stream: T,
        server_name: &str,
    ) -> Result<Ended, ProxyError>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(server_name) = ServerName::new(server_name) else {
            return Err(self.fail_target(TargetFailure::InvalidName).await);
        };
        let started = self
            .while_the_viewer_waits(start_tls(stream, server_name))
            .await?;
        let (mut stream, certificate) = match started {
            Some(Ok(started)) => started,
            Some(Err(StartTlsError::Closed)) => return Ok(self.target_closed().await),
            Some(Err(StartTlsError::Handshake(e))) => {
                return Err(self.fail_target(TargetFailure::Tls(e.to_string())).await);
            }
            None => return Ok(self.viewer_closed()),
        };
        match self.judge(certificate.into()).await? {
            Some(true) => {
                self.in_tls = true;
                self.session.target_tls_started();
            }
            Some(false) => return Err(self.fail_target(TargetFailure::CertificateRefused).await),
            None => return Ok(self.viewer_closed()),
        }
        match self.run(&mut stream).await? {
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
