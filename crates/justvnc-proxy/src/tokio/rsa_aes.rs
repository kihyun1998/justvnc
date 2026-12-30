use tokio::io::{AsyncRead, AsyncWrite};

use super::{Ended, ProxyError, Relay, TargetIdentity};
use crate::rand_core::UnwrapErr;
use crate::{ClientKey, ServerKey, Tap, TargetFailure};

impl<V, P> Relay<V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    pub(super) async fn answer_key(&mut self, key: ServerKey) -> Result<Option<Ended>, ProxyError> {
        match self.judge(TargetIdentity::Key(key)).await? {
            Some(true) => {}
            Some(false) => return Err(self.fail_target(TargetFailure::KeyRefused).await),
            None => return Ok(Some(self.viewer_closed())),
        }
        let made =
            tokio::task::spawn_blocking(|| ClientKey::generate(&mut UnwrapErr(getrandom::SysRng)));
        let Some(made) = self.while_the_viewer_waits(made).await? else {
            return Ok(Some(self.viewer_closed()));
        };
        let client_key = made.map_err(std::io::Error::from)?;
        self.session
            .accept_target_key(client_key, &mut UnwrapErr(getrandom::SysRng));
        Ok(None)
    }
}
