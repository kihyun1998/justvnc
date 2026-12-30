use tokio::io::{AsyncRead, AsyncWrite};

use super::{Ended, Relay, Stopped, TargetIdentity};
use crate::rand_core::UnwrapErr;
use crate::{ClientKey, ServerKey, Tap, TargetFailure};

impl<V, P> Relay<'_, V, P>
where
    V: AsyncRead + AsyncWrite + Unpin,
    P: Tap,
{
    pub(super) async fn answer_key(&mut self, key: ServerKey) -> Result<Option<Ended>, Stopped> {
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
        let client_key = match made {
            Ok(client_key) => client_key,
            Err(e) => {
                let failure = TargetFailure::NoClientKey(e.to_string());
                return Err(self.fail_target(failure).await);
            }
        };
        self.session
            .accept_target_key(client_key, &mut UnwrapErr(getrandom::SysRng));
        Ok(None)
    }
}
