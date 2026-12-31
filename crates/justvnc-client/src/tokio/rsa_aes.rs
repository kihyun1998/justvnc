//! RSA-AES in the tokio driver: the question about the server's key, and the client's own key.

use tokio::io::{AsyncRead, AsyncWrite};

use super::{ConnectError, Connection, READ_BUFFER, finish_handshake, next_event};
use crate::{ClientConfig, ClientSession, Event, Host, ServerKey};

/// Runs the client handshake over `stream`, with RSA-AES where the server has it. It needs no TLS:
/// a program that has the feature `tls` too reaches more servers with `connect_tls`, which also
/// takes RSA-AES.
///
/// Nothing vouches for a server's RSA key, so `accept_server_key` is asked about every one, and the
/// connection goes on only if it returns `true`. No credential is sent before that, and there is no
/// time limit on the answer: dropping the future ends the connection.
///
/// Nothing is remembered between connections. A program that accepts a key should keep its
/// [`ServerKey::sha256`] with the server's name, compare it the next time, and treat a changed one
/// as a warning: somebody may be sitting between it and the server.
///
/// [`Connection::is_encrypted`] says whether the session is encrypted. It is not where the server
/// has only the types that protect the login alone (6 and 130), nor where it is logged in to as
/// [`connect`](super::connect) does, without a question: a server that has no RSA-AES, or one that
/// has 6 or 130 and lets a client without a password in. To refuse both, set
/// [`ClientConfig::encryption`] to [`Encryption::Require`](crate::Encryption::Require).
///
/// It runs on a Tokio runtime, whose blocking threads make the client's own key
/// ([`ClientSession::accept_server_key`]).
pub async fn connect_rsa_aes<S, F, Fut>(
    mut stream: S,
    config: ClientConfig,
    accept_server_key: F,
) -> Result<Connection<S>, ConnectError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(ServerKey) -> Fut,
    Fut: Future<Output = bool>,
{
    let host = Host {
        tls: false,
        server_keys: true,
    };
    let mut session = ClientSession::with_host(config, host);
    let mut buf = vec![0; READ_BUFFER];
    let desktop = match next_event(&mut stream, &mut session, &mut buf).await? {
        Event::ServerKey(key) => {
            session = go_on_if_accepted(session, accept_server_key(key)).await?;
            finish_handshake(&mut stream, &mut session, &mut buf).await?
        }
        Event::Connected(desktop) => desktop,
        event => unreachable!("{event:?} before the handshake ended"),
    };
    Ok(Connection {
        stream,
        session,
        desktop,
        buf,
    })
}

pub(super) async fn go_on_if_accepted(
    mut session: ClientSession,
    accepted: impl Future<Output = bool>,
) -> Result<ClientSession, ConnectError> {
    if !accepted.await {
        return Err(ConnectError::ServerKeyRefused);
    }
    let session = tokio::task::spawn_blocking(move || {
        session.accept_server_key();
        session
    });
    Ok(session.await.map_err(std::io::Error::from)?)
}
