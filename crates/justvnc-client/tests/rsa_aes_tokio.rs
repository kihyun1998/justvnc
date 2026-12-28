//! RSA-AES in the client role's tokio adapter, against a scripted server over an in-memory stream.
#![cfg(all(feature = "rsa-aes", feature = "tokio"))]

mod common;

use std::cell::Cell;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use common::rsa_aes::{
    ASKS_USERNAME_AND_PASSWORD, CLIENT_KEY_LEN, CLIENT_RANDOM_LEN, ScriptedServer,
};
use common::{VERSION_3_8, config, in_time, requiring_encryption, server_init};
use justvnc_client::tokio::{ConnectError, connect, connect_rsa_aes};
use justvnc_client::{ClientConfig, Error, Event, HandshakeError, ServerKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::oneshot;

const CREDENTIALS: &[u8] = b"\x07justvnc\x0ejustvnc-secret";

fn with_user() -> ClientConfig {
    config(Some("justvnc"), Some("justvnc-secret"))
}

async fn never_asked(key: ServerKey) -> bool {
    panic!("asked about {key:?}");
}

/// Plays a server that offers `security_types`, up to its key, after the client took `chosen`.
async fn up_to_key(stream: &mut DuplexStream, security_types: &[u8], chosen: u8) -> ScriptedServer {
    let server = ScriptedServer::new(chosen);
    stream.write_all(VERSION_3_8).await.unwrap();
    stream.read_exact(&mut [0; 12]).await.unwrap();
    let count = u8::try_from(security_types.len()).unwrap();
    let list = [&[count], security_types].concat();
    stream.write_all(&list).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), chosen);
    stream.write_all(&server.key()).await.unwrap();
    server
}

/// Plays the rest of the login, up to ServerInit. Returns the credentials it was given.
async fn finish_login(stream: &mut DuplexStream, server: &mut ScriptedServer) -> Vec<u8> {
    let mut sent = vec![0; CLIENT_KEY_LEN + CLIENT_RANDOM_LEN];
    stream.read_exact(&mut sent).await.unwrap();
    let (_, random, hash) = server.exchange(&sent);
    stream.write_all(&[random, hash].concat()).await.unwrap();
    read_message(stream, server).await;
    let asks = server.seal(&[ASKS_USERNAME_AND_PASSWORD]);
    stream.write_all(&asks).await.unwrap();
    let credentials = read_message(stream, server).await;
    let accepted = server.after_login(&[&[0; 4], server_init()].concat());
    stream.write_all(&accepted).await.unwrap();
    credentials
}

async fn read_message(stream: &mut DuplexStream, server: &mut ScriptedServer) -> Vec<u8> {
    let length = stream.read_u16().await.unwrap();
    let mut message = length.to_be_bytes().to_vec();
    message.resize(2 + usize::from(length) + 16, 0);
    stream.read_exact(&mut message[2..]).await.unwrap();
    server.open(&message).remove(0)
}

#[tokio::test]
async fn logs_in_once_the_caller_accepts_the_key() {
    for (security_type, encrypts_session) in [(129, true), (5, true), (130, false), (6, false)] {
        let (client, mut stream) = duplex(4096);
        let server = async {
            let mut server = up_to_key(&mut stream, &[2, security_type], security_type).await;
            let credentials = finish_login(&mut stream, &mut server).await;
            assert_eq!(credentials, CREDENTIALS);
            stream.write_all(&server.after_login(&[2])).await.unwrap();
            stream
        };
        let expected = ScriptedServer::new(security_type).key();
        let accept = |key: ServerKey| async move { key.encoded == expected };

        let (connection, _stream) =
            in_time(async { tokio::join!(connect_rsa_aes(client, with_user(), accept), server) })
                .await;

        let mut connection = connection.unwrap();
        assert_eq!(connection.is_encrypted(), encrypts_session);
        assert_eq!(connection.desktop().width, 48);
        assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
    }
}

#[tokio::test]
async fn a_refused_key_ends_the_connection_with_nothing_more_sent() {
    let (client, mut stream) = duplex(4096);
    let server = async {
        up_to_key(&mut stream, &[129], 129).await;
        let mut sent = Vec::new();
        stream.read_to_end(&mut sent).await.unwrap();
        sent
    };

    let refuse = |_| async { false };
    let (result, sent) =
        in_time(async { tokio::join!(connect_rsa_aes(client, with_user(), refuse), server) }).await;

    assert!(
        matches!(result, Err(ConnectError::ServerKeyRefused)),
        "{result:?}"
    );
    assert_eq!(sent, []);
}

#[tokio::test]
async fn sends_nothing_while_the_caller_is_being_asked() {
    let (client, mut stream) = duplex(4096);
    let (asked_tx, asked) = oneshot::channel();
    let (_answer, answer_rx) = oneshot::channel::<bool>();
    let ask = |_| async move {
        asked_tx.send(()).unwrap();
        answer_rx.await.unwrap()
    };
    let connection = tokio::spawn(connect_rsa_aes(client, with_user(), ask));
    in_time(up_to_key(&mut stream, &[129], 129)).await;
    in_time(asked).await.unwrap();

    let mut first = [0; 1];
    let early = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut first)).await;

    assert!(early.is_err(), "sent {early:?} before the answer");
    connection.abort();
    assert!(connection.await.unwrap_err().is_cancelled());
    let mut sent = Vec::new();
    stream.read_to_end(&mut sent).await.unwrap();
    assert_eq!(sent, []);
}

#[tokio::test]
async fn does_not_make_the_clients_key_on_the_runtimes_own_thread() {
    let (client, mut stream) = duplex(4096);
    let answered = Cell::new(false);
    let accept = |_| async {
        answered.set(true);
        true
    };
    let mut connection = pin!(connect_rsa_aes(client, with_user(), accept));
    let mut server = pin!(async {
        up_to_key(&mut stream, &[129], 129).await;
        stream
    });
    let mut played = None;

    // Until the poll that gave the caller's answer has returned.
    in_time(poll_fn(|cx| {
        if played.is_none()
            && let Poll::Ready(stream) = server.as_mut().poll(cx)
        {
            played = Some(stream);
        }
        assert!(connection.as_mut().poll(cx).is_pending());
        if answered.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }))
    .await;

    // A key made during that poll would have been sent by it.
    let mut stream = played.expect("the key was sent");
    let mut first = [0; 1];
    let sent = poll_fn(|cx| Poll::Ready(pin!(stream.read(&mut first)).poll(cx).is_ready())).await;
    assert!(!sent, "the key was made while the runtime waited");
}

#[tokio::test]
async fn connect_never_chooses_a_login_it_cannot_ask_about() {
    let (client, mut stream) = duplex(4096);
    stream
        .write_all(b"RFB 003.008\n\x05\x81\x05\x82\x06\x02")
        .await
        .unwrap();
    let server = async {
        let mut sent = [0; 13];
        stream.read_exact(&mut sent).await.unwrap();
        drop(stream);
        sent
    };

    let (result, sent) =
        in_time(async { tokio::join!(connect(client, with_user()), server) }).await;

    assert!(matches!(result, Err(ConnectError::Closed)), "{result:?}");
    assert_eq!(&sent, b"RFB 003.008\n\x02");
}

#[tokio::test]
async fn logs_in_without_a_question_where_the_server_has_no_key() {
    let (client, mut stream) = duplex(4096);
    let greeting = [VERSION_3_8, &[1, 1], &[0; 4], server_init()].concat();
    stream.write_all(&greeting).await.unwrap();

    let connection = in_time(connect_rsa_aes(client, with_user(), never_asked))
        .await
        .unwrap();

    assert!(!connection.is_encrypted());
}

#[tokio::test]
async fn fails_without_a_question_where_the_session_would_not_be_encrypted() {
    let (client, mut stream) = duplex(4096);
    stream
        .write_all(b"RFB 003.008\n\x02\x82\x06")
        .await
        .unwrap();
    let config = requiring_encryption(with_user());

    let result = in_time(connect_rsa_aes(client, config, never_asked)).await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::Protocol(Error::Handshake(
                HandshakeError::EncryptionUnavailable { offered }
            ))) if offered == &[130, 6]
        ),
        "{result:?}"
    );
    let mut sent = Vec::new();
    stream.read_to_end(&mut sent).await.unwrap();
    assert!(VERSION_3_8.starts_with(&sent), "{sent:?}");
}

#[tokio::test]
async fn a_send_cut_short_leaves_the_encrypted_messages_whole() {
    let (client, mut stream) = duplex(1024);
    let server = async {
        let mut server = up_to_key(&mut stream, &[129], 129).await;
        finish_login(&mut stream, &mut server).await;
        // ClientInit and SetEncodings.
        read_message(&mut stream, &mut server).await;
        read_message(&mut stream, &mut server).await;
        server
    };
    let accept = |_| async { true };
    let (connection, mut server) = in_time(async {
        tokio::join!(
            async {
                let mut connection = connect_rsa_aes(client, with_user(), accept).await.unwrap();
                // Sends SetEncodings, and then waits for an event that does not come.
                let wait = Duration::from_millis(50);
                let event = tokio::time::timeout(wait, connection.next_event()).await;
                assert!(event.is_err(), "{event:?}");
                connection
            },
            server
        )
    })
    .await;
    let mut connection = connection;
    let text = "a".repeat(2000);

    // Nobody reads, so the pipe fills up in the middle of the message.
    let cut_short =
        tokio::time::timeout(Duration::from_millis(50), connection.send_cut_text(&text)).await;

    assert!(cut_short.is_err(), "the pipe took the whole message");
    let (sent, received) = in_time(async {
        tokio::join!(connection.key_event(true, 0x61), async {
            [
                read_message(&mut stream, &mut server).await,
                read_message(&mut stream, &mut server).await,
            ]
        })
    })
    .await;
    sent.unwrap();
    assert_eq!(received[0][8..], *text.as_bytes());
    assert_eq!(received[1], [4, 1, 0, 0, 0, 0, 0, 0x61]);
}

#[cfg(feature = "tls")]
mod tls {
    use justvnc_client::tokio::{UntrustedIdentity, connect_tls};

    use super::*;

    #[tokio::test]
    async fn connect_tls_takes_an_encrypted_rsa_aes_session_before_vencrypt() {
        let (client, mut stream) = duplex(4096);
        let server = async {
            let mut server = up_to_key(&mut stream, &[19, 130, 5], 5).await;
            finish_login(&mut stream, &mut server).await;
            stream
        };
        let accept = |identity| async move {
            let UntrustedIdentity::ServerKey(key) = identity else {
                panic!("asked about {identity:?}");
            };
            key.encoded == ScriptedServer::new(5).key()
        };

        let (connection, _stream) = in_time(async {
            tokio::join!(
                connect_tls(client, "localhost", with_user(), accept),
                server
            )
        })
        .await;

        assert!(connection.unwrap().is_encrypted());
    }

    #[tokio::test]
    async fn connect_tls_sends_nothing_after_a_refused_key() {
        let (client, mut stream) = duplex(4096);
        let server = async {
            up_to_key(&mut stream, &[129], 129).await;
            let mut sent = Vec::new();
            stream.read_to_end(&mut sent).await.unwrap();
            sent
        };

        let refuse = |_| async { false };
        let (result, sent) = in_time(async {
            tokio::join!(
                connect_tls(client, "localhost", with_user(), refuse),
                server
            )
        })
        .await;

        assert!(
            matches!(result, Err(ConnectError::ServerKeyRefused)),
            "{result:?}"
        );
        assert_eq!(sent, []);
    }
}
