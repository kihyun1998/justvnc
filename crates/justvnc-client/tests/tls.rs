//! The client role's tokio adapter over TLS, against a TLS server in the test. The operating system
//! does not trust the server's certificate; `tls_trusted.rs` has one it does.
#![cfg(feature = "tls")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::in_time;
use common::tls::{
    Identity, StreamThatFills, everything_up_to_goodbye, serve_tls, serve_tls_version, up_to_tls,
};
use justvnc_client::tokio::{ConnectError, UntrustedIdentity, connect, connect_tls};
use justvnc_client::{ClientConfig, Encryption, Error, HandshakeError, Rect};
use rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::sync::oneshot;

/// What TigerVNC sent inside TLS after X509Vnc was chosen, and what the recording client answered.
const IN_TLS: &[u8] = include_bytes!("fixtures/tigervnc-3.8-vencrypt-x509vnc.tls.server.bin");
const ANSWER: &[u8] = include_bytes!("fixtures/tigervnc-3.8-vencrypt-x509vnc.tls.client.bin");
/// TigerVNC with VNC authentication from VeNCrypt's own list, without TLS.
const UNENCRYPTED: &[u8] = include_bytes!("fixtures/tigervnc-3.8-vencrypt-vncauth.server.bin");

fn with_password() -> ClientConfig {
    ClientConfig {
        password: Some("justvnc-secret".into()),
        ..ClientConfig::default()
    }
}

/// X509Plain: the client speaks first inside TLS, so a credential would come unasked.
fn with_user() -> ClientConfig {
    ClientConfig {
        username: Some("justvnc".into()),
        ..with_password()
    }
}

async fn never_asked(identity: UntrustedIdentity) -> bool {
    panic!("asked about {identity:?}");
}

#[tokio::test]
async fn a_login_that_fails_inside_tls_ends_with_goodbye() {
    let (client, server) = duplex(4096);
    let server = async {
        let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
        // VNC authentication's challenge and its answer, a SecurityResult of 1 and an empty reason.
        tls.write_all(&[0; 16]).await.unwrap();
        tls.flush().await.unwrap();
        tls.read_exact(&mut [0; 16]).await.unwrap();
        tls.write_all(&[0, 0, 0, 1, 0, 0, 0, 0]).await.unwrap();
        tls.flush().await.unwrap();
        everything_up_to_goodbye(&mut tls).await
    };

    let accept = |_| async { true };
    let (result, sent) = in_time(async {
        tokio::join!(
            connect_tls(client, "localhost", with_password(), accept),
            server
        )
    })
    .await;

    assert!(
        matches!(result, Err(ConnectError::Protocol(_))),
        "{result:?}"
    );
    assert_eq!(sent, []);
}

#[tokio::test]
async fn a_connection_the_caller_closes_ends_with_goodbye() {
    let (client, server) = duplex(4096);
    let server = async {
        let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
        tls.write_all(IN_TLS).await.unwrap();
        tls.flush().await.unwrap();
        tls.read_exact(&mut vec![0; ANSWER.len()]).await.unwrap();
        everything_up_to_goodbye(&mut tls).await
    };
    let client = async {
        let accept = |_| async { true };
        let mut connection = connect_tls(client, "localhost", with_password(), accept)
            .await
            .unwrap();
        connection.key_event(true, 0x61).await.unwrap();
        connection.close().await;
    };

    let ((), sent) = in_time(async { tokio::join!(client, server) }).await;

    // KeyEvent (RFC 6143 7.5.4), after SetEncodings.
    assert!(sent.ends_with(&[4, 1, 0, 0, 0, 0, 0, 0x61]), "{sent:?}");
}

#[test]
#[should_panic(expected = "timers are disabled")]
fn tls_does_not_start_on_a_runtime_without_a_timer() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (client, server) = duplex(4096);
    let _ = runtime.block_on(async {
        tokio::join!(
            connect_tls(client, "localhost", with_user(), never_asked),
            serve_tls(server, Identity::self_signed())
        )
    });
}

#[tokio::test(start_paused = true)]
async fn a_server_that_stops_reading_does_not_hold_the_end_up() {
    let (client, server) = duplex(4096);
    let (client, full) = StreamThatFills::new(client);
    let refuse = |_| async move {
        full.store(true, Ordering::Relaxed);
        false
    };

    let (result, _server) = in_time(async {
        tokio::join!(
            connect_tls(client, "localhost", with_user(), refuse),
            serve_tls(server, Identity::self_signed())
        )
    })
    .await;

    assert!(
        matches!(result, Err(ConnectError::CertificateRefused)),
        "{result:?}"
    );
}

#[tokio::test]
async fn logs_in_over_tls_once_the_caller_accepts_the_certificate() {
    let identity = Identity::self_signed();
    let certificate = identity.certificate().clone();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &certificate);
    let asked = Arc::new(AtomicUsize::new(0));
    let (client, server) = duplex(4096);
    let server = async {
        let mut tls = serve_tls(server, identity).await.unwrap();
        tls.write_all(IN_TLS).await.unwrap();
        tls.flush().await.unwrap();
        let mut answer = vec![0; ANSWER.len()];
        tls.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, ANSWER);
        // SetEncodings and its count, then the FramebufferUpdateRequest.
        let mut head = [0; 4];
        tls.read_exact(&mut head).await.unwrap();
        let count = usize::from(u16::from_be_bytes([head[2], head[3]]));
        tls.read_exact(&mut vec![0; 4 * count]).await.unwrap();
        let mut request = [0; 10];
        tls.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [3, 0, 0, 0, 0, 0, 0, 8, 0, 4]);
    };
    let client = async {
        let accept = |identity: UntrustedIdentity| {
            asked.fetch_add(1, Ordering::Relaxed);
            async move {
                let UntrustedIdentity::Certificate(untrusted) = identity else {
                    panic!("asked about {identity:?}");
                };
                assert_eq!(untrusted.der, certificate.as_ref());
                assert_eq!(untrusted.sha256, digest.as_ref());
                assert_ne!(untrusted.reason, "");
                true
            }
        };
        let mut connection = connect_tls(client, "localhost", with_password(), accept)
            .await
            .unwrap();
        assert!(connection.is_encrypted());
        assert_eq!(connection.desktop().name.as_bytes(), b"justvnc-test");
        let area = Rect {
            x: 0,
            y: 0,
            width: 8,
            height: 4,
        };
        connection.request_update(false, area).await.unwrap();
        connection
    };

    let (_connection, ()) = in_time(async { tokio::join!(client, server) }).await;

    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_refused_certificate_ends_the_connection_without_a_credential() {
    for version in [&TLS12, &TLS13] {
        let (client, server) = duplex(4096);
        let server = async {
            let identity = Identity::self_signed();
            let mut tls = serve_tls_version(server, identity, version).await.unwrap();
            everything_up_to_goodbye(&mut tls).await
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
            matches!(result, Err(ConnectError::CertificateRefused)),
            "{result:?}"
        );
        assert_eq!(sent, []);
    }
}

#[tokio::test]
async fn sends_no_credential_while_the_caller_is_being_asked() {
    let (client, server) = duplex(4096);
    let (asked_tx, asked) = oneshot::channel();
    let (answer, answer_rx) = oneshot::channel();
    let ask = |_| async move {
        asked_tx.send(()).unwrap();
        answer_rx.await.unwrap()
    };
    // Spawned from a borrowed name, so this also shows that the future can be.
    let name = String::from("localhost");
    let connection = tokio::spawn(connect_tls(client, &name, with_user(), ask));
    drop(name);
    let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
    asked.await.unwrap();

    let mut first = [0; 1];
    let early = tokio::time::timeout(Duration::from_millis(200), tls.read(&mut first)).await;
    assert!(early.is_err(), "sent {early:?} before the answer");

    answer.send(true).unwrap();
    let mut login = [0; 4 + 4 + 7 + 14];
    tls.read_exact(&mut login).await.unwrap();
    assert_eq!(&login, b"\0\0\0\x07\0\0\0\x0ejustvncjustvnc-secret");
    connection.abort();
}

#[tokio::test]
async fn a_caller_that_never_answers_sends_no_credential() {
    let (client, server) = duplex(4096);
    let (asked_tx, asked) = oneshot::channel();
    let ask = |_| async move {
        asked_tx.send(()).unwrap();
        std::future::pending().await
    };
    let connection = tokio::spawn(connect_tls(client, "localhost", with_user(), ask));
    let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
    asked.await.unwrap();

    connection.abort();

    assert!(connection.await.unwrap_err().is_cancelled());
    let mut sent = Vec::new();
    let _ = tls.read_to_end(&mut sent).await;
    assert_eq!(sent, []);
}

#[tokio::test]
async fn does_not_ask_about_a_certificate_the_server_has_no_key_for() {
    for version in [&TLS12, &TLS13] {
        let (client, server) = duplex(4096);
        let identity = Identity::self_signed().with_another_key();

        let (result, _) = in_time(async {
            tokio::join!(
                connect_tls(client, "localhost", with_user(), never_asked),
                serve_tls_version(server, identity, version)
            )
        })
        .await;

        assert!(matches!(result, Err(ConnectError::Tls(_))), "{result:?}");
    }
}

#[tokio::test]
async fn reports_a_server_that_closes_during_tls() {
    let (client, mut server) = duplex(4096);
    let server = async {
        up_to_tls(&mut server).await;
        server.read_u8().await.unwrap();
        drop(server);
    };

    let (result, ()) = in_time(async {
        tokio::join!(
            connect_tls(client, "localhost", with_user(), never_asked),
            server
        )
    })
    .await;

    assert!(matches!(result, Err(ConnectError::Closed)), "{result:?}");
}

#[tokio::test]
async fn reports_a_server_that_closes_after_tls_without_its_goodbye() {
    let (client, server) = duplex(4096);
    let server = async {
        let tls = serve_tls(server, Identity::self_signed()).await.unwrap();
        drop(tls);
    };

    let accept = |_| async { true };
    let (result, ()) = in_time(async {
        tokio::join!(
            connect_tls(client, "localhost", with_password(), accept),
            server
        )
    })
    .await;

    assert!(matches!(result, Err(ConnectError::Closed)), "{result:?}");
}

#[tokio::test]
async fn logs_in_unencrypted_where_the_server_has_no_certificate_and_says_so() {
    let (client, mut server) = duplex(4096);
    server.write_all(UNENCRYPTED).await.unwrap();

    let connection = connect_tls(client, "localhost", with_password(), never_asked)
        .await
        .unwrap();

    assert!(!connection.is_encrypted());
    assert_eq!(connection.desktop().name.as_bytes(), b"justvnc-test");
}

#[tokio::test]
async fn connect_fails_where_encryption_is_required() {
    let (client, mut server) = duplex(4096);
    let server = async {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        server.read_exact(&mut [0; 12]).await.unwrap();
        // VeNCrypt and VNC authentication.
        server.write_all(&[2, 19, 2]).await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        sent
    };
    let config = ClientConfig {
        encryption: Encryption::Require,
        ..with_password()
    };

    let (result, sent) = in_time(async { tokio::join!(connect(client, config), server) }).await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::Protocol(Error::Handshake(
                HandshakeError::EncryptionUnavailable { offered }
            ))) if offered == &[19, 2]
        ),
        "{result:?}"
    );
    assert_eq!(sent, []);
}

#[tokio::test]
async fn refuses_a_name_that_cannot_be_checked_before_sending_anything() {
    for name in ["", "[::1]", "host:5900"] {
        let (client, mut server) = duplex(4096);

        let result = connect_tls(client, name, with_user(), never_asked).await;

        assert!(
            matches!(result, Err(ConnectError::InvalidServerName)),
            "{result:?}"
        );
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, []);
    }
}
