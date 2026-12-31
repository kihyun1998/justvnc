//! The Proxy's tokio driver logging in to a Target encrypted, against a server in the test. The
//! operating system does not trust the Target's certificate; `tls_trusted.rs` has one it does.
#![cfg(any(feature = "tls", all(feature = "rsa-aes", feature = "tokio")))]

#[path = "../../justvnc-client/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};

use common::in_time;
use justvnc_client::ClientConfig;
use justvnc_client::tokio::{ConnectError, Connection, connect};
use justvnc_proxy::tokio::{Ended, ProxyError, Target, TargetIdentity, serve};
use justvnc_proxy::{CloseReason, Error, Event, HandshakeError, ProxyConfig, Tap, TargetFailure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// A Tap that keeps the events it is told.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<Event>>>);

impl Tap for Events {
    fn event(&mut self, event: &Event) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Events {
    fn last(&self) -> Event {
        self.0.lock().unwrap().last().unwrap().clone()
    }

    /// Whether the Target leg was encrypted, once it is up.
    fn encrypted(&self) -> Option<bool> {
        self.0.lock().unwrap().iter().find_map(|event| match event {
            Event::TargetConnected { encrypted, .. } => Some(*encrypted),
            _ => None,
        })
    }
}

type Served = JoinHandle<Result<Ended, ProxyError>>;

/// Serves a Viewer that needs no password in front of `target`.
fn serve_viewer(
    viewer: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    target: Target<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>,
) -> (Served, Events) {
    let events = Events::default();
    let tap = events.clone();
    let served = tokio::spawn(serve(
        viewer,
        ProxyConfig::default(),
        tap,
        |_| async { false },
        || async { Ok(target) },
    ));
    (served, events)
}

/// [`serve_viewer`] with a Viewer the test plays, whose stream is returned too.
fn proxy_to(
    target: Target<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>,
) -> (DuplexStream, Served, Events) {
    let (viewer, proxy) = duplex(4096);
    let (served, events) = serve_viewer(proxy, target);
    (viewer, served, events)
}

/// A Target with a user, whose credentials the Proxy sends unasked once it is in TLS (X509Plain).
fn with_user<S>(stream: S) -> Target<S> {
    Target {
        username: Some("justvnc".into()),
        password: Some("justvnc-secret".into()),
        ..Target::new(stream, "localhost")
    }
}

async fn view(stream: DuplexStream) -> Result<Connection<DuplexStream>, ConnectError> {
    connect(stream, ClientConfig::default()).await
}

/// Checks that the login to the Target failed, and that only the Tap and the caller were told why.
/// Returns why.
async fn target_failure(viewer: DuplexStream, served: Served, events: Events) -> TargetFailure {
    let Err(ConnectError::Protocol(told)) = view(viewer).await else {
        panic!("the Viewer was let through");
    };
    assert_eq!(
        told,
        justvnc_client::Error::Handshake(HandshakeError::SecurityFailed {
            reason: Some("Connection to the Target failed".into())
        })
    );
    let result = served.await.unwrap();
    let Err(ProxyError::Protocol(Error::TargetLogin(failure))) = result else {
        panic!("{result:?}");
    };
    assert_eq!(
        events.last(),
        Event::Closed {
            reason: CloseReason::Failed(Error::TargetLogin(failure.clone()))
        }
    );
    failure
}

async fn everything_sent(target: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut sent = Vec::new();
    target.read_to_end(&mut sent).await.unwrap();
    sent
}

/// The Viewer up to its choice of None, after which the Proxy connects to the Target.
async fn choose_none(viewer: &mut DuplexStream) {
    viewer.write_all(b"RFB 003.008\n\x01").await.unwrap();
    viewer.read_exact(&mut [0; 12 + 2]).await.unwrap();
}

#[cfg(feature = "tls")]
mod tls {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rustls::version::{TLS12, TLS13};
    use tokio::time::Instant;

    use super::common::server_init;
    use super::common::tls::{
        Identity, StreamThatFills, everything_up_to_goodbye, serve_tls, serve_tls_version,
        up_to_tls,
    };
    use super::*;

    const IN_TLS: &[u8] = include_bytes!(
        "../../justvnc-client/tests/fixtures/tigervnc-3.8-vencrypt-x509plain.tls.server.bin"
    );
    /// A U32 length each for the user name and the password, both, and ClientInit.
    const LOGIN: &[u8; 30] = b"\0\0\0\x07\0\0\0\x0ejustvncjustvnc-secret\x01";

    const NOT_CHECKABLE: [&str; 4] = ["", "host:5900", "[::1]", "fe80::1%12"];

    async fn never_asked(identity: TargetIdentity) -> bool {
        panic!("asked about {identity:?}");
    }

    #[tokio::test]
    async fn relays_over_tls_once_the_program_accepts_the_certificate() {
        let identity = Identity::self_signed();
        let certificate = identity.certificate().clone();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &certificate);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let judge = move |identity: TargetIdentity| async move {
            count.fetch_add(1, Ordering::Relaxed);
            assert_eq!(identity.sha256(), digest.as_ref());
            let TargetIdentity::Certificate(shown) = identity else {
                panic!("asked about {identity:?}");
            };
            assert_eq!(shown.der, certificate.as_ref());
            assert_ne!(shown.system_trust.unwrap_err(), "");
            true
        };
        let (target, server) = duplex(4096);
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(judge));
        let server = async {
            let mut tls = serve_tls(server, identity).await.unwrap();
            tls.write_all(IN_TLS).await.unwrap();
            tls.flush().await.unwrap();
            let mut login = [0; LOGIN.len()];
            tls.read_exact(&mut login).await.unwrap();
            assert_eq!(&login, LOGIN);
            // SetEncodings and its count, then the key.
            let mut head = [0; 4];
            tls.read_exact(&mut head).await.unwrap();
            let count = usize::from(u16::from_be_bytes([head[2], head[3]]));
            tls.read_exact(&mut vec![0; 4 * count]).await.unwrap();
            let mut key = [0; 8];
            tls.read_exact(&mut key).await.unwrap();
            assert_eq!(key, [4, 1, 0, 0, 0, 0, 0, 0x61]);
        };
        let viewer = async {
            let mut connection = view(viewer).await.unwrap();
            assert_eq!(connection.desktop().name.as_bytes(), b"justvnc-test");
            connection.key_event(true, 0x61).await.unwrap();
            connection
        };

        let (_connection, ()) = in_time(async { tokio::join!(viewer, server) }).await;

        assert_eq!(events.encrypted(), Some(true));
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        // The server closed without TLS's goodbye.
        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::TargetClosed);
    }

    #[tokio::test]
    async fn a_refused_certificate_ends_the_session_without_a_credential() {
        for version in [&TLS12, &TLS13] {
            let (target, server) = duplex(4096);
            let target = with_user(target).judged_by(|_| async { false });
            let (viewer, served, events) = proxy_to(target);
            let server = async {
                let identity = Identity::self_signed();
                let mut tls = serve_tls_version(server, identity, version).await.unwrap();
                everything_up_to_goodbye(&mut tls).await
            };

            let (failure, sent) =
                in_time(async { tokio::join!(target_failure(viewer, served, events), server) })
                    .await;

            assert_eq!(failure, TargetFailure::CertificateRefused);
            assert_eq!(sent, []);
        }
    }

    #[tokio::test]
    async fn sends_no_credential_while_the_program_is_being_asked() {
        let (target, server) = duplex(4096);
        let (asked_tx, asked) = oneshot::channel();
        let (answer, answer_rx) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move {
            asked_tx.send(()).unwrap();
            answer_rx.await.unwrap()
        });
        let (mut viewer, served, _) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        let mut tls = in_time(serve_tls(server, Identity::self_signed()))
            .await
            .unwrap();
        in_time(asked).await.unwrap();

        let mut first = [0; 1];
        let early = tokio::time::timeout(Duration::from_millis(200), tls.read(&mut first)).await;
        assert!(early.is_err(), "sent {early:?} before the answer");

        answer.send(true).unwrap();
        let mut login = [0; LOGIN.len() - 1];
        in_time(tls.read_exact(&mut login)).await.unwrap();
        assert_eq!(login, LOGIN[..29]);
        served.abort();
    }

    #[tokio::test]
    async fn relays_what_the_viewer_sent_while_the_program_was_being_asked() {
        let (target, server) = duplex(4096);
        let (answer, answer_rx) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move { answer_rx.await.unwrap() });
        let (mut viewer, served, _) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        let mut tls = in_time(serve_tls(server, Identity::self_signed()))
            .await
            .unwrap();
        // ClientInit, and more KeyEvents than the stream to the Proxy holds.
        let keys = [4, 1, 0, 0, 0, 0, 0, 0x61].repeat(600);
        let sent = [&[1][..], &keys].concat();
        in_time(viewer.write_all(&sent)).await.unwrap();

        answer.send(true).unwrap();
        in_time(tls.write_all(IN_TLS)).await.unwrap();
        in_time(tls.flush()).await.unwrap();
        in_time(tls.read_exact(&mut [0; LOGIN.len()]))
            .await
            .unwrap();

        let mut relayed = vec![0; keys.len()];
        in_time(tls.read_exact(&mut relayed)).await.unwrap();
        assert_eq!(relayed, keys);
        served.abort();
    }

    #[tokio::test]
    async fn stops_waiting_for_the_answer_when_the_viewer_sends_too_much() {
        let (target, server) = duplex(4096);
        let (asked_tx, asked) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move {
            asked_tx.send(()).unwrap();
            std::future::pending().await
        });
        let (mut viewer, served, events) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        let mut tls = in_time(serve_tls(server, Identity::self_signed()))
            .await
            .unwrap();
        in_time(asked).await.unwrap();

        let _ = in_time(viewer.write_all(&[0; 128 * 1024])).await;

        let result = in_time(served).await.unwrap();
        assert!(
            matches!(result, Err(ProxyError::Protocol(Error::TooMuchFromViewer))),
            "{result:?}"
        );
        assert_eq!(
            events.last(),
            Event::Closed {
                reason: CloseReason::Failed(Error::TooMuchFromViewer)
            }
        );
        assert_eq!(in_time(everything_up_to_goodbye(&mut tls)).await, []);
    }

    #[tokio::test]
    async fn stops_waiting_for_the_answer_when_the_viewer_leaves() {
        let (target, server) = duplex(4096);
        let (asked_tx, asked) = oneshot::channel();
        let (dropped_tx, dropped) = oneshot::channel::<()>();
        let target = with_user(target).judged_by(|_| async move {
            let _dropped_with_the_question = dropped_tx;
            asked_tx.send(()).unwrap();
            std::future::pending().await
        });
        let (mut viewer, served, events) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        let mut tls = in_time(serve_tls(server, Identity::self_signed()))
            .await
            .unwrap();
        in_time(asked).await.unwrap();

        drop(viewer);

        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::ViewerClosed);
        assert!(in_time(dropped).await.is_err());
        assert_eq!(in_time(everything_up_to_goodbye(&mut tls)).await, []);
        assert_eq!(
            events.last(),
            Event::Closed {
                reason: CloseReason::ViewerClosed
            }
        );
    }

    #[tokio::test]
    async fn a_session_the_viewer_ends_ends_with_goodbye_to_the_target() {
        let (target, server) = duplex(4096);
        let (viewer, served, _) = proxy_to(with_user(target).judged_by(|_| async { true }));
        let server = async {
            let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
            tls.write_all(IN_TLS).await.unwrap();
            tls.flush().await.unwrap();
            tls.read_exact(&mut [0; LOGIN.len()]).await.unwrap();
            everything_up_to_goodbye(&mut tls).await
        };
        let viewer = async { drop(view(viewer).await.unwrap()) };

        in_time(async { tokio::join!(viewer, server) }).await;

        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::ViewerClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_stops_reading_holds_up_neither_the_end_nor_the_viewer() {
        let (target, server) = duplex(4096);
        let (target, full) = StreamThatFills::new(target);
        let refused_at = Arc::new(Mutex::new(None));
        let refusing = refused_at.clone();
        let target = with_user(target).judged_by(move |_| async move {
            full.store(true, Ordering::Relaxed);
            *refusing.lock().unwrap() = Some(Instant::now());
            false
        });
        let (mut viewer, served, _) = proxy_to(target);
        let viewer = async {
            choose_none(&mut viewer).await;
            everything_sent(&mut viewer).await;
            Instant::now()
        };

        let (left_at, _server) =
            in_time(async { tokio::join!(viewer, serve_tls(server, Identity::self_signed())) })
                .await;

        assert_eq!(Some(left_at), *refused_at.lock().unwrap());
        assert!(in_time(served).await.unwrap().is_err());
    }

    #[tokio::test]
    async fn stops_the_tls_handshake_when_the_viewer_leaves() {
        let (target, mut server) = duplex(4096);
        let (mut viewer, served, _) = proxy_to(with_user(target).judged_by(never_asked));
        in_time(choose_none(&mut viewer)).await;
        in_time(up_to_tls(&mut server)).await;
        // The first byte of ClientHello.
        in_time(server.read_u8()).await.unwrap();

        drop(viewer);

        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::ViewerClosed);
    }

    #[tokio::test]
    async fn does_not_ask_about_a_certificate_the_target_has_no_key_for() {
        let (target, server) = duplex(4096);
        let (viewer, served, _) = proxy_to(with_user(target).judged_by(never_asked));
        let identity = Identity::self_signed().with_another_key();

        let (told, _) =
            in_time(async { tokio::join!(view(viewer), serve_tls(server, identity)) }).await;

        assert!(told.is_err());
        let result = in_time(served).await.unwrap();
        assert!(
            matches!(
                &result,
                Err(ProxyError::Protocol(Error::TargetLogin(TargetFailure::Tls(reason))))
                    if !reason.is_empty()
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn a_changed_tls_record_during_the_login_ends_it_as_any_other_failure() {
        let (target, server) = duplex(4096);
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(|_| async { true }));
        let server = async {
            let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
            tls.read_exact(&mut [0; LOGIN.len() - 1]).await.unwrap();
            let (mut stream, _) = tls.into_inner();
            // A TLS record of application data (type 23, version, length) that nobody encrypted.
            let record = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            stream.write_all(&record).await.unwrap();
            stream
        };

        let (failure, _stream) =
            in_time(async { tokio::join!(target_failure(viewer, served, events), server) }).await;

        assert!(
            matches!(&failure, TargetFailure::Tls(reason) if !reason.is_empty()),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_target_gone_when_the_credentials_are_due_ends_the_login_as_any_other_failure() {
        let (target, server) = duplex(4096);
        let (gone, gone_rx) = oneshot::channel();
        let judge = |_| async move { gone_rx.await.is_ok() };
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(judge));
        let server = async {
            drop(serve_tls(server, Identity::self_signed()).await.unwrap());
            gone.send(()).unwrap();
        };

        let (failure, ()) =
            in_time(async { tokio::join!(target_failure(viewer, served, events), server) }).await;

        assert!(matches!(failure, TargetFailure::Tls(_)), "{failure:?}");
    }

    #[tokio::test]
    async fn a_changed_tls_record_after_the_login_is_an_error_of_the_stream() {
        let (target, server) = duplex(4096);
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(|_| async { true }));
        let server = async {
            let mut tls = serve_tls(server, Identity::self_signed()).await.unwrap();
            tls.write_all(IN_TLS).await.unwrap();
            tls.flush().await.unwrap();
            // One byte more than the login, the Viewer's first.
            tls.read_exact(&mut [0; LOGIN.len() + 1]).await.unwrap();
            let (mut stream, _) = tls.into_inner();
            let record = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            stream.write_all(&record).await.unwrap();
            stream
        };

        let (viewer, _stream) = in_time(async { tokio::join!(view(viewer), server) }).await;

        assert!(viewer.is_ok());
        let result = in_time(served).await.unwrap();
        let Err(ProxyError::Io(error)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(
            events.last(),
            Event::Closed {
                reason: CloseReason::TargetLost(error.to_string())
            }
        );
    }

    #[tokio::test]
    async fn an_error_of_the_stream_before_tls_is_not_taken_for_one_of_tls() {
        let (target, mut server) = duplex(4096);
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(never_asked));
        server.write_all(b"RFB 003.008\n").await.unwrap();
        drop(server);

        let failure = in_time(target_failure(viewer, served, events)).await;

        assert!(matches!(failure, TargetFailure::Io(_)), "{failure:?}");
    }

    #[tokio::test]
    async fn reports_a_target_that_closes_during_tls() {
        let (target, mut server) = duplex(4096);
        let (mut viewer, served, events) = proxy_to(with_user(target).judged_by(never_asked));
        in_time(choose_none(&mut viewer)).await;
        in_time(up_to_tls(&mut server)).await;
        in_time(server.read_u8()).await.unwrap();

        drop(server);

        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::TargetClosed);
        assert_eq!(
            events.last(),
            Event::Closed {
                reason: CloseReason::TargetClosed
            }
        );
        // A SecurityResult of 1, and the reason.
        assert_eq!(
            in_time(everything_sent(&mut viewer)).await,
            b"\0\0\0\x01\0\0\0\x1fConnection to the Target failed"
        );
    }

    #[tokio::test]
    async fn a_name_that_cannot_be_checked_ends_the_login_before_tls() {
        for name in NOT_CHECKABLE {
            let (target, mut server) = duplex(4096);
            let target = Target {
                server_name: name.into(),
                ..with_user(target)
            };
            let (viewer, served, events) = proxy_to(target.judged_by(never_asked));
            let server = async {
                up_to_tls(&mut server).await;
                everything_sent(&mut server).await
            };

            let (failure, sent) =
                in_time(async { tokio::join!(target_failure(viewer, served, events), server) })
                    .await;

            assert_eq!(failure, TargetFailure::InvalidName);
            assert_eq!(sent, []);
        }
    }

    #[tokio::test]
    async fn a_name_that_cannot_be_checked_reaches_a_target_without_encryption() {
        for name in NOT_CHECKABLE {
            let (target, mut server) = duplex(4096);
            let target = Target {
                server_name: name.into(),
                ..with_user(target)
            };
            let (viewer, _served, events) = proxy_to(target.judged_by(never_asked));
            // Security type 1 (None) alone, SecurityResult 0 and ServerInit.
            let login = [b"RFB 003.008\n\x01\x01\0\0\0\0", server_init()].concat();
            server.write_all(&login).await.unwrap();

            let viewer = in_time(view(viewer)).await;

            assert!(viewer.is_ok(), "{name:?}: {:?}", viewer.err());
            assert_eq!(events.encrypted(), Some(false));
        }
    }

    #[tokio::test]
    async fn takes_no_encrypted_login_without_a_function_to_judge_the_target() {
        let (target, mut server) = duplex(4096);
        let target = Target {
            server_name: String::new(),
            ..with_user(target)
        };
        let (mut viewer, served, _) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        // RSA-AES, VeNCrypt and VNC authentication.
        server
            .write_all(b"RFB 003.008\n\x04\x81\x13\x82\x02")
            .await
            .unwrap();

        let mut sent = [0; 13];
        in_time(server.read_exact(&mut sent)).await.unwrap();

        assert_eq!(&sent, b"RFB 003.008\n\x02");
        served.abort();
    }
}

#[cfg(feature = "rsa-aes")]
mod rsa_aes {
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll};

    use tokio::io::{ReadBuf, join, sink};

    use super::common::BELL;
    use super::common::rsa_aes::{ScriptedServer, encrypts_session};
    use super::common::rsa_aes_tokio::{finish_login, up_to_key};
    use super::*;

    /// A stream whose connection is reset once the other end sends.
    struct ResetOn(oneshot::Receiver<()>);

    impl AsyncRead for ResetOn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0)
                .poll(cx)
                .map(|_| Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

    #[tokio::test]
    async fn logs_in_once_the_program_accepts_the_key() {
        for security_type in [129, 5, 130, 6] {
            let expected = ScriptedServer::new(security_type).key();
            let judge = |identity| async move {
                let TargetIdentity::Key(key) = identity else {
                    panic!("asked about {identity:?}");
                };
                key.encoded == expected
            };
            let (target, mut stream) = duplex(4096);
            let (viewer, _served, events) = proxy_to(with_user(target).judged_by(judge));
            let server = async {
                let mut server = up_to_key(&mut stream, &[2, security_type], security_type).await;
                let credentials = finish_login(&mut stream, &mut server).await;
                stream.write_all(&server.after_login(BELL)).await.unwrap();
                credentials
            };
            let viewer = async {
                let mut connection = view(viewer).await.unwrap();
                connection.next_event().await.unwrap()
            };

            let (event, credentials) = in_time(async { tokio::join!(viewer, server) }).await;

            assert_eq!(event, justvnc_client::Event::Bell);
            assert_eq!(credentials, b"\x07justvnc\x0ejustvnc-secret");
            assert_eq!(events.encrypted(), Some(encrypts_session(security_type)));
        }
    }

    #[tokio::test]
    async fn needs_no_name_that_can_be_checked() {
        let (target, mut stream) = duplex(4096);
        let target = Target {
            server_name: String::new(),
            ..with_user(target)
        };
        let (viewer, _served, events) = proxy_to(target.judged_by(|_| async { true }));
        let server = async {
            let mut server = up_to_key(&mut stream, &[129], 129).await;
            finish_login(&mut stream, &mut server).await
        };

        let (viewer, _) = in_time(async { tokio::join!(view(viewer), server) }).await;

        assert!(viewer.is_ok(), "{:?}", viewer.err());
        assert_eq!(events.encrypted(), Some(true));
    }

    #[tokio::test]
    async fn a_refused_key_ends_the_session_with_nothing_more_sent() {
        let (target, mut stream) = duplex(4096);
        let (viewer, served, events) = proxy_to(with_user(target).judged_by(|_| async { false }));
        let server = async {
            up_to_key(&mut stream, &[129], 129).await;
            everything_sent(&mut stream).await
        };

        let (failure, sent) =
            in_time(async { tokio::join!(target_failure(viewer, served, events), server) }).await;

        assert_eq!(failure, TargetFailure::KeyRefused);
        assert_eq!(sent, []);
    }

    #[tokio::test]
    async fn stops_waiting_for_the_answer_when_the_viewer_leaves() {
        let (target, mut stream) = duplex(4096);
        let (asked_tx, asked) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move {
            asked_tx.send(()).unwrap();
            std::future::pending().await
        });
        let (mut viewer, served, _) = proxy_to(target);
        in_time(choose_none(&mut viewer)).await;
        in_time(up_to_key(&mut stream, &[129], 129)).await;
        in_time(asked).await.unwrap();

        drop(viewer);

        assert_eq!(in_time(served).await.unwrap().unwrap(), Ended::ViewerClosed);
        assert_eq!(in_time(everything_sent(&mut stream)).await, []);
    }

    #[tokio::test]
    async fn stops_waiting_for_the_answer_when_the_viewers_stream_fails() {
        let (target, mut stream) = duplex(4096);
        let (asked_tx, asked) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move {
            asked_tx.send(()).unwrap();
            std::future::pending().await
        });
        let viewer = (&b"RFB 003.008\n\x01"[..]).chain(ResetOn(asked));
        let (served, events) = serve_viewer(join(viewer, sink()), target);

        in_time(up_to_key(&mut stream, &[129], 129)).await;

        let Err(ProxyError::Io(error)) = in_time(served).await.unwrap() else {
            panic!("the stream did not fail");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            events.last(),
            Event::Closed {
                reason: CloseReason::ViewerLost(error.to_string())
            }
        );
        assert_eq!(in_time(everything_sent(&mut stream)).await, []);
    }

    #[test]
    fn a_key_the_proxy_cannot_make_ends_the_login_as_any_other_failure() {
        let shut_down = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .handle()
            .clone();
        let _inside = shut_down.enter();
        let (target, mut stream) = duplex(4096);
        let (mut viewer, proxy) = duplex(4096);
        let events = Events::default();
        let served = serve(
            proxy,
            ProxyConfig::default(),
            events.clone(),
            |_| async { false },
            || async { Ok(with_user(target).judged_by(|_| async { true })) },
        );
        let played = async {
            choose_none(&mut viewer).await;
            up_to_key(&mut stream, &[129], 129).await;
            let told = everything_sent(&mut viewer).await;
            (told, everything_sent(&mut stream).await)
        };
        let mut session = pin!(async { tokio::join!(served, played) });
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let ended = (0..1000).find_map(|_| match session.as_mut().poll(&mut cx) {
            Poll::Ready(ended) => Some(ended),
            Poll::Pending => None,
        });

        let (result, (told, sent)) = ended.expect("the session ends");
        let Event::Closed { reason } = events.last() else {
            panic!("not closed: {:?}", events.last());
        };
        let CloseReason::Failed(error) = reason else {
            panic!("{reason:?}");
        };
        assert!(
            matches!(
                &error,
                Error::TargetLogin(TargetFailure::NoClientKey(why)) if !why.is_empty()
            ),
            "{error:?}"
        );
        assert!(
            matches!(&result, Err(ProxyError::Protocol(e)) if *e == error),
            "{result:?}"
        );
        // A SecurityResult of 1, and the reason.
        assert_eq!(told, b"\0\0\0\x01\0\0\0\x1fConnection to the Target failed");
        assert_eq!(sent, []);
    }

    #[tokio::test]
    async fn does_not_make_its_key_on_the_runtimes_own_thread() {
        let (target, mut stream) = duplex(4096);
        let (answered_tx, mut answered) = oneshot::channel();
        let target = with_user(target).judged_by(|_| async move {
            answered_tx.send(()).unwrap();
            true
        });
        let (mut viewer, proxy) = duplex(4096);
        let mut served = pin!(serve(
            proxy,
            ProxyConfig::default(),
            Events::default(),
            |_| async { false },
            || async { Ok(target) },
        ));
        let mut server = pin!(async {
            choose_none(&mut viewer).await;
            up_to_key(&mut stream, &[129], 129).await;
            (viewer, stream)
        });
        let mut played = None;

        in_time(std::future::poll_fn(|cx| {
            if played.is_none()
                && let Poll::Ready(streams) = server.as_mut().poll(cx)
            {
                played = Some(streams);
            }
            assert!(served.as_mut().poll(cx).is_pending());
            match answered.try_recv() {
                Ok(()) => Poll::Ready(()),
                Err(_) => Poll::Pending,
            }
        }))
        .await;

        let (_viewer, mut stream) = played.expect("the key was sent");
        let mut first = [0; 1];
        let sent = std::future::poll_fn(|cx| {
            Poll::Ready(pin!(stream.read(&mut first)).poll(cx).is_ready())
        })
        .await;
        assert!(!sent, "the key was made while the runtime waited");
    }
}
