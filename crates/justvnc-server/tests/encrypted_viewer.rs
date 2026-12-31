//! Encrypted logins in the tokio driver of the server role, with justvnc's client role on the other end
//! of an in-memory stream. The certificates and the RSA key are made when a test runs.
#![cfg(any(feature = "tls", feature = "rsa-aes"))]

mod common;

use std::cell::RefCell;
use std::future::{Ready, ready};

use common::XRGB;
use common::client::{in_time, knowing};
use justvnc_client::tokio::ConnectError;
use justvnc_client::{ClientConfig, Event as ClientEvent};
use justvnc_server::tokio::{Connection, ServeError};
use justvnc_server::{
    Credentials, Error, Framebuffer, HandshakeError, Password, PixelFormat, Rect, SecurityType,
    ServerConfig,
};
use tokio::io::{AsyncRead, AsyncWrite, duplex};

const WHOLE: Rect = Rect {
    x: 0,
    y: 0,
    width: 16,
    height: 8,
};

/// A 16x8 test pattern: red is x, green is y. It records the keys it is given.
#[derive(Default)]
struct Pattern {
    keys: Vec<(bool, u32)>,
}

impl Framebuffer for Pattern {
    fn size(&self) -> (u16, u16) {
        (WHOLE.width, WHOLE.height)
    }

    fn pixel_format(&self) -> PixelFormat {
        XRGB
    }

    fn read(&self, rect: Rect) -> Vec<u8> {
        (rect.y..rect.y + rect.height)
            .flat_map(|y| (rect.x..rect.x + rect.width).map(move |x| [0, y as u8, x as u8, 0]))
            .flatten()
            .collect()
    }

    fn key_event(&mut self, down: bool, keysym: u32) {
        self.keys.push((down, keysym));
    }
}

fn offering(security: Vec<SecurityType>) -> ServerConfig {
    ServerConfig {
        security,
        #[cfg(feature = "rsa-aes")]
        rsa_aes: Some(justvnc_server::RsaAes {
            key: common::client::rsa_aes::host_key(),
            asks_username: true,
        }),
        ..ServerConfig::default()
    }
}

fn authentication_failure() -> HandshakeError {
    HandshakeError::SecurityFailed {
        reason: Some("Authentication failure".into()),
    }
}

/// A host's function that decides a login, which takes "a password of more than 8 bytes" and keeps
/// what it was given.
fn deciding(seen: &RefCell<Vec<Credentials>>) -> impl FnMut(Credentials) -> Ready<bool> {
    |credentials| {
        let right = credentials.matches_password(b"a password of more than 8 bytes");
        seen.borrow_mut().push(credentials);
        ready(right)
    }
}

/// Serves `server` until its Viewer leaves, while `client` asks for the whole picture and presses a
/// key.
async fn assert_works<S, C>(
    mut server: Connection<S>,
    mut client: justvnc_client::tokio::Connection<C>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut pattern = Pattern::default();
    let serving = async {
        loop {
            match server.serve(&mut pattern).await {
                Ok(()) => {}
                Err(ServeError::Closed) => return,
                Err(e) => panic!("{e:?}"),
            }
        }
    };
    let viewing = async {
        client.request_update(false, WHOLE).await.unwrap();
        let mut pixels = Vec::new();
        loop {
            match client.next_event().await.unwrap() {
                ClientEvent::Rectangle(r) => pixels.extend(r.pixels),
                ClientEvent::UpdateComplete => break,
                _ => {}
            }
        }
        client.key_event(true, 0x61).await.unwrap();
        drop(client);
        pixels
    };
    let ((), pixels) = tokio::join!(serving, viewing);
    assert_eq!(pixels, Pattern::default().read(WHOLE));
    assert_eq!(pattern.keys, [(true, 0x61)]);
}

#[cfg(feature = "tls")]
mod tls {
    use std::sync::atomic::Ordering;

    use common::client::tls::{
        StreamThatFills, everything_up_to_goodbye, self_signed, server_certificate,
        viewer_up_to_tls,
    };
    use justvnc_client::tokio::{MaybeTls as ClientStream, UntrustedIdentity, connect_tls};
    use justvnc_server::ProtocolVersion;
    use justvnc_server::tokio::{InvalidCertificate, MaybeTls, ServerCertificate, accept_tls};
    use justvnc_tls::{ServerName, start_tls};
    use tokio::io::{AsyncWriteExt, DuplexStream};
    use tokio_rustls::client::TlsStream;

    use super::*;

    const LOGINS: [SecurityType; 3] = [
        SecurityType::X509None,
        SecurityType::X509Vnc,
        SecurityType::X509Plain,
    ];

    type Served = Result<Connection<MaybeTls<DuplexStream>>, ServeError>;
    type Connected =
        Result<justvnc_client::tokio::Connection<ClientStream<DuplexStream>>, ConnectError>;

    /// A client that accepts any certificate and logs in to a server with `certificate`.
    async fn log_in(
        certificate: ServerCertificate,
        server: ServerConfig,
        client: ClientConfig,
        seen: &RefCell<Vec<Credentials>>,
    ) -> (Served, Connected) {
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let accepting = accept_tls(stream, certificate, server, &mut pattern, deciding(seen));
        let connecting = connect_tls(viewer, "localhost", client, async |_| true);
        in_time(async { tokio::join!(accepting, connecting) }).await
    }

    #[tokio::test]
    async fn a_viewer_logs_in_over_tls_and_sees_the_picture() {
        let certificate = server_certificate();
        for login in LOGINS {
            let seen = RefCell::default();
            let (server, client) = log_in(
                certificate.clone(),
                offering(vec![login]),
                knowing("a password of more than 8 bytes"),
                &seen,
            )
            .await;

            let (server, client) = (server.unwrap(), client.unwrap());
            assert!(server.is_encrypted() && client.is_encrypted());
            in_time(assert_works(server, client)).await;
            let asked = usize::from(login != SecurityType::X509None);
            assert_eq!(seen.borrow().len(), asked, "{login:?}");
        }
    }

    #[tokio::test]
    async fn a_viewer_without_tls_takes_an_unencrypted_login_from_the_list() {
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let server = offering(vec![SecurityType::X509Vnc, SecurityType::VncAuth]);
        let seen = RefCell::default();
        let accepting = accept_tls(
            stream,
            server_certificate(),
            server,
            &mut pattern,
            deciding(&seen),
        );
        let connecting =
            justvnc_client::tokio::connect(viewer, knowing("a password of more than 8 bytes"));

        let (server, client) = in_time(async { tokio::join!(accepting, connecting) }).await;

        let (server, client) = (server.unwrap(), client.unwrap());
        assert!(!server.is_encrypted() && !client.is_encrypted());
        in_time(assert_works(server, client)).await;
    }

    #[tokio::test]
    async fn a_wrong_password_is_refused_with_the_reason_the_version_allows() {
        // Only the first 8 bytes count in VNC authentication, so the passwords differ there.
        for (version, told) in [
            (ProtocolVersion::V3_8, authentication_failure()),
            (
                ProtocolVersion::V3_7,
                HandshakeError::SecurityFailed { reason: None },
            ),
        ] {
            for login in [SecurityType::X509Vnc, SecurityType::X509Plain] {
                let server = ServerConfig {
                    version,
                    ..offering(vec![login])
                };
                let (served, connected) = log_in(
                    server_certificate(),
                    server,
                    knowing("wrong"),
                    &RefCell::default(),
                )
                .await;

                let Err(ServeError::Protocol(Error::Handshake(server_saw))) = served else {
                    panic!("{served:?}");
                };
                assert_eq!(server_saw, told, "{login:?}");
                let Err(ConnectError::Protocol(client_saw)) = connected else {
                    panic!("{connected:?}");
                };
                let told = justvnc_client::Error::Handshake(told.clone());
                assert_eq!(client_saw, told, "{login:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_password_is_compared_whole_with_x509_plain() {
        let seen = RefCell::default();
        let server = offering(vec![SecurityType::X509Plain]);
        let client = knowing("a password of more than 9 bytes");

        let (served, _) = log_in(server_certificate(), server, client, &seen).await;

        assert!(served.is_err());
        let credentials = Credentials::Password {
            username: Some("alice".into()),
            password: Password::new("a password of more than 9 bytes"),
        };
        assert_eq!(*seen.borrow(), [credentials]);
    }

    #[tokio::test]
    async fn a_viewer_without_tls_is_refused_before_a_credential_where_only_tls_is_offered() {
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let seen = RefCell::default();
        let accepting = accept_tls(
            stream,
            server_certificate(),
            offering(LOGINS.to_vec()),
            &mut pattern,
            deciding(&seen),
        );
        let connecting = async {
            justvnc_client::tokio::connect(viewer, knowing("a password of more than 8 bytes"))
                .await
                .map(|_| ())
        };

        let (served, connected) = in_time(async { tokio::join!(accepting, connecting) }).await;

        assert!(matches!(served, Err(ServeError::Closed)), "{served:?}");
        assert!(connected.is_err());
        assert_eq!(*seen.borrow(), []);
    }

    #[tokio::test]
    async fn a_replaced_certificate_is_shown_to_the_next_viewer_and_the_running_session_goes_on() {
        let shown = RefCell::new(Vec::new());
        let mut connections = Vec::new();
        let mut made = Vec::new();
        for _ in 0..2 {
            let (certificate, key) = self_signed();
            made.push(certificate.der().to_vec());
            let certificate =
                ServerCertificate::from_der(&[certificate.der()], &key.serialize_der()).unwrap();
            let (viewer, stream) = duplex(1 << 16);
            let mut pattern = Pattern::default();
            let server = offering(vec![SecurityType::X509None]);
            let seen = RefCell::default();
            let accepting = accept_tls(stream, certificate, server, &mut pattern, deciding(&seen));
            let connecting = connect_tls(
                viewer,
                "localhost",
                ClientConfig::default(),
                async |identity| {
                    let UntrustedIdentity::Certificate(certificate) = identity else {
                        panic!("{identity:?}");
                    };
                    shown.borrow_mut().push(certificate.der);
                    true
                },
            );
            let (server, client) = in_time(async { tokio::join!(accepting, connecting) }).await;
            connections.push((server.unwrap(), client.unwrap()));
        }

        assert_eq!(*shown.borrow(), made);
        for (server, client) in connections {
            in_time(assert_works(server, client)).await;
        }
    }

    #[tokio::test]
    async fn a_viewer_that_does_not_accept_the_certificate_is_not_asked_for_a_credential() {
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let seen = RefCell::default();
        let server = offering(vec![SecurityType::X509Plain]);
        let accepting = accept_tls(
            stream,
            server_certificate(),
            server,
            &mut pattern,
            deciding(&seen),
        );
        let connecting = async {
            let client = knowing("a password of more than 8 bytes");
            connect_tls(viewer, "localhost", client, async |_| false)
                .await
                .map(|_| ())
        };

        let (served, connected) = in_time(async { tokio::join!(accepting, connecting) }).await;

        assert!(matches!(served, Err(ServeError::Closed)), "{served:?}");
        assert!(matches!(connected, Err(ConnectError::CertificateRefused)));
        assert_eq!(*seen.borrow(), []);
    }

    /// Plays a Viewer up to the go-ahead for TLS, and then sends `instead` of a TLS handshake and
    /// leaves.
    async fn serve_a_viewer_that_sends(instead: &[u8]) -> ServeError {
        let (mut viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let seen = RefCell::default();
        let server = offering(vec![SecurityType::X509Plain]);
        let accepting = accept_tls(
            stream,
            server_certificate(),
            server,
            &mut pattern,
            deciding(&seen),
        );
        let playing = async {
            viewer_up_to_tls(&mut viewer, 262, &[]).await;
            viewer.write_all(instead).await.unwrap();
            drop(viewer);
        };
        let (served, ()) = in_time(async { tokio::join!(accepting, playing) }).await;
        assert_eq!(*seen.borrow(), []);
        served.expect_err("there was no TLS handshake")
    }

    #[tokio::test]
    async fn tells_a_failed_tls_handshake_from_a_viewer_that_left() {
        let failed = serve_a_viewer_that_sends(b"this is no TLS handshake").await;
        assert!(matches!(failed, ServeError::Tls(_)), "{failed:?}");

        let left = serve_a_viewer_that_sends(b"").await;
        assert!(matches!(left, ServeError::Closed), "{left:?}");
    }

    #[tokio::test]
    async fn bytes_before_tls_end_the_login_though_tls_starts() {
        for (login, subtype) in LOGINS.into_iter().zip(260..) {
            let (mut viewer, stream) = duplex(1 << 16);
            let mut pattern = Pattern::default();
            let seen = RefCell::default();
            let certificate = server_certificate();
            let server = offering(vec![login]);
            let accepting = accept_tls(stream, certificate, server, &mut pattern, deciding(&seen));
            let playing = async {
                viewer_up_to_tls(&mut viewer, subtype, &[1]).await;
                let name = ServerName::new("localhost").unwrap();
                let (mut viewer, _) = start_tls(viewer, name).await.unwrap();
                everything_up_to_goodbye(&mut viewer).await
            };

            let (served, sent) = in_time(async { tokio::join!(accepting, playing) }).await;

            let Err(ServeError::Protocol(error)) = served else {
                panic!("{served:?}");
            };
            assert_eq!(error, Error::Handshake(HandshakeError::DataBeforeTls));
            assert_eq!(sent, []);
            assert_eq!(*seen.borrow(), []);
        }
    }

    /// Serves a Viewer that chose X509Plain on `stream`, whose other end is `viewer`, and is played
    /// by `play` once it is in TLS.
    async fn serve_one_in_tls<S, R>(
        stream: S,
        mut viewer: DuplexStream,
        play: impl AsyncFnOnce(TlsStream<DuplexStream>) -> R,
    ) -> (Result<Connection<MaybeTls<S>>, ServeError>, R)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut pattern = Pattern::default();
        let seen = RefCell::default();
        let accepting = accept_tls(
            stream,
            server_certificate(),
            offering(vec![SecurityType::X509Plain]),
            &mut pattern,
            deciding(&seen),
        );
        let playing = async {
            viewer_up_to_tls(&mut viewer, 262, &[]).await;
            let name = ServerName::new("localhost").unwrap();
            play(start_tls(viewer, name).await.unwrap().0).await
        };
        in_time(async { tokio::join!(accepting, playing) }).await
    }

    #[tokio::test]
    async fn a_refused_login_ends_with_goodbye() {
        let (viewer, stream) = duplex(1 << 16);
        let (served, sent) = serve_one_in_tls(stream, viewer, async |mut viewer| {
            // The lengths of a user name and a password, and both.
            viewer
                .write_all(b"\0\0\0\x05\0\0\0\x05alicewrong")
                .await
                .unwrap();
            viewer.flush().await.unwrap();
            everything_up_to_goodbye(&mut viewer).await
        })
        .await;

        assert!(matches!(served, Err(ServeError::Protocol(_))), "{served:?}");
        // A SecurityResult of 1, and the reason.
        assert_eq!(sent, b"\0\0\0\x01\0\0\0\x16Authentication failure");
    }

    #[tokio::test]
    async fn a_connection_the_host_closes_ends_with_goodbye() {
        let (server, client) = log_in(
            server_certificate(),
            offering(vec![SecurityType::X509None]),
            ClientConfig::default(),
            &RefCell::default(),
        )
        .await;
        let (mut stream, _) = client.unwrap().into_parts();

        let closing = server.unwrap().close();
        let ((), sent) =
            in_time(async { tokio::join!(closing, everything_up_to_goodbye(&mut stream)) }).await;

        assert_eq!(sent, []);
    }

    #[test]
    #[should_panic(expected = "timers are disabled")]
    fn tls_does_not_start_on_a_runtime_without_a_timer() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let config = offering(vec![SecurityType::X509None]);
        let seen = RefCell::default();
        let certificate = server_certificate();
        let accepting = accept_tls(stream, certificate, config, &mut pattern, deciding(&seen));
        let playing = async {
            let mut viewer = viewer;
            viewer_up_to_tls(&mut viewer, 260, &[]).await;
        };
        let _ = runtime.block_on(async { tokio::join!(accepting, playing) });
    }

    #[tokio::test(start_paused = true)]
    async fn a_viewer_that_stops_reading_does_not_hold_the_end_up() {
        let (viewer, stream) = duplex(1 << 16);
        let (stream, full) = StreamThatFills::new(stream);

        let (served, _viewer) = serve_one_in_tls(stream, viewer, async |mut viewer| {
            full.store(true, Ordering::Relaxed);
            // A user name longer than any that is taken.
            viewer.write_all(&[0xff; 8]).await.unwrap();
            viewer.flush().await.unwrap();
            viewer
        })
        .await;

        let Err(ServeError::Protocol(error)) = served else {
            panic!("the login went on");
        };
        assert!(
            matches!(
                error,
                Error::Handshake(HandshakeError::LimitExceeded { .. })
            ),
            "{error:?}"
        );
    }

    #[test]
    fn says_what_is_wrong_with_a_certificate_or_its_key() {
        let (certificate, key) = self_signed();
        let (_, another_key) = self_signed();
        let (certificate, key) = (certificate.pem(), key.serialize_pem());

        let made = |chain: &str, key: &str| ServerCertificate::from_pem(chain, key).err();

        assert_eq!(made(&certificate, &key), None);
        for chain in ["", "no PEM", &key] {
            assert_eq!(made(chain, &key), Some(InvalidCertificate::NoCertificate));
        }
        for key in ["", "no PEM", &certificate] {
            assert_eq!(made(&certificate, key), Some(InvalidCertificate::NoKey));
        }
        let mismatch = made(&certificate, &another_key.serialize_pem());
        assert!(
            matches!(mismatch, Some(InvalidCertificate::Unusable(_))),
            "{mismatch:?}"
        );
        let garbage = ServerCertificate::from_der(&[b"no certificate"], b"no key").err();
        assert_eq!(garbage, Some(InvalidCertificate::NoKey));
        let none = ServerCertificate::from_der(&[], another_key.serialized_der()).err();
        assert_eq!(none, Some(InvalidCertificate::NoCertificate));
    }

    #[tokio::test]
    #[should_panic(expected = "a login over TLS needs a certificate")]
    async fn offering_tls_without_a_certificate_is_a_mistake_of_the_host() {
        let (_viewer, stream) = duplex(1 << 16);
        let config = offering(vec![SecurityType::None, SecurityType::X509None]);
        let seen = RefCell::default();
        let mut pattern = Pattern::default();
        let accepting =
            justvnc_server::tokio::accept(stream, config, &mut pattern, deciding(&seen));
        let _ = in_time(accepting).await;
    }

    /// Compiles only if `accept_tls`'s future can go to `tokio::spawn`.
    #[allow(dead_code)]
    fn accept_tls_can_be_spawned(stream: DuplexStream, certificate: ServerCertificate) {
        let authenticate = |_: Credentials| async { true };
        tokio::spawn(async move {
            let config = offering(vec![SecurityType::X509None]);
            let mut pattern = Pattern::default();
            let _ = accept_tls(stream, certificate, config, &mut pattern, authenticate).await;
        });
    }
}

#[cfg(feature = "rsa-aes")]
mod rsa_aes {
    use justvnc_client::Encryption;
    use justvnc_client::tokio::connect_rsa_aes;
    use justvnc_server::tokio::accept;

    use super::*;

    const LOGINS: [(SecurityType, bool); 4] = [
        (SecurityType::RsaAes128, true),
        (SecurityType::RsaAes256, true),
        (SecurityType::RsaAes128LoginOnly, false),
        (SecurityType::RsaAes256LoginOnly, false),
    ];

    #[tokio::test]
    async fn a_viewer_logs_in_with_rsa_aes_and_sees_the_picture() {
        for (login, encrypts_the_session) in LOGINS {
            let (viewer, stream) = duplex(1 << 16);
            let mut pattern = Pattern::default();
            let seen = RefCell::default();
            let accepting = accept(stream, offering(vec![login]), &mut pattern, deciding(&seen));
            let host_key = common::client::rsa_aes::host_key().server_key();
            let connecting = connect_rsa_aes(
                viewer,
                knowing("a password of more than 8 bytes"),
                async |key| key == host_key,
            );

            let (server, client) = in_time(async { tokio::join!(accepting, connecting) }).await;

            let (server, client) = (server.unwrap(), client.unwrap());
            assert_eq!(server.is_encrypted(), encrypts_the_session, "{login:?}");
            assert_eq!(client.is_encrypted(), encrypts_the_session, "{login:?}");
            in_time(assert_works(server, client)).await;
            let credentials = Credentials::Password {
                username: Some("alice".into()),
                password: Password::new("a password of more than 8 bytes"),
            };
            assert_eq!(*seen.borrow(), [credentials], "{login:?}");
        }
    }

    #[tokio::test]
    async fn a_wrong_password_is_refused() {
        let (viewer, stream) = duplex(1 << 16);
        let mut pattern = Pattern::default();
        let seen = RefCell::default();
        let server = offering(vec![SecurityType::RsaAes256]);
        let accepting = accept(stream, server, &mut pattern, deciding(&seen));
        let client = ClientConfig {
            encryption: Encryption::Require,
            ..knowing("a password of more than 9 bytes")
        };
        let connecting = connect_rsa_aes(viewer, client, async |_| true);

        let (served, connected) = in_time(async { tokio::join!(accepting, connecting) }).await;

        let Err(ServeError::Protocol(Error::Handshake(server_saw))) = served else {
            panic!("{served:?}");
        };
        assert_eq!(server_saw, authentication_failure());
        let Err(ConnectError::Protocol(client_saw)) = connected else {
            panic!("{connected:?}");
        };
        let told = justvnc_client::Error::Handshake(authentication_failure());
        assert_eq!(client_saw, told);
    }
}
