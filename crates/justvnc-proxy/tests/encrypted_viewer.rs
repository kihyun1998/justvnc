//! Encrypted logins on the Proxy's Viewer leg: justvnc's client role as the Viewer and its server role
//! as the Target. The certificates and the RSA key are made when a test runs.

#[path = "../../justvnc-client/tests/common/mod.rs"]
mod common;

use common::knowing;
use justvnc_client::{ClientConfig, ClientSession, Event as ClientEvent, Host};
use justvnc_proto::client_message::ClientMessage;
use justvnc_proxy::{
    CloseReason, Credentials, Error, Event, HandshakeError, Password, PixelFormat, ProtocolVersion,
    ProxyConfig, ProxySession, RsaAes, RsaKey, SecurityType, Tap, TargetLogin, Verdict,
};
use justvnc_server::{Framebuffer, Rect, ServerConfig, ServerSession};
use rsa::pkcs8::EncodePrivateKey;

const XRGB: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    true_colour: true,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 16,
    green_shift: 8,
    blue_shift: 0,
};

const WHOLE: Rect = Rect {
    x: 0,
    y: 0,
    width: 16,
    height: 8,
};

/// The Target's 16x8 pattern, recording the keys that reach it.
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
            .flat_map(|y| (rect.x..rect.x + rect.width).map(move |x| [7, y as u8, x as u8, 0]))
            .flatten()
            .collect()
    }

    fn key_event(&mut self, down: bool, keysym: u32) {
        self.keys.push((down, keysym));
    }
}

const TOKEN: &str = "a one-time token of more than 8 bytes";

fn offering(security: Vec<SecurityType>) -> ProxyConfig {
    ProxyConfig {
        security,
        #[cfg(feature = "rsa-aes")]
        rsa_aes: Some(RsaAes {
            key: common::rsa_aes::host_key(),
            asks_username: true,
        }),
        ..ProxyConfig::default()
    }
}

fn token() -> Credentials {
    Credentials::Password {
        username: Some("alice".into()),
        password: Password::new(TOKEN),
    }
}

/// Counts the keys it sees in the clear.
#[derive(Default)]
struct Keys(usize);

impl Tap for Keys {
    fn viewer_message(&mut self, message: &ClientMessage) -> Verdict<ClientMessage> {
        self.0 += usize::from(matches!(message, ClientMessage::KeyEvent { .. }));
        Verdict::Forward
    }
}

/// A Viewer, the Proxy and a Target joined back to back. Each is sans-IO, so the test moves their
/// bytes. TLS is left out: each side is told that it is up, and the bytes go as they are.
struct Chain {
    viewer: ClientSession,
    proxy: ProxySession<Keys>,
    target: ServerSession,
    pattern: Pattern,
    /// Whether the Proxy is given its Target when it asks.
    connects: bool,
    /// How many bytes at a time the Proxy is fed.
    chunk: usize,
    viewer_events: Vec<ClientEvent>,
    viewer_sent: Vec<u8>,
    events: Vec<Event>,
    viewer_error: Option<justvnc_client::Error>,
    error: Option<Error>,
}

impl Chain {
    fn new(proxy: ProxyConfig, viewer: ClientConfig) -> Self {
        let host = Host {
            tls: true,
            server_keys: true,
        };
        Self {
            viewer: ClientSession::with_host(viewer, host),
            proxy: ProxySession::with_challenge(proxy, [0x5a; 16]).with_tap(Keys::default()),
            target: ServerSession::new(ServerConfig::default()),
            pattern: Pattern::default(),
            connects: true,
            chunk: usize::MAX,
            viewer_events: Vec::new(),
            viewer_sent: Vec::new(),
            events: Vec::new(),
            viewer_error: None,
            error: None,
        }
    }

    fn pump(&mut self) {
        loop {
            let mut moved = false;
            while let Some(bytes) = self.proxy.poll_viewer() {
                moved = true;
                self.viewer_error = self.viewer.receive(&bytes).err();
            }
            moved |= self.answer_viewer_events();
            while let Some(bytes) = self.viewer.poll_transmit() {
                moved = true;
                self.viewer_sent.extend(&bytes);
                for part in bytes.chunks(self.chunk) {
                    self.error = self.proxy.receive_viewer(part).err();
                }
            }
            while let Some(event) = self.proxy.poll_event() {
                moved = true;
                self.answer(&event);
                self.events.push(event);
            }
            while let Some(bytes) = self.proxy.poll_target() {
                moved = true;
                self.target.receive(&bytes, &mut self.pattern).unwrap();
            }
            let connected = self.events.contains(&Event::TargetNeeded);
            while connected && let Some(bytes) = self.target.poll_transmit() {
                moved = true;
                self.proxy.receive_target(&bytes).unwrap();
            }
            if !moved {
                return;
            }
        }
    }

    fn answer(&mut self, event: &Event) {
        match event {
            Event::StartViewerTls => {
                let before_tls = self.proxy.poll_viewer().unwrap();
                self.viewer.receive(&before_tls).unwrap();
                self.answer_viewer_events();
                self.proxy.viewer_tls_started().unwrap();
            }
            Event::Authenticate(credentials) => {
                if credentials.matches_password(TOKEN.as_bytes()) {
                    self.proxy.accept();
                } else {
                    self.proxy.reject("Authentication failure");
                }
            }
            Event::TargetNeeded if self.connects => {
                self.proxy.connect_target(TargetLogin::default());
            }
            _ => {}
        }
    }

    fn answer_viewer_events(&mut self) -> bool {
        let known = self.viewer_events.len();
        while let Ok(Some(event)) = self.viewer.poll_event() {
            match &event {
                ClientEvent::StartTls => self.viewer.tls_started(),
                #[cfg(feature = "rsa-aes")]
                ClientEvent::ServerKey(_) => self.viewer.accept_server_key_with(
                    common::rsa_aes::client_key(),
                    &mut common::rsa_aes::FixedRng::starting_with(b"viewer"),
                ),
                #[cfg(not(feature = "rsa-aes"))]
                ClientEvent::ServerKey(_) => self.viewer.accept_server_key(),
                _ => {}
            }
            self.viewer_events.push(event);
        }
        self.viewer_events.len() > known
    }

    /// Asks for the picture and presses a key, and checks that each arrives.
    fn assert_relays(&mut self, what: SecurityType) {
        self.viewer.request_update(false, WHOLE);
        self.viewer.key_event(true, 0x61);
        self.pump();
        let pixels: Vec<u8> = self
            .viewer_events
            .iter()
            .filter_map(|event| match event {
                ClientEvent::Rectangle(r) => Some(&r.pixels[..]),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        assert_eq!(pixels, Pattern::default().read(WHOLE), "{what:?}");
        assert_eq!(self.pattern.keys, [(true, 0x61)], "{what:?}");
        assert_eq!(self.proxy.tap().0, 1, "{what:?}");
        assert_eq!((&self.error, &self.viewer_error), (&None, &None));
    }
}

/// The logins, whether each encrypts the session, and whether the host starts TLS for it.
const LOGINS: &[(SecurityType, bool, bool)] = &[
    (SecurityType::X509None, true, true),
    (SecurityType::X509Vnc, true, true),
    (SecurityType::X509Plain, true, true),
    #[cfg(feature = "rsa-aes")]
    (SecurityType::RsaAes128, true, false),
    #[cfg(feature = "rsa-aes")]
    (SecurityType::RsaAes256, true, false),
    #[cfg(feature = "rsa-aes")]
    (SecurityType::RsaAes128LoginOnly, false, false),
    #[cfg(feature = "rsa-aes")]
    (SecurityType::RsaAes256LoginOnly, false, false),
];

/// What the host is asked to decide in a login of `login` with the token.
fn asked(login: SecurityType) -> Option<Credentials> {
    match login {
        SecurityType::X509None => None,
        SecurityType::X509Vnc => Some(Credentials::VncAuth {
            challenge: [0x5a; 16],
            response: justvnc_proto::vnc_auth::response(TOKEN.as_bytes(), &[0x5a; 16]),
        }),
        _ => Some(token()),
    }
}

#[test]
fn a_viewer_reaches_the_target_with_every_encrypted_login() {
    for version in [ProtocolVersion::V3_7, ProtocolVersion::V3_8] {
        for &(login, encrypted, tls) in LOGINS {
            for chunk in [1, usize::MAX] {
                let proxy = ProxyConfig {
                    version,
                    ..offering(vec![login])
                };
                let mut chain = Chain::new(proxy, knowing(TOKEN));
                chain.chunk = chunk;
                chain.pump();

                let mut expected = Vec::from_iter(tls.then_some(Event::StartViewerTls));
                expected.extend(asked(login).map(Event::Authenticate));
                expected.push(Event::ViewerAuthenticated { encrypted });
                expected.push(Event::TargetNeeded);
                let (last, before) = chain.events.split_last().unwrap();
                assert_eq!(before, expected, "{version:?}");
                assert!(
                    matches!(
                        last,
                        Event::TargetConnected {
                            encrypted: false,
                            ..
                        }
                    ),
                    "{last:?}"
                );
                assert_eq!(chain.viewer.is_encrypted(), encrypted, "{login:?}");
                chain.assert_relays(login);
            }
        }
    }
}

#[test]
fn a_key_logs_a_viewer_in_whichever_crate_turned_rsa_aes_on() {
    let mut random = rsa::rand_core::UnwrapErr(getrandom::SysRng);
    let key = rsa::PrivateKey::new(&mut random, 1024).unwrap();
    let proxy = ProxyConfig {
        security: vec![SecurityType::RsaAes256],
        rsa_aes: Some(RsaAes {
            key: RsaKey::from_der(key.to_pkcs8_der().unwrap().as_bytes()).unwrap(),
            asks_username: false,
        }),
        ..ProxyConfig::default()
    };
    let mut chain = Chain::new(proxy, knowing(TOKEN));
    chain.pump();

    assert!(chain.viewer.is_encrypted());
    chain.assert_relays(SecurityType::RsaAes256);
}

#[test]
fn a_viewer_waits_for_the_target_with_every_encrypted_login() {
    for &(login, ..) in LOGINS {
        let mut chain = Chain::new(offering(vec![login]), knowing(TOKEN));
        chain.connects = false;
        chain.pump();
        assert_eq!(chain.events.last(), Some(&Event::TargetNeeded));
        let connected = |chain: &Chain| {
            let mut events = chain.viewer_events.iter();
            events.any(|event| matches!(event, ClientEvent::Connected(_)))
        };
        assert!(!connected(&chain), "{login:?}");

        chain.proxy.refuse("Target unreachable");
        chain.pump();

        let reason = Some("Target unreachable".into());
        let refused = justvnc_client::Error::Handshake(HandshakeError::SecurityFailed { reason });
        assert_eq!(chain.viewer_error, Some(refused), "{login:?}");
        assert!(!connected(&chain), "{login:?}");
    }
}

#[test]
fn a_viewer_with_the_wrong_password_is_told_why_and_never_reaches_the_target() {
    for &(login, ..) in LOGINS.iter().filter(|(login, ..)| asked(*login).is_some()) {
        let mut chain = Chain::new(offering(vec![login]), knowing("wrong"));
        chain.pump();

        let reason = Some("Authentication failure".into());
        let refused = HandshakeError::SecurityFailed { reason };
        let told = justvnc_client::Error::Handshake(refused);
        assert_eq!(chain.viewer_error, Some(told), "{login:?}");
        assert!(!chain.events.contains(&Event::TargetNeeded), "{login:?}");
        let reason = CloseReason::Refused("Authentication failure".into());
        assert_eq!(chain.events.last(), Some(&Event::Closed { reason }));
    }
}

#[test]
fn a_3_3_viewer_is_refused_where_only_encrypted_logins_are_offered() {
    let logins = LOGINS.iter().map(|(login, ..)| *login).collect();
    let mut proxy = ProxySession::new(offering(logins));
    proxy.poll_viewer();

    let result = proxy.receive_viewer(b"RFB 003.003\n");

    let version = ProtocolVersion::V3_3;
    let refused = Error::ViewerHandshake(HandshakeError::NoSecurityTypeForVersion { version });
    assert_eq!(result, Err(refused.clone()));
    // RFC 6143 7.1.2: security type 0, and the reason's length and text. No challenge follows.
    let sent = proxy.poll_viewer().unwrap();
    assert_eq!(sent[..4], [0; 4]);
    assert_eq!(sent[4..8], (sent.len() as u32 - 8).to_be_bytes());
    let reason = CloseReason::Failed(refused);
    assert_eq!(proxy.poll_event(), Some(Event::Closed { reason }));
    assert_eq!(proxy.poll_event(), None);
}

#[test]
fn keeps_what_a_viewer_sends_while_it_waits_for_the_target() {
    for &(login, encrypted, tls) in LOGINS {
        let viewer_would_have_to_encrypt = encrypted && !tls;
        if viewer_would_have_to_encrypt {
            continue;
        }
        let mut chain = Chain::new(offering(vec![login]), knowing(TOKEN));
        chain.connects = false;
        chain.pump();
        // ClientInit and a KeyEvent (RFC 6143 7.5.4).
        let early = [1, 4, 1, 0, 0, 0, 0, 0, 0x61];
        chain.proxy.receive_viewer(&early).unwrap();

        chain.proxy.connect_target(TargetLogin::default());
        while let Some(bytes) = chain.proxy.poll_target() {
            chain.target.receive(&bytes, &mut chain.pattern).unwrap();
            while let Some(bytes) = chain.target.poll_transmit() {
                chain.proxy.receive_target(&bytes).unwrap();
            }
        }

        assert_eq!(chain.pattern.keys, [(true, 0x61)], "{login:?}");
    }
}

#[cfg(feature = "rsa-aes")]
#[test]
fn relays_what_a_viewer_sent_all_at_once() {
    for &(login, ..) in LOGINS.iter().filter(|(.., tls)| !tls) {
        let with_the_same_random_numbers = || {
            let mut chain = Chain::new(offering(vec![login]), knowing(TOKEN));
            let config = offering(vec![login]);
            let random = |bytes: &mut [u8]| bytes.fill(0x77);
            chain.proxy = ProxySession::with_challenge_and_random(config, [0x5a; 16], random)
                .with_tap(Keys::default());
            chain
        };
        let mut first = with_the_same_random_numbers();
        first.pump();
        first.assert_relays(login);
        let mut second = with_the_same_random_numbers();
        second.proxy.receive_viewer(&first.viewer_sent).unwrap();

        while let Some(event) = second.proxy.poll_event() {
            second.answer(&event);
        }
        while let Some(bytes) = second.target.poll_transmit() {
            second.proxy.receive_target(&bytes).unwrap();
            while let Some(bytes) = second.proxy.poll_target() {
                second.target.receive(&bytes, &mut second.pattern).unwrap();
            }
        }

        assert_eq!(second.pattern.keys, [(true, 0x61)], "{login:?}");
    }
}

#[cfg(feature = "rsa-aes")]
#[test]
fn ends_where_a_viewers_message_was_altered_on_its_way() {
    for login in [SecurityType::RsaAes128, SecurityType::RsaAes256] {
        let mut chain = Chain::new(offering(vec![login]), knowing(TOKEN));
        chain.pump();
        chain.viewer.key_event(true, 0x61);
        let mut sent = chain.viewer.poll_transmit().unwrap();
        *sent.last_mut().unwrap() ^= 1;

        let result = chain.proxy.receive_viewer(&sent);

        let altered = justvnc_proxy::MessageError::AlteredMessage;
        assert_eq!(result, Err(Error::Viewer(altered)));
        assert_eq!(chain.proxy.poll_target(), None, "{login:?}");
    }
}

#[cfg(any(feature = "tls", all(feature = "rsa-aes", feature = "tokio")))]
mod driver {
    use std::cell::RefCell;
    use std::future::{Ready, ready};
    use std::rc::Rc;

    use justvnc_client::tokio::{ConnectError, Connection};
    use justvnc_proxy::tokio::{Ended, Target};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, duplex};

    use super::common::in_time;
    use super::*;

    #[derive(Clone, Default)]
    struct Events(Rc<RefCell<Vec<Event>>>);

    impl Tap for Events {
        fn event(&mut self, event: &Event) {
            self.0.borrow_mut().push(event.clone());
        }
    }

    fn authenticate(credentials: Credentials) -> Ready<bool> {
        ready(credentials.matches_password(TOKEN.as_bytes()))
    }

    /// The other end of the stream given to the Proxy: a server that serves [`Pattern`] without a
    /// password.
    async fn serve_target(stream: DuplexStream) -> Vec<(bool, u32)> {
        let mut pattern = Pattern::default();
        let config = ServerConfig::default();
        let accepted =
            justvnc_server::tokio::accept(stream, config, &mut pattern, |_| async { false }).await;
        if let Ok(mut connection) = accepted {
            while connection.serve(&mut pattern).await.is_ok() {}
        }
        pattern.keys
    }

    async fn see_and_type<S>(connected: Result<Connection<S>, ConnectError>) -> (Vec<u8>, bool)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut connection = connected.unwrap();
        connection.request_update(false, WHOLE).await.unwrap();
        let mut pixels = Vec::new();
        loop {
            match connection.next_event().await.unwrap() {
                ClientEvent::Rectangle(r) => pixels.extend(r.pixels),
                ClientEvent::UpdateComplete => break,
                _ => {}
            }
        }
        connection.key_event(true, 0x61).await.unwrap();
        (pixels, connection.is_encrypted())
    }

    #[cfg(feature = "tls")]
    mod tls {
        use std::cell::Cell;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use justvnc_client::tokio::{MaybeTls, UntrustedIdentity, connect_tls};
        use justvnc_proxy::tokio::{ProxyError, ServerCertificate, serve_tls};
        use justvnc_tls::{ServerName, start_tls};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::Instant;

        use super::super::common::tls::{
            StreamThatFills, everything_up_to_goodbye, self_signed, server_certificate,
            viewer_up_to_tls,
        };
        use super::*;

        fn closed(events: &Events) -> CloseReason {
            match events.0.borrow().last() {
                Some(Event::Closed { reason }) => reason.clone(),
                other => panic!("{other:?}"),
            }
        }

        const TLS_LOGINS: [SecurityType; 3] = [
            SecurityType::X509None,
            SecurityType::X509Vnc,
            SecurityType::X509Plain,
        ];

        /// Serves one Viewer, whose end of the stream is given to `viewer`.
        async fn serve_one<R>(
            certificate: ServerCertificate,
            config: ProxyConfig,
            viewer: impl AsyncFnOnce(DuplexStream) -> R,
        ) -> (Result<Ended, ProxyError>, Vec<(bool, u32)>, R, Events) {
            let (viewer_end, viewer_stream) = duplex(1 << 16);
            let (target_stream, target_end) = duplex(1 << 16);
            let events = Events::default();
            let served = serve_tls(
                viewer_stream,
                certificate,
                config,
                events.clone(),
                authenticate,
                || async { Ok(Target::new(target_stream, "127.0.0.1")) },
            );
            let (served, keys, seen) = in_time(async {
                tokio::join!(served, serve_target(target_end), viewer(viewer_end))
            })
            .await;
            (served, keys, seen, events)
        }

        #[tokio::test]
        async fn a_viewer_reaches_the_target_over_tls() {
            let certificate = server_certificate();
            for login in TLS_LOGINS {
                let (served, keys, (pixels, encrypted), events) =
                    serve_one(certificate.clone(), offering(vec![login]), async |stream| {
                        let accept = async |_| true;
                        see_and_type(connect_tls(stream, "proxy", knowing(TOKEN), accept).await)
                            .await
                    })
                    .await;

                assert_eq!(served.unwrap(), Ended::ViewerClosed);
                assert_eq!(pixels, Pattern::default().read(WHOLE), "{login:?}");
                assert_eq!(keys, [(true, 0x61)], "{login:?}");
                assert!(encrypted, "{login:?}");
                let through = Event::ViewerAuthenticated { encrypted: true };
                assert!(events.0.borrow().contains(&through), "{login:?}");
                assert_eq!(closed(&events), CloseReason::ViewerClosed);
            }
        }

        #[tokio::test]
        async fn a_viewer_without_tls_takes_an_unencrypted_login_from_the_list() {
            let config = offering(vec![SecurityType::X509None, SecurityType::None]);
            let (served, keys, (_, encrypted), events) =
                serve_one(server_certificate(), config, async |stream| {
                    see_and_type(justvnc_client::tokio::connect(stream, knowing(TOKEN)).await).await
                })
                .await;

            assert_eq!(served.unwrap(), Ended::ViewerClosed);
            assert_eq!(keys, [(true, 0x61)]);
            assert!(!encrypted);
            let through = Event::ViewerAuthenticated { encrypted: false };
            assert!(events.0.borrow().contains(&through));
        }

        #[tokio::test]
        async fn a_viewer_with_the_wrong_password_is_told_why() {
            for login in [SecurityType::X509Vnc, SecurityType::X509Plain] {
                let (served, _, connected, events) = serve_one(
                    server_certificate(),
                    offering(vec![login]),
                    async |stream| {
                        connect_tls(stream, "proxy", knowing("wrong"), async |_| true)
                            .await
                            .map(|_| ())
                    },
                )
                .await;

                let reason = Some("Authentication failure".into());
                let refused = HandshakeError::SecurityFailed { reason };
                let Err(ConnectError::Protocol(told)) = connected else {
                    panic!("{connected:?}");
                };
                assert_eq!(told, justvnc_client::Error::Handshake(refused.clone()));
                let Err(ProxyError::Protocol(error)) = served else {
                    panic!("{served:?}");
                };
                assert_eq!(error, Error::ViewerHandshake(refused));
                let reason = CloseReason::Refused("Authentication failure".into());
                assert_eq!(closed(&events), reason);
            }
        }

        #[tokio::test]
        async fn a_3_3_viewer_is_told_why_it_is_refused() {
            let config = offering(TLS_LOGINS.to_vec());
            let (served, _, got, _) =
                serve_one(server_certificate(), config, async |mut stream| {
                    stream.write_all(b"RFB 003.003\n").await.unwrap();
                    let mut got = Vec::new();
                    stream.read_to_end(&mut got).await.unwrap();
                    got
                })
                .await;

            assert!(matches!(served, Err(ProxyError::Protocol(_))), "{served:?}");
            // RFC 6143 7.1.2: security type 0, and the reason with its length.
            assert_eq!(got[12..16], [0; 4]);
            assert_eq!(got[16..20], (got.len() as u32 - 20).to_be_bytes());
        }

        #[tokio::test]
        async fn a_replaced_certificate_is_shown_to_the_next_viewer() {
            for _ in 0..2 {
                let (made, key) = self_signed();
                let certificate =
                    ServerCertificate::from_der(&[made.der()], &key.serialize_der()).unwrap();
                let shown = RefCell::new(Vec::new());
                let config = offering(vec![SecurityType::X509None]);

                let (served, ..) = serve_one(certificate, config, async |stream| {
                    let accept = async |identity| {
                        let UntrustedIdentity::Certificate(certificate) = identity else {
                            panic!("{identity:?}");
                        };
                        shown.borrow_mut().extend(certificate.der);
                        true
                    };
                    see_and_type(connect_tls(stream, "proxy", knowing(TOKEN), accept).await).await
                })
                .await;

                assert_eq!(served.unwrap(), Ended::ViewerClosed);
                assert_eq!(shown.into_inner(), **made.der());
            }
        }

        /// Plays a Viewer up to the go-ahead for TLS, and then sends `instead` of a TLS handshake
        /// and leaves.
        async fn serve_a_viewer_that_sends(
            instead: &[u8],
        ) -> (Result<Ended, ProxyError>, CloseReason) {
            let config = offering(vec![SecurityType::X509Plain]);
            let (served, _, (), events) =
                serve_one(server_certificate(), config, async |mut stream| {
                    viewer_up_to_tls(&mut stream, 262, &[]).await;
                    stream.write_all(instead).await.unwrap();
                })
                .await;
            (served, closed(&events))
        }

        #[tokio::test]
        async fn tells_a_failed_tls_handshake_from_a_viewer_that_left() {
            let (served, reason) = serve_a_viewer_that_sends(b"this is no TLS handshake").await;
            let Err(ProxyError::ViewerTls(error)) = served else {
                panic!("{served:?}");
            };
            assert_eq!(reason, CloseReason::ViewerLost(error.to_string()));

            let (served, reason) = serve_a_viewer_that_sends(b"").await;
            assert!(
                matches!(served, Err(ProxyError::ViewerClosed)),
                "{served:?}"
            );
            assert_eq!(reason, CloseReason::ViewerClosed);
        }

        #[tokio::test]
        async fn bytes_before_tls_end_the_login_though_tls_starts() {
            for (login, subtype) in TLS_LOGINS.into_iter().zip(260..) {
                let (served, _, after_tls, events) = serve_one(
                    server_certificate(),
                    offering(vec![login]),
                    async |mut stream| {
                        viewer_up_to_tls(&mut stream, subtype, &[1]).await;
                        let name = ServerName::new("localhost").unwrap();
                        let (mut stream, _) = start_tls(stream, name).await.unwrap();
                        everything_up_to_goodbye(&mut stream).await
                    },
                )
                .await;

                let refused = Error::ViewerHandshake(HandshakeError::DataBeforeTls);
                let Err(ProxyError::Protocol(error)) = served else {
                    panic!("{served:?}");
                };
                assert_eq!(error, refused, "{login:?}");
                assert_eq!(closed(&events), CloseReason::Failed(refused));
                assert_eq!(after_tls, [], "{login:?}");
            }
        }

        #[tokio::test]
        async fn a_refused_login_ends_with_goodbye() {
            let config = offering(vec![SecurityType::X509Plain]);
            let (_, _, sent, _) = serve_one(server_certificate(), config, async |mut stream| {
                viewer_up_to_tls(&mut stream, 262, &[]).await;
                let name = ServerName::new("localhost").unwrap();
                let (mut stream, _) = start_tls(stream, name).await.unwrap();
                // The lengths of a user name and a password, and both.
                let login = b"\0\0\0\x05\0\0\0\x05alicewrong";
                stream.write_all(login).await.unwrap();
                stream.flush().await.unwrap();
                everything_up_to_goodbye(&mut stream).await
            })
            .await;

            // A SecurityResult of 1, and the reason.
            assert_eq!(sent, b"\0\0\0\x01\0\0\0\x16Authentication failure");
        }

        /// Keeps the time at which the session was reported closed.
        #[derive(Clone, Default)]
        struct ClosedAt(Rc<Cell<Option<Instant>>>);

        impl Tap for ClosedAt {
            fn event(&mut self, event: &Event) {
                if matches!(event, Event::Closed { .. }) {
                    self.0.set(Some(Instant::now()));
                }
            }
        }

        /// A session whose Target closes once the Viewer is in and `before_the_end` has run. Returns
        /// how it ended, what the Viewer has of its stream, and how long the Tap waited for the end.
        async fn end_by_the_target(
            before_the_end: impl FnOnce(&AtomicBool),
        ) -> (Result<Ended, ProxyError>, MaybeTls<DuplexStream>, Duration) {
            let (viewer, stream) = duplex(1 << 16);
            let (stream, full) = StreamThatFills::new(stream);
            let (target_stream, target) = duplex(1 << 16);
            let tap = ClosedAt::default();
            let served = serve_tls(
                stream,
                server_certificate(),
                offering(vec![SecurityType::X509None]),
                tap.clone(),
                authenticate,
                || async { Ok(Target::new(target_stream, "127.0.0.1")) },
            );
            let mut pattern = Pattern::default();
            let config = ServerConfig::default();
            let target =
                justvnc_server::tokio::accept(target, config, &mut pattern, |_| async { false });
            let viewer = connect_tls(viewer, "proxy", ClientConfig::default(), async |_| true);
            let playing = async {
                let (target, viewer) = tokio::join!(target, viewer);
                let mut target = target.unwrap();
                target.serve(&mut Pattern::default()).await.unwrap();
                before_the_end(&full);
                drop(target);
                (viewer.unwrap().into_parts().0, Instant::now())
            };
            let (served, (viewer, ended_at)) =
                in_time(async { tokio::join!(served, playing) }).await;
            (served, viewer, tap.0.get().unwrap() - ended_at)
        }

        #[tokio::test]
        async fn a_session_the_target_ends_ends_with_goodbye_to_the_viewer() {
            let (served, mut viewer, _) = end_by_the_target(|_| {}).await;

            assert_eq!(served.unwrap(), Ended::TargetClosed);
            in_time(everything_up_to_goodbye(&mut viewer)).await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_viewer_that_stops_reading_holds_up_neither_the_end_nor_the_tap() {
            let (served, _viewer, tap_waited) =
                end_by_the_target(|full| full.store(true, Ordering::Relaxed)).await;

            assert_eq!(served.unwrap(), Ended::TargetClosed);
            assert_eq!(tap_waited, Duration::ZERO);
        }

        #[tokio::test]
        #[should_panic(expected = "a login over TLS needs a certificate")]
        async fn offering_tls_without_a_certificate_is_a_mistake_of_the_host() {
            let (_viewer, stream) = duplex(1 << 16);
            let serving = justvnc_proxy::tokio::serve(
                stream,
                offering(vec![SecurityType::None, SecurityType::X509None]),
                Events::default(),
                authenticate,
                || async { Err::<Target<DuplexStream>, _>(String::new()) },
            );
            let _ = in_time(serving).await;
        }

        /// Compiles only if `serve_tls`'s future can go to `tokio::spawn`.
        #[allow(dead_code)]
        fn serve_tls_can_be_spawned(
            viewer: DuplexStream,
            target: DuplexStream,
            certificate: ServerCertificate,
        ) {
            tokio::spawn(serve_tls(
                viewer,
                certificate,
                ProxyConfig::default(),
                justvnc_proxy::ForwardAll,
                authenticate,
                || async { Ok(Target::new(target, "127.0.0.1")) },
            ));
        }
    }

    #[cfg(feature = "rsa-aes")]
    mod rsa_aes {
        use justvnc_client::tokio::connect_rsa_aes;
        use justvnc_proxy::tokio::serve;

        use super::*;

        #[tokio::test]
        async fn a_viewer_reaches_the_target_with_rsa_aes() {
            for &(login, encrypted, _) in LOGINS.iter().filter(|(.., tls)| !tls) {
                let (viewer, viewer_stream) = duplex(1 << 16);
                let (target_stream, target) = duplex(1 << 16);
                let events = Events::default();
                let served = serve(
                    viewer_stream,
                    offering(vec![login]),
                    events.clone(),
                    authenticate,
                    || async { Ok(Target::new(target_stream, "127.0.0.1")) },
                );
                let host_key = common::rsa_aes::host_key().server_key();
                let viewing = async {
                    let accept = async |key| key == host_key;
                    see_and_type(connect_rsa_aes(viewer, knowing(TOKEN), accept).await).await
                };

                let (served, keys, (pixels, viewer_is_encrypted)) =
                    in_time(async { tokio::join!(served, serve_target(target), viewing) }).await;

                assert_eq!(served.unwrap(), Ended::ViewerClosed);
                assert_eq!(pixels, Pattern::default().read(WHOLE), "{login:?}");
                assert_eq!(keys, [(true, 0x61)], "{login:?}");
                assert_eq!(viewer_is_encrypted, encrypted, "{login:?}");
                let through = Event::ViewerAuthenticated { encrypted };
                assert!(events.0.borrow().contains(&through), "{login:?}");
            }
        }
    }
}
