//! The Proxy fed recorded bytes on both legs: a real Viewer's on the viewer leg, a real
//! server's on the target leg.

use justvnc_proto::client_message;
use justvnc_proto::server::SecurityType;
use justvnc_proto::vnc_auth::CHALLENGE_LEN;
use justvnc_proto::{HandshakeError, Password, PixelFormat, ProtocolVersion, Rect};
use justvnc_proxy::{
    CloseReason, Error, Event, ProxyConfig, ProxySession, TargetFailure, TargetLogin,
    narrow_encodings,
};

#[cfg(feature = "rsa-aes")]
#[path = "../../justvnc-client/tests/common/mod.rs"]
mod common;

macro_rules! client_fixture {
    ($($name:literal),+) => {
        include_bytes!(concat!("../../justvnc-client/tests/fixtures/", $($name),+)).as_slice()
    };
}
macro_rules! server_fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../justvnc-server/tests/fixtures/", $name)).as_slice()
    };
}

/// TightVNC Viewer 2.8.85 against the `pattern` example, password "justvnc".
const VIEWER: &[u8] = server_fixture!("tightvnc-viewer-3.8-vncauth.viewer.bin");
const VIEWER_HANDSHAKE: &[u8] = server_fixture!("tightvnc-viewer-3.8-vncauth.server-handshake.bin");
/// TigerVNC's side of a session with updates holding CopyRect (3.8, None).
const TARGET: &[u8] = client_fixture!("tigervnc-3.8-none-copyrect.server.bin");
const TARGET_CLIENT: &[u8] = client_fixture!("tigervnc-3.8-none-copyrect.client.bin");

/// Where the server's handshake ends in a 3.8 recording with one security type: after
/// ServerInit and its name.
fn server_init_end(server: &[u8]) -> usize {
    let mut at = 12 + 1 + usize::from(server[12]);
    if server[13] == 2 {
        at += CHALLENGE_LEN;
    }
    at += 4;
    at + 24 + u32::from_be_bytes(server[at + 20..at + 24].try_into().unwrap()) as usize
}

/// A Proxy and the bytes it sent each way.
struct Run {
    proxy: ProxySession,
    to_viewer: Vec<u8>,
    to_target: Vec<u8>,
    events: Vec<Event>,
    error: Option<Error>,
}

impl Run {
    fn new(proxy: ProxySession) -> Self {
        Self {
            proxy,
            to_viewer: Vec::new(),
            to_target: Vec::new(),
            events: Vec::new(),
            error: None,
        }
    }

    fn drain(&mut self) {
        while let Some(bytes) = self.proxy.poll_viewer() {
            self.to_viewer.extend(bytes);
        }
        while let Some(bytes) = self.proxy.poll_target() {
            self.to_target.extend(bytes);
        }
        while let Some(event) = self.proxy.poll_event() {
            self.events.push(event);
        }
    }

    fn viewer(&mut self, bytes: &[u8]) {
        if let Err(e) = self.proxy.receive_viewer(bytes) {
            self.error.get_or_insert(e);
        }
        self.drain();
    }

    fn target(&mut self, bytes: &[u8]) {
        if let Err(e) = self.proxy.receive_target(bytes) {
            self.error.get_or_insert(e);
        }
        self.drain();
    }
}

fn vncauth_config() -> ProxyConfig {
    ProxyConfig {
        security: vec![SecurityType::VncAuth],
        ..ProxyConfig::default()
    }
}

fn with_password(password: &str) -> TargetLogin {
    TargetLogin {
        password: Some(Password::new(password)),
        ..TargetLogin::default()
    }
}

/// A user, and a host that can do TLS and judge a Target's certificate and key.
fn encrypted_login() -> TargetLogin {
    TargetLogin {
        username: Some("justvnc".into()),
        tls: true,
        server_keys: true,
        ..with_password("justvnc-secret")
    }
}

/// What the Viewer of [`authenticated`] is told where the Target leg fails: a SecurityResult of 1
/// and the reason.
const TARGET_FAILED: &[u8] = b"\0\0\0\x01\0\0\0\x1fConnection to the Target failed";

impl Run {
    /// What the Viewer got after its VNC authentication challenge.
    fn viewer_was_told(&self) -> &[u8] {
        &self.to_viewer[12 + 2 + 16..]
    }

    /// The Viewer's messages as the Proxy forwards them, the SetEncodings narrowed.
    fn forwarded_from_viewer() -> Vec<u8> {
        let set_encodings_end = 30 + 4 + 4 * usize::from(VIEWER[33]);
        [
            &client_message::set_encodings(&[7, 1, 16, 0, -26, -223, -224])[..],
            &VIEWER[set_encodings_end..],
        ]
        .concat()
    }
}

/// The Viewer through VNC authentication with "justvnc", up to the Proxy asking for a Target.
fn authenticated(viewer: &[u8]) -> Run {
    let challenge = VIEWER_HANDSHAKE[14..30].try_into().unwrap();
    let mut run = Run::new(ProxySession::with_challenge(vncauth_config(), challenge));
    run.viewer(viewer);
    let Some(Event::Authenticate(credentials)) = run.events.pop() else {
        panic!("{:?}", run.events);
    };
    assert!(credentials.matches_password(b"justvnc"));
    run.proxy.accept();
    run.drain();
    assert_eq!(
        run.events,
        [
            Event::ViewerAuthenticated { encrypted: false },
            Event::TargetNeeded
        ]
    );
    run.events.clear();
    run
}

#[test]
fn relays_tightvnc_viewer_to_tigervnc() {
    let mut run = authenticated(VIEWER);
    let before_target = run.to_viewer.clone();
    run.proxy.connect_target(TargetLogin::default());
    run.target(TARGET);

    let init_end = server_init_end(TARGET);
    // The Viewer: the Proxy's handshake, held until the Target answered, then the Target's own
    // ServerInit and every message after it, byte for byte.
    assert_eq!(before_target, VIEWER_HANDSHAKE[..12 + 2 + 16]);
    assert_eq!(
        run.to_viewer,
        [
            &VIEWER_HANDSHAKE[..12 + 2 + 16],
            &[0, 0, 0, 0],
            &TARGET[12 + 2 + 4..]
        ]
        .concat()
    );
    // The Target: the handshake the recorder gave TigerVNC, then the Viewer's messages with its
    // SetEncodings narrowed. The Viewer's handshake is 30 bytes; its SetEncodings follows.
    let set_encodings_end = 30 + 4 + 4 * usize::from(VIEWER[33]);
    assert_eq!(run.to_target[..14], TARGET_CLIENT[..14]);
    assert_eq!(
        run.to_target[14..],
        [
            &client_message::set_encodings(&[7, 1, 16, 0, -26, -223, -224])[..],
            &VIEWER[set_encodings_end..]
        ]
        .concat()
    );
    assert_eq!(run.error, None);
    let [Event::TargetConnected { desktop, encrypted }] = &run.events[..] else {
        panic!("{:?}", run.events);
    };
    assert_eq!(desktop.to_bytes(), TARGET[12 + 2 + 4..init_end]);
    assert!(!encrypted);
}

#[test]
fn logs_in_to_a_target_above_3_8_by_the_rules_of_3_8() {
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(TargetLogin::default());

    run.target(&[b"RFB 003.889\n", &TARGET[12..]].concat());

    // The version, the security type and ClientInit, as the recorder sent them.
    assert_eq!(run.to_target[..14], TARGET_CLIENT[..14]);
    assert_eq!(run.error, None);
    let told = [&[0, 0, 0, 0], &TARGET[12 + 2 + 4..]].concat();
    assert_eq!(run.viewer_was_told(), told);
}

#[test]
fn narrows_set_encodings_to_what_it_can_frame() {
    let tightvnc_viewer = [7, 1, 16, 5, 2, 0, -26, -223, -224, -232, -239];

    assert_eq!(
        narrow_encodings(&tightvnc_viewer),
        [7, 1, 16, 0, -26, -223, -224]
    );
    // Tight's quality (-32 to -23) and compression (-256 to -247) levels change only what is
    // inside a Tight rectangle, which still frames; the rest are dropped.
    let levels = [-32, -23, -256, -247, -22, -33, -246, -257, -308, -309];
    assert_eq!(narrow_encodings(&levels), [-32, -23, -256, -247]);
}

#[test]
fn offers_the_viewer_only_the_security_types_allowed() {
    for (security, offered) in [
        (vec![SecurityType::None], vec![1, 1]),
        (vec![SecurityType::VncAuth], vec![1, 2]),
        (
            vec![SecurityType::VncAuth, SecurityType::None],
            vec![2, 2, 1],
        ),
    ] {
        let config = ProxyConfig {
            security,
            ..ProxyConfig::default()
        };
        let mut run = Run::new(ProxySession::with_challenge(config, [0; 16]));
        run.viewer(b"RFB 003.008\n");

        assert_eq!(run.to_viewer[12..], offered);
    }
}

#[test]
fn asks_for_the_target_only_after_the_viewer_authenticated() {
    let challenge = VIEWER_HANDSHAKE[14..30].try_into().unwrap();
    let mut run = Run::new(ProxySession::with_challenge(vncauth_config(), challenge));
    run.viewer(VIEWER);

    assert!(matches!(run.events[..], [Event::Authenticate { .. }]));
    run.proxy.reject("Authentication failure");
    run.drain();

    assert!(!run.events.contains(&Event::TargetNeeded));
    assert_eq!(
        run.to_viewer[12 + 2 + 16..],
        [&[0, 0, 0, 1, 0, 0, 0, 22][..], b"Authentication failure"].concat()
    );
}

#[test]
fn injects_the_targets_password_and_never_shows_it_to_the_viewer() {
    let target = client_fixture!("tigervnc-3.8-vncauth.server.bin");
    let recorder = client_fixture!("tigervnc-3.8-vncauth.client.bin");
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(with_password("justvnc-secret"));
    run.target(target);

    // What the recorder, keying DES with pycryptodome, sent TigerVNC, which accepted it.
    assert_eq!(run.to_target[..recorder.len()], *recorder);
    let response = &recorder[13..13 + CHALLENGE_LEN];
    let target_challenge = &target[14..14 + CHALLENGE_LEN];
    for secret in [response, target_challenge, b"justvnc-secret"] {
        assert!(
            !run.to_viewer.windows(secret.len()).any(|w| w == secret),
            "the Viewer saw {secret:?}"
        );
    }
    assert_eq!(run.error, None);
}

#[test]
fn tells_the_viewer_when_the_target_refuses_the_password() {
    let target = client_fixture!("tigervnc-3.8-vncauth-wrong-password.server.bin");
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(with_password("wrong"));
    run.target(target);

    assert_eq!(
        run.to_viewer[12 + 2 + 16..],
        [
            &[0, 0, 0, 1, 0, 0, 0, 31][..],
            b"Connection to the Target failed"
        ]
        .concat()
    );
    assert_eq!(
        run.error,
        Some(Error::TargetHandshake(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure".into())
        }))
    );
}

#[test]
fn never_chooses_ms_logon() {
    // UltraVNC servers with 113 (II), 118 (III) and 119 (IV), and one that takes a VNC password too.
    for offered in [&[17, 117, 119, 118][..], &[17, 117, 118, 113], &[113]] {
        let mut run = authenticated(VIEWER);
        run.proxy.connect_target(with_password("justvnc-secret"));

        run.target(&[b"RFB 003.008\n", &[offered.len() as u8][..], offered].concat());

        assert_eq!(run.to_target, b"RFB 003.008\n");
        assert_eq!(
            run.error,
            Some(Error::TargetHandshake(
                HandshakeError::NoSupportedSecurityType {
                    offered: offered.to_vec()
                }
            ))
        );
    }
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(with_password("justvnc-secret"));
    run.target(b"RFB 003.008\n\x02\x77\x02");
    assert_eq!(run.to_target, b"RFB 003.008\n\x02");
}

#[test]
fn tells_the_viewer_when_the_host_cannot_reach_the_target() {
    let mut run = authenticated(VIEWER);

    run.proxy.refuse("Target unreachable");
    run.drain();

    assert_eq!(
        run.to_viewer[12 + 2 + 16..],
        [&[0, 0, 0, 1, 0, 0, 0, 18][..], b"Target unreachable"].concat()
    );
    assert_eq!(
        run.proxy.receive_viewer(&[]),
        Err(Error::ViewerHandshake(HandshakeError::SecurityFailed {
            reason: Some("Target unreachable".into())
        }))
    );
}

#[test]
fn closes_on_a_viewer_before_3_8_without_telling_it_why() {
    let config = ProxyConfig {
        version: ProtocolVersion::V3_7,
        ..ProxyConfig::default()
    };
    let mut run = Run::new(ProxySession::with_challenge(config, [0; 16]));
    run.viewer(b"RFB 003.007\n\x01");
    assert_eq!(
        run.events,
        [
            Event::ViewerAuthenticated { encrypted: false },
            Event::TargetNeeded
        ]
    );
    let sent = run.to_viewer.len();

    run.proxy.refuse("Target unreachable");
    run.drain();

    assert_eq!(
        run.to_viewer.len(),
        sent,
        "3.7 has no SecurityResult after None"
    );
}

const BGR233: PixelFormat = PixelFormat {
    bits_per_pixel: 8,
    depth: 8,
    big_endian: false,
    true_colour: true,
    red_max: 7,
    green_max: 7,
    blue_max: 3,
    red_shift: 0,
    green_shift: 3,
    blue_shift: 6,
};

/// A Viewer on 3.8 with None that asked for `format`, then a full update of the 256x16 ramp.
fn viewer_asking_for(format: &PixelFormat) -> Vec<u8> {
    let whole = Rect {
        x: 0,
        y: 0,
        width: 256,
        height: 16,
    };
    [
        &b"RFB 003.008\n\x01\x01"[..],
        &client_message::set_pixel_format(format),
        &client_message::set_encodings(&[0]),
        &client_message::framebuffer_update_request(false, whole),
    ]
    .concat()
}

#[test]
fn frames_the_target_in_the_pixel_format_the_viewer_asked_for() {
    // TigerVNC sending the ramp in BGR233, one byte a pixel: framed as the Target's own 32-bit
    // format it would not end where the recording does.
    let target = server_fixture!("tigervnc-ramp-bgr233.server.bin");
    let mut run = Run::new(ProxySession::with_challenge(
        ProxyConfig::default(),
        [0; 16],
    ));
    run.viewer(&viewer_asking_for(&BGR233));
    run.proxy.connect_target(TargetLogin::default());
    run.target(target);

    assert_eq!(run.error, None);
    assert!(run.to_viewer.ends_with(&target[server_init_end(target)..]));
    // The Viewer's messages reach the Target unchanged; its SetEncodings needed no narrowing.
    assert!(run.to_target.ends_with(&viewer_asking_for(&BGR233)[14..]));
}

#[test]
fn refuses_a_pixel_format_it_cannot_frame_without_forwarding_it() {
    let target = server_fixture!("tigervnc-ramp-xrgb.server.bin");
    for format in [
        PixelFormat {
            true_colour: false,
            ..BGR233
        },
        PixelFormat {
            blue_shift: 7,
            ..BGR233
        },
    ] {
        let mut run = Run::new(ProxySession::with_challenge(
            ProxyConfig::default(),
            [0; 16],
        ));
        run.viewer(&viewer_asking_for(&format));
        run.proxy.connect_target(TargetLogin::default());
        run.target(&target[..server_init_end(target)]);

        assert_eq!(run.error, Some(Error::UnsupportedPixelFormat(format)));
        let set_pixel_format = client_message::set_pixel_format(&format);
        assert!(
            !run.to_target
                .windows(set_pixel_format.len())
                .any(|w| w == set_pixel_format),
            "forwarded {format:?}"
        );
    }
}

#[test]
fn keeps_target_bytes_that_arrive_before_the_target_leg_starts() {
    let mut run = authenticated(VIEWER);

    run.target(TARGET);
    run.proxy.connect_target(TargetLogin::default());
    run.drain();

    assert_eq!(run.error, None);
    assert!(run.to_viewer.ends_with(&TARGET[12 + 2 + 4..]));
}

/// A Viewer on 3.8 with None that offered `encodings` and asked for a full 256x128 update.
fn viewer_offering(encodings: &[i32]) -> Vec<u8> {
    let whole = Rect {
        x: 0,
        y: 0,
        width: 256,
        height: 128,
    };
    [
        &b"RFB 003.008\n\x01\x01"[..],
        &client_message::set_encodings(encodings),
        &client_message::framebuffer_update_request(false, whole),
    ]
    .concat()
}

#[test]
fn frames_updates_that_end_at_last_rect_for_a_viewer_that_offered_it() {
    // TigerVNC's Tight updates say 0xFFFF rectangles and end at a LastRect.
    let target = client_fixture!("tigervnc-3.8-none-tight-jpeg.server.bin");
    let mut run = Run::new(ProxySession::with_challenge(
        ProxyConfig::default(),
        [0; 16],
    ));
    run.viewer(&viewer_offering(&[7, 16, 0, -223, -224, -24]));
    run.proxy.connect_target(TargetLogin::default());
    run.target(target);

    assert_eq!(run.error, None);
    assert!(run.to_viewer.ends_with(&target[server_init_end(target)..]));
}

#[test]
fn relays_a_tight_fill_wider_than_2048() {
    let mut target = TARGET[..server_init_end(TARGET)].to_vec();
    // The screen's width in ServerInit, after the version, the security types and SecurityResult.
    target[18..20].copy_from_slice(&4000u16.to_be_bytes());
    // One rectangle: 4000x1 at (0, 0), Tight, fill.
    let update = [
        &[0, 0, 0, 1][..],
        &[0, 0, 0, 0, 0x0f, 0xa0, 0, 1, 0, 0, 0, 7],
        &[0x80, 1, 2, 3],
    ]
    .concat();
    target.extend(&update);
    let mut run = Run::new(ProxySession::with_challenge(
        ProxyConfig::default(),
        [0; 16],
    ));
    run.viewer(&viewer_offering(&[7, 0]));
    run.proxy.connect_target(TargetLogin::default());
    run.target(&target);

    assert_eq!(run.error, None);
    assert!(run.to_viewer.ends_with(&update));
}

#[test]
fn stops_at_last_rect_from_a_target_when_the_viewer_did_not_offer_it() {
    // rfbproto: without LastRect, 0xFFFF is a count, here above the limit.
    let target = client_fixture!("tigervnc-3.8-none-tight-jpeg.server.bin");
    let mut run = Run::new(ProxySession::with_challenge(
        ProxyConfig::default(),
        [0; 16],
    ));
    run.viewer(&viewer_offering(&[7, 16, 0, -223, -24]));
    run.proxy.connect_target(TargetLogin::default());
    run.target(target);

    assert!(
        matches!(run.error, Some(Error::Target(_))),
        "{:?}",
        run.error
    );
}

#[test]
fn never_tells_the_viewer_it_passed_before_the_host_decided() {
    // A host that starts the Target leg before deciding on the Viewer's response.
    let challenge = VIEWER_HANDSHAKE[14..30].try_into().unwrap();
    let mut run = Run::new(ProxySession::with_challenge(vncauth_config(), challenge));
    run.viewer(VIEWER);
    run.proxy.connect_target(TargetLogin::default());
    run.target(TARGET);

    assert_eq!(
        run.to_viewer,
        VIEWER_HANDSHAKE[..12 + 2 + 16],
        "no SecurityResult"
    );
    assert!(
        !run.events
            .iter()
            .any(|e| matches!(e, Event::TargetConnected { .. }))
    );
}

/// TigerVNC logging in with one of VeNCrypt's certificate subtypes: what each side sent before TLS,
/// and inside it.
struct CertificateLogin {
    username: Option<&'static str>,
    password: Option<&'static str>,
    server: &'static [u8],
    client: &'static [u8],
    server_in_tls: &'static [u8],
    client_in_tls: &'static [u8],
}

macro_rules! certificate_login {
    ($name:literal, $username:expr, $password:expr) => {
        CertificateLogin {
            username: $username,
            password: $password,
            server: client_fixture!("tigervnc-3.8-vencrypt-", $name, ".server.bin"),
            client: client_fixture!("tigervnc-3.8-vencrypt-", $name, ".client.bin"),
            server_in_tls: client_fixture!("tigervnc-3.8-vencrypt-", $name, ".tls.server.bin"),
            client_in_tls: client_fixture!("tigervnc-3.8-vencrypt-", $name, ".tls.client.bin"),
        }
    };
}

const X509_PLAIN: CertificateLogin =
    certificate_login!("x509plain", Some("justvnc"), Some("justvnc-secret"));

#[test]
fn logs_in_to_a_target_with_a_certificate_once_the_host_has_tls_up() {
    for login in [
        certificate_login!("x509none", None, None),
        certificate_login!("x509vnc", None, Some("justvnc-secret")),
        X509_PLAIN,
    ] {
        for piece in [1, usize::MAX] {
            let mut run = authenticated(VIEWER);
            run.proxy.connect_target(TargetLogin {
                username: login.username.map(Into::into),
                password: login.password.map(Password::new),
                ..encrypted_login()
            });
            for bytes in login.server.chunks(piece) {
                run.target(bytes);
            }
            run.target(&[]);
            assert_eq!(run.events, [Event::StartTargetTls]);
            assert_eq!(run.to_target, login.client);
            assert_eq!(run.viewer_was_told(), []);
            run.events.clear();
            run.to_target.clear();

            run.proxy.target_tls_started();
            run.drain();
            for bytes in login.server_in_tls.chunks(piece) {
                run.target(bytes);
            }

            assert_eq!(run.error, None);
            let [Event::TargetConnected { encrypted, .. }] = &run.events[..] else {
                panic!("{:?}", run.events);
            };
            assert!(encrypted);
            assert_eq!(
                run.to_target,
                [login.client_in_tls, &Run::forwarded_from_viewer()].concat()
            );
        }
    }
}

#[test]
fn chooses_no_encrypted_login_for_a_host_that_cannot_judge_the_target() {
    let login = || TargetLogin {
        tls: false,
        server_keys: false,
        ..encrypted_login()
    };
    // RSA-AES, VeNCrypt and VNC authentication.
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(login());
    run.target(b"RFB 003.008\n\x06\x81\x05\x13\x82\x06\x02");
    assert_eq!(run.to_target, b"RFB 003.008\n\x02");
    assert_eq!(run.error, None);

    // The same Target where encryption is demanded, and one that has nothing else.
    for (require_encryption, offered, error) in [
        (
            true,
            &[129, 5, 19, 130, 6, 2][..],
            HandshakeError::EncryptionUnavailable {
                offered: vec![129, 5, 19, 130, 6, 2],
            },
        ),
        (
            false,
            &[129, 19],
            HandshakeError::NoSupportedSecurityType {
                offered: vec![129, 19],
            },
        ),
    ] {
        let mut run = authenticated(VIEWER);
        run.proxy.connect_target(TargetLogin {
            require_encryption,
            ..login()
        });
        run.target(&[b"RFB 003.008\n", &[offered.len() as u8][..], offered].concat());
        assert_eq!(run.to_target, b"RFB 003.008\n");
        assert_eq!(run.viewer_was_told(), TARGET_FAILED);
        assert_eq!(run.error, Some(Error::TargetHandshake(error)));
    }
}

#[test]
fn sends_no_credential_where_encryption_is_demanded_and_the_target_has_none() {
    // TigerVNC with VNC authentication alone, and with it in VeNCrypt's own list.
    for (target, sent, offered) in [
        (
            client_fixture!("tigervnc-3.8-vncauth.server.bin"),
            &b"RFB 003.008\n"[..],
            vec![2],
        ),
        (
            client_fixture!("tigervnc-3.8-vencrypt-vncauth.server.bin"),
            b"RFB 003.008\n\x13\x00\x02",
            vec![258, 2],
        ),
    ] {
        let mut run = authenticated(VIEWER);
        run.proxy.connect_target(TargetLogin {
            require_encryption: true,
            ..encrypted_login()
        });
        run.target(target);

        assert_eq!(run.to_target, sent);
        assert_eq!(run.viewer_was_told(), TARGET_FAILED);
        assert_eq!(
            run.error,
            Some(Error::TargetHandshake(
                HandshakeError::EncryptionUnavailable { offered }
            ))
        );
    }
}

#[test]
fn sends_nothing_more_to_a_target_the_host_does_not_accept() {
    for failure in [
        TargetFailure::CertificateRefused,
        TargetFailure::Tls("no common version".into()),
    ] {
        let error = Error::TargetLogin(failure.clone());
        let mut run = authenticated(VIEWER);
        run.proxy.connect_target(encrypted_login());
        run.target(X509_PLAIN.server);
        assert_eq!(run.to_target, X509_PLAIN.client);

        run.proxy.fail_target(failure);
        run.drain();

        assert_eq!(run.viewer_was_told(), TARGET_FAILED);
        assert_eq!(
            run.events,
            [
                Event::StartTargetTls,
                Event::Closed {
                    reason: CloseReason::Failed(error.clone())
                }
            ]
        );
        run.proxy.target_tls_started();
        run.target(X509_PLAIN.server_in_tls);
        assert_eq!(run.error, Some(error));
        assert_eq!(run.to_target, X509_PLAIN.client);
        assert_eq!(run.events.len(), 2);
    }
}

#[test]
fn tells_the_viewer_when_the_target_closes_during_the_login() {
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(TargetLogin::default());
    run.target(b"RFB 003.008\n");

    run.proxy.target_closed();
    run.drain();

    assert_eq!(run.viewer_was_told(), TARGET_FAILED);
    assert_eq!(
        run.events,
        [Event::Closed {
            reason: CloseReason::TargetClosed
        }]
    );
}

const KEY_EVENT: &[u8] = &[4, 1, 0, 0, 0, 0, 0, 0x61];

/// ClientInit, then KeyEvents, the last of them cut short at `len` bytes.
fn client_init_and_keys(len: usize) -> Vec<u8> {
    let keys = KEY_EVENT.iter().copied().cycle();
    std::iter::once(1).chain(keys).take(len).collect()
}

#[test]
fn keeps_64_kib_from_the_viewer_until_the_target_is_connected() {
    let sent = client_init_and_keys(65536);
    let (before, during) = sent.split_at(40000);
    let mut run = authenticated(&VIEWER[..29]);
    for bytes in before.chunks(1000) {
        run.viewer(bytes);
    }
    run.proxy.connect_target(TargetLogin::default());
    for bytes in during.chunks(1000) {
        run.viewer(bytes);
    }

    run.target(TARGET);

    assert_eq!(run.error, None);
    let whole_keys = &sent[1..1 + 8 * 8191];
    assert!(run.to_target.ends_with(whole_keys));
}

#[test]
fn ends_the_session_of_a_viewer_that_sends_more_than_64_kib_before_the_target_is_connected() {
    let sent = client_init_and_keys(65537);
    for before_the_login in [0, 40000, 65537] {
        let (before, during) = sent.split_at(before_the_login);
        let mut run = authenticated(&VIEWER[..29]);
        for bytes in before.chunks(1000) {
            run.viewer(bytes);
        }
        run.proxy.connect_target(TargetLogin::default());
        for bytes in during.chunks(1000) {
            run.viewer(bytes);
        }

        run.target(TARGET);

        assert_eq!(run.error, Some(Error::TooMuchFromViewer));
        assert_eq!(
            run.events,
            [Event::Closed {
                reason: CloseReason::Failed(Error::TooMuchFromViewer)
            }]
        );
        assert_eq!(run.to_target, []);
        assert_eq!(run.viewer_was_told(), []);
    }
}

#[test]
fn takes_more_than_64_kib_at_once_from_the_viewer_when_the_target_is_connected() {
    let sent = client_init_and_keys(1 + 8 * 10000);
    let mut run = authenticated(&VIEWER[..29]);
    run.proxy.connect_target(TargetLogin::default());
    run.target(TARGET);

    run.viewer(&sent);
    run.viewer(&sent[1..]);

    assert_eq!(run.error, None);
    assert!(run.to_target.ends_with(&[&sent[1..], &sent[1..]].concat()));
}

fn outside_the_login_to_the_target() -> [Run; 4] {
    let challenge = VIEWER_HANDSHAKE[14..30].try_into().unwrap();
    let mut undecided = Run::new(ProxySession::with_challenge(vncauth_config(), challenge));
    undecided.viewer(VIEWER);
    let without_target = authenticated(VIEWER);
    let mut relaying = authenticated(VIEWER);
    relaying.proxy.connect_target(TargetLogin::default());
    relaying.target(TARGET);
    // Without the Viewer's ClientInit.
    let mut logged_in = authenticated(&VIEWER[..29]);
    logged_in.proxy.connect_target(TargetLogin::default());
    logged_in.target(TARGET);

    [undecided, without_target, logged_in, relaying]
}

#[test]
fn fails_a_target_only_while_a_login_to_it_is_under_way() {
    for mut run in outside_the_login_to_the_target() {
        let before = (run.to_viewer.clone(), run.events.clone());
        run.proxy.fail_target(TargetFailure::CertificateRefused);
        run.viewer(&[]);
        assert_eq!((&run.to_viewer, &run.events), (&before.0, &before.1));
        assert_eq!(run.error, None);
    }
}

#[test]
fn sends_the_viewer_nothing_when_the_target_closes_outside_the_login() {
    for mut run in outside_the_login_to_the_target() {
        let before = run.to_viewer.clone();

        run.proxy.target_closed();
        run.drain();

        assert_eq!(run.to_viewer, before);
        assert_eq!(
            run.events.last(),
            Some(&Event::Closed {
                reason: CloseReason::TargetClosed
            })
        );
    }
}

#[test]
fn reports_a_connection_that_failed_as_closed_with_the_reason() {
    let viewer_lost = |proxy: &mut ProxySession| proxy.viewer_lost("reset");
    let target_lost = |proxy: &mut ProxySession| proxy.target_lost("reset");
    for (lose, reason) in [
        (
            viewer_lost as fn(&mut ProxySession),
            CloseReason::ViewerLost("reset".into()),
        ),
        (target_lost, CloseReason::TargetLost("reset".into())),
    ] {
        for mut run in outside_the_login_to_the_target() {
            let before = (run.to_viewer.clone(), run.events.len());

            lose(&mut run.proxy);
            run.proxy.viewer_closed();
            run.drain();

            assert_eq!(run.to_viewer, before.0);
            assert_eq!(
                run.events[before.1..],
                [Event::Closed {
                    reason: reason.clone()
                }]
            );
        }
    }
}

#[test]
fn a_targets_connection_that_fails_during_the_login_fails_the_login() {
    let error = Error::TargetLogin(TargetFailure::Io("reset".into()));
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(TargetLogin::default());
    run.target(b"RFB 003.008\n");

    run.proxy.target_lost("reset");
    run.drain();
    run.target(&[]);

    assert_eq!(run.viewer_was_told(), TARGET_FAILED);
    assert_eq!(
        run.events,
        [Event::Closed {
            reason: CloseReason::Failed(error.clone())
        }]
    );
    assert_eq!(run.error, Some(error));
}

#[test]
fn refuses_target_bytes_that_arrive_before_tls() {
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(encrypted_login());

    run.target(&[X509_PLAIN.server, &[0]].concat());

    assert_eq!(run.to_target, X509_PLAIN.client);
    assert_eq!(
        run.error,
        Some(Error::TargetHandshake(HandshakeError::DataBeforeTls))
    );
}

#[test]
fn says_which_credential_a_target_with_a_certificate_is_missing() {
    let mut run = authenticated(VIEWER);
    run.proxy.connect_target(TargetLogin {
        username: None,
        ..encrypted_login()
    });

    // VeNCrypt 0.2 with X509Plain (262) alone.
    run.target(b"RFB 003.008\n\x01\x13\x00\x02\x00\x01\x00\x00\x01\x06");

    assert_eq!(
        run.error,
        Some(Error::TargetHandshake(
            HandshakeError::CredentialsRequired {
                username: true,
                password: false,
            }
        ))
    );
}

#[cfg(feature = "rsa-aes")]
mod rsa_aes {
    use justvnc_proto::MessageError;

    use super::common::rsa_aes::{
        ASKS_USERNAME_AND_PASSWORD, FixedRng, ScriptedServer, client_key, encrypts_session,
    };
    use super::common::{BELL, offering, server_init};
    use super::*;

    /// A Viewer with None that has sent `viewer` after its security type.
    fn waiting_for_a_target(viewer: &[u8]) -> Run {
        let mut run = Run::new(ProxySession::with_challenge(
            ProxyConfig::default(),
            [0; 16],
        ));
        run.viewer(&[b"RFB 003.008\n\x01", viewer].concat());
        run.events.clear();
        run
    }

    /// The Target leg up to the Target's key, in pieces of `piece` bytes.
    fn up_to_key(run: &mut Run, security_type: u8, piece: usize) -> ScriptedServer {
        let server = ScriptedServer::new(security_type);
        run.proxy.connect_target(encrypted_login());
        for bytes in [offering(&[2, security_type]), server.key()]
            .concat()
            .chunks(piece)
        {
            run.target(bytes);
        }
        assert_eq!(
            run.to_target,
            [b"RFB 003.008\n", &[security_type][..]].concat()
        );
        run.to_target.clear();
        let [Event::TargetKey(key)] = &run.events[..] else {
            panic!("{:?}", run.events);
        };
        assert_eq!(key.encoded, server.key());
        run.events.clear();
        server
    }

    fn accept_key(run: &mut Run) {
        let mut rng = FixedRng::starting_with(b"proxy");
        run.proxy.accept_target_key(client_key(), &mut rng);
        run.drain();
    }

    /// The rest of the login, up to the Target's ServerInit. Returns the credentials it was given.
    fn log_in(run: &mut Run, server: &mut ScriptedServer, piece: usize) -> Vec<u8> {
        accept_key(run);
        let (_, random, hash) = server.exchange(&std::mem::take(&mut run.to_target));
        for bytes in [random, hash].concat().chunks(piece) {
            run.target(bytes);
        }
        assert_eq!(
            server.open(&std::mem::take(&mut run.to_target)),
            [server.client_hash()]
        );
        for bytes in server.seal(&[ASKS_USERNAME_AND_PASSWORD]).chunks(piece) {
            run.target(bytes);
        }
        let credentials = server.open(&std::mem::take(&mut run.to_target)).concat();
        for bytes in server
            .after_login(&[&[0; 4], server_init()].concat())
            .chunks(piece)
        {
            run.target(bytes);
        }
        credentials
    }

    #[test]
    fn logs_in_with_each_type_and_relays_both_ways() {
        for security_type in [129, 5, 130, 6] {
            let encrypts = encrypts_session(security_type);
            for piece in [1, usize::MAX] {
                let mut run = waiting_for_a_target(&[&[1], KEY_EVENT].concat());
                let mut server = up_to_key(&mut run, security_type, piece);

                let credentials = log_in(&mut run, &mut server, piece);
                for bytes in server.after_login(BELL).chunks(piece) {
                    run.target(bytes);
                }
                run.viewer(KEY_EVENT);

                assert_eq!(credentials, b"\x07justvnc\x0ejustvnc-secret");
                assert_eq!(run.error, None);
                let [Event::TargetConnected { encrypted, .. }] = &run.events[..] else {
                    panic!("{:?}", run.events);
                };
                assert_eq!(*encrypted, encrypts);
                // The Target: ClientInit, the key sent with it and the one after.
                let received = if encrypts {
                    server.open(&run.to_target).concat()
                } else {
                    run.to_target.clone()
                };
                assert_eq!(received, [&[1], KEY_EVENT, KEY_EVENT].concat());
                assert!(run.to_viewer.ends_with(&[server_init(), BELL].concat()));
            }
        }
    }

    #[test]
    fn keeps_encrypted_messages_that_arrive_before_the_viewers_client_init() {
        let mut run = waiting_for_a_target(&[]);
        let mut server = up_to_key(&mut run, 129, usize::MAX);
        log_in(&mut run, &mut server, usize::MAX);
        let sealed = [server.seal(BELL), server.seal(BELL)].concat();
        let (first, rest) = sealed.split_at(25);
        run.target(first);

        run.viewer(&[1]);
        run.target(rest);

        assert_eq!(run.error, None);
        assert!(
            run.to_viewer
                .ends_with(&[server_init(), BELL, BELL].concat())
        );
    }

    #[test]
    fn relays_what_came_before_a_changed_message_and_then_stops() {
        let mut run = waiting_for_a_target(&[1]);
        let mut server = up_to_key(&mut run, 129, usize::MAX);
        log_in(&mut run, &mut server, usize::MAX);
        let mut sealed = [server.seal(BELL), server.seal(BELL)].concat();
        *sealed.last_mut().unwrap() ^= 1;

        run.target(&sealed);

        assert_eq!(run.error, Some(Error::Target(MessageError::AlteredMessage)));
        assert!(run.to_viewer.ends_with(&[server_init(), BELL].concat()));
        assert_eq!(
            run.events.last(),
            Some(&Event::Closed {
                reason: CloseReason::Failed(Error::Target(MessageError::AlteredMessage))
            })
        );
    }

    #[test]
    fn sends_nothing_after_the_targets_key_until_the_host_accepts_it() {
        let mut run = authenticated(VIEWER);
        up_to_key(&mut run, 129, usize::MAX);
        run.viewer(&[]);
        assert_eq!(run.to_target, []);

        run.proxy.fail_target(TargetFailure::KeyRefused);
        accept_key(&mut run);

        assert_eq!(run.to_target, []);
        assert_eq!(run.viewer_was_told(), TARGET_FAILED);
        assert_eq!(
            run.events,
            [Event::Closed {
                reason: CloseReason::Failed(Error::TargetLogin(TargetFailure::KeyRefused))
            }]
        );
    }

    #[test]
    fn refuses_target_bytes_that_arrive_before_the_key_is_accepted() {
        let mut run = authenticated(VIEWER);
        up_to_key(&mut run, 129, usize::MAX);

        run.target(&[0]);
        accept_key(&mut run);

        assert_eq!(run.to_target, []);
        assert_eq!(
            run.error,
            Some(Error::TargetHandshake(HandshakeError::DataBeforeClientKey))
        );
    }

    #[test]
    fn takes_the_strongest_login_whatever_the_targets_order() {
        for (offered, chosen) in [
            (&[2, 6, 130, 19, 5, 129][..], 129),
            (&[2, 6, 130, 19, 5], 5),
            (&[2, 6, 130, 19], 19),
            (&[2, 6, 130], 130),
            (&[2, 6], 6),
        ] {
            let mut run = authenticated(VIEWER);
            run.proxy.connect_target(encrypted_login());
            run.target(&offering(offered));
            assert_eq!(run.to_target[12..], [chosen]);
        }
    }

    #[test]
    fn passes_over_a_login_that_leaves_the_target_leg_unencrypted_where_that_is_demanded() {
        let mut run = authenticated(VIEWER);
        run.proxy.connect_target(TargetLogin {
            require_encryption: true,
            ..encrypted_login()
        });

        run.target(&offering(&[130, 6]));

        assert_eq!(run.to_target.len(), 12);
        assert_eq!(
            run.error,
            Some(Error::TargetHandshake(
                HandshakeError::EncryptionUnavailable {
                    offered: vec![130, 6]
                }
            ))
        );
    }
}
