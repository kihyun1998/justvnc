mod common;

use common::{INPUT, VERSION_3_8, drain_transmit, give_input, receive};
use justvnc_client::{
    ClientConfig, ClientSession, Encoding, Event, HandshakeError, Limits, PixelFormat,
};

const TIGERVNC_NONE: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none.server.bin");

/// SetEncodings as RFC 6143 7.5.2 lays it out: type 2, padding, the count, then
/// DesktopSize (-223), LastRect (-224), Extended Clipboard (0xc0a1e5ce), Fence (-312),
/// ContinuousUpdates (-313), Cursor With Alpha (-314), Cursor (-239), CopyRect (1), Tight (7), ZRLE
/// (16) and Raw (0). The session sends it right after ServerInit. This is the one test that pins the
/// list; others cut it out of their recordings. Without the `jpeg` feature no JPEG quality level
/// (-32 to -23) is offered.
#[cfg(not(feature = "jpeg"))]
const SET_ENCODINGS: &[u8] = &[
    2, 0, 0, 11, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce, 0xff,
    0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0xff, 0xff, 0xfe, 0xc6, 0xff, 0xff, 0xff, 0x11, 0, 0,
    0, 1, 0, 0, 0, 7, 0, 0, 0, 16, 0, 0, 0, 0,
];
/// With the `jpeg` feature, the same list and then JPEG quality level 8 (-24), the default.
#[cfg(feature = "jpeg")]
const SET_ENCODINGS: &[u8] = &[
    2, 0, 0, 12, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce, 0xff,
    0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0xff, 0xff, 0xfe, 0xc6, 0xff, 0xff, 0xff, 0x11, 0, 0,
    0, 1, 0, 0, 0, 7, 0, 0, 0, 16, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xe8,
];

#[test]
fn completes_a_3_8_none_handshake_with_tigervnc() {
    let mut session = ClientSession::new(ClientConfig::default());

    receive(&mut session, TIGERVNC_NONE).unwrap();

    // Version, security type None, ClientInit with the shared flag set.
    assert_eq!(
        drain_transmit(&mut session),
        [&b"RFB 003.008\n\x01\x01"[..], SET_ENCODINGS].concat()
    );
    let Ok(Some(Event::Connected(desktop))) = session.poll_event() else {
        panic!("expected Connected");
    };
    assert_eq!((desktop.width, desktop.height), (1024, 768));
    assert_eq!(desktop.name.as_bytes(), b"justvnc-test");
    assert_eq!(
        desktop.pixel_format,
        PixelFormat {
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
        }
    );
    assert_eq!(session.poll_event(), Ok(None));
}

#[test]
fn asks_for_the_chosen_encodings_in_their_order_after_the_pseudo_encodings() {
    // DesktopSize (-223), LastRect (-224), Extended Clipboard (0xc0a1e5ce), Fence (-312) and
    // ContinuousUpdates (-313), then Cursor With Alpha (-314) and Cursor (-239) where the host draws
    // the cursor, then what was chosen: ZRLE is 16, CopyRect 1.
    let cases: [(Vec<Encoding>, bool, &[u8]); 3] = [
        (
            vec![Encoding::Zrle, Encoding::CopyRect],
            true,
            &[
                2, 0, 0, 9, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce,
                0xff, 0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0xff, 0xff, 0xfe, 0xc6, 0xff, 0xff,
                0xff, 0x11, 0, 0, 0, 16, 0, 0, 0, 1,
            ],
        ),
        (
            vec![],
            true,
            &[
                2, 0, 0, 7, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce,
                0xff, 0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0xff, 0xff, 0xfe, 0xc6, 0xff, 0xff,
                0xff, 0x11,
            ],
        ),
        (
            vec![Encoding::Zrle],
            false,
            &[
                2, 0, 0, 6, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce,
                0xff, 0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0, 0, 0, 16,
            ],
        ),
    ];
    for (encodings, cursor, set_encodings) in cases {
        let mut session = ClientSession::new(ClientConfig {
            encodings,
            cursor,
            ..ClientConfig::default()
        });

        receive(&mut session, TIGERVNC_NONE).unwrap();

        assert_eq!(
            drain_transmit(&mut session),
            [&b"RFB 003.008\n\x01\x01"[..], set_encodings].concat()
        );
    }
}

#[test]
fn offers_extended_desktop_size_when_the_host_asks_for_desktop_sizes() {
    let mut session = ClientSession::new(ClientConfig {
        encodings: vec![Encoding::Zrle],
        cursor: false,
        desktop_size_requests: true,
        ..ClientConfig::default()
    });

    receive(&mut session, TIGERVNC_NONE).unwrap();

    // DesktopSize (-223), LastRect (-224), Extended Clipboard (0xc0a1e5ce), Fence (-312),
    // ContinuousUpdates (-313), then ExtendedDesktopSize (-308) and ZRLE (16).
    let set_encodings = [
        2, 0, 0, 7, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xc0, 0xa1, 0xe5, 0xce, 0xff,
        0xff, 0xfe, 0xc8, 0xff, 0xff, 0xfe, 0xc7, 0xff, 0xff, 0xfe, 0xcc, 0, 0, 0, 16,
    ];
    assert_eq!(
        drain_transmit(&mut session),
        [&b"RFB 003.008\n\x01\x01"[..], &set_encodings].concat()
    );
}

#[test]
fn leaves_extended_clipboard_out_where_the_clipboard_is_off() {
    let mut session = ClientSession::new(ClientConfig {
        encodings: vec![Encoding::Zrle],
        cursor: false,
        clipboard: false,
        ..ClientConfig::default()
    });

    receive(&mut session, TIGERVNC_NONE).unwrap();

    // DesktopSize (-223), LastRect (-224), Fence (-312), ContinuousUpdates (-313) and ZRLE (16).
    let set_encodings = [
        2, 0, 0, 5, 0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xff, 0x20, 0xff, 0xff, 0xfe, 0xc8, 0xff,
        0xff, 0xfe, 0xc7, 0, 0, 0, 16,
    ];
    assert_eq!(
        drain_transmit(&mut session),
        [&b"RFB 003.008\n\x01\x01"[..], &set_encodings].concat()
    );
}

fn version_answer(server: &[u8]) -> Vec<u8> {
    let mut session = ClientSession::new(ClientConfig::default());
    receive(&mut session, server).unwrap();
    drain_transmit(&mut session)
}

#[test]
fn answers_3_7_and_3_8_with_the_servers_own_version() {
    for version in [b"RFB 003.007\n", b"RFB 003.008\n"] {
        assert_eq!(version_answer(version), version);
    }
}

#[test]
fn answers_a_version_above_3_8_with_3_8() {
    for version in [
        b"RFB 003.009\n",
        b"RFB 003.014\n",
        b"RFB 003.889\n",
        b"RFB 004.000\n",
        b"RFB 004.001\n",
        b"RFB 005.000\n",
    ] {
        assert_eq!(
            version_answer(version),
            b"RFB 003.008\n",
            "{}",
            version.escape_ascii()
        );
    }
}

#[test]
fn answers_any_other_version_with_3_3() {
    for version in [
        b"RFB 000.000\n",
        b"RFB 002.009\n",
        b"RFB 003.003\n",
        b"RFB 003.005\n",
        b"RFB 003.006\n",
    ] {
        assert_eq!(
            version_answer(version),
            b"RFB 003.003\n",
            "{}",
            version.escape_ascii()
        );
    }
}

#[test]
fn gives_the_same_result_when_bytes_arrive_one_at_a_time() {
    let mut session = ClientSession::new(ClientConfig::default());

    for byte in TIGERVNC_NONE {
        receive(&mut session, std::slice::from_ref(byte)).unwrap();
    }

    assert_eq!(
        drain_transmit(&mut session),
        [&b"RFB 003.008\n\x01\x01"[..], SET_ENCODINGS].concat()
    );
    let Ok(Some(Event::Connected(desktop))) = session.poll_event() else {
        panic!("expected Connected");
    };
    assert_eq!((desktop.width, desktop.height), (1024, 768));
    assert_eq!(desktop.name.as_bytes(), b"justvnc-test");
}

const TIGHTVNC_REFUSED: &[u8] = include_bytes!("fixtures/tightvnc-3.8-loopback-refused.server.bin");

#[test]
fn reports_the_reason_when_tightvnc_refuses_the_connection() {
    let mut session = ClientSession::new(ClientConfig::default());

    let result = receive(&mut session, TIGHTVNC_REFUSED);

    let refused = HandshakeError::ConnectionRefused {
        reason: "Sorry, loopback connections are not enabled".into(),
    };
    assert_eq!(result, Err(refused.clone()));
    assert_eq!(
        session.poll_event(),
        Err(justvnc_client::Error::Handshake(refused))
    );
}

#[test]
fn asks_for_a_password_when_the_server_offers_only_vnc_authentication() {
    let mut session = ClientSession::new(ClientConfig::default());

    let result = receive(&mut session, &[VERSION_3_8, &[1, 2]].concat());

    assert_eq!(result, Err(HandshakeError::PasswordRequired));
    assert_eq!(
        drain_transmit(&mut session),
        b"RFB 003.008
"
    );
}

#[test]
fn refuses_when_the_server_offers_no_security_type_it_accepts() {
    let mut session = ClientSession::new(with_password("justvnc-secret"));

    // Two security types offered: 16 (Tight) and 19 (VeNCrypt).
    let result = receive(&mut session, &[VERSION_3_8, &[2, 16, 19]].concat());

    assert_eq!(
        result,
        Err(HandshakeError::NoSupportedSecurityType {
            offered: vec![16, 19]
        })
    );
    assert_eq!(
        drain_transmit(&mut session),
        b"RFB 003.008
"
    );
}

#[test]
fn reports_the_reason_when_security_fails() {
    let mut session = ClientSession::new(ClientConfig::default());

    let mut bytes = [VERSION_3_8, &[1, 1], &[0, 0, 0, 1], &[0, 0, 0, 6]].concat();
    bytes.extend_from_slice(b"denied");
    let result = receive(&mut session, &bytes);

    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some("denied".into())
        })
    );
    assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x01");
}

#[test]
fn rejects_a_desktop_name_longer_than_the_limit_before_it_arrives() {
    let config = ClientConfig {
        limits: Limits {
            max_name_length: 8,
            ..Limits::default()
        },
        ..ClientConfig::default()
    };
    let mut session = ClientSession::new(config);

    // ServerInit header announcing a 9-byte name; the name itself never arrives.
    let header = &TIGERVNC_NONE[..TIGERVNC_NONE.len() - 12 - 4];
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&9u32.to_be_bytes());
    let result = receive(&mut session, &bytes);

    assert_eq!(
        result,
        Err(HandshakeError::LimitExceeded {
            field: "name-length",
            length: 9,
            max: 8
        })
    );
}

#[test]
fn rejects_a_failure_reason_longer_than_the_limit_before_it_arrives() {
    let config = ClientConfig {
        limits: Limits {
            max_reason_length: 8,
            ..Limits::default()
        },
        ..ClientConfig::default()
    };
    let mut session = ClientSession::new(config);

    let result = receive(
        &mut session,
        &[VERSION_3_8, &[0], &u32::MAX.to_be_bytes()].concat(),
    );

    assert_eq!(
        result,
        Err(HandshakeError::LimitExceeded {
            field: "reason-length",
            length: u32::MAX,
            max: 8
        })
    );
}

#[test]
fn asks_for_exclusive_access_when_not_shared() {
    let mut session = ClientSession::new(ClientConfig {
        shared: false,
        ..ClientConfig::default()
    });

    receive(&mut session, TIGERVNC_NONE).unwrap();

    assert_eq!(
        drain_transmit(&mut session),
        [&b"RFB 003.008\n\x01\x00"[..], SET_ENCODINGS].concat()
    );
}

/// A recorded handshake: what the server sent and what a client the server accepted sent back.
struct Recording {
    server: &'static [u8],
    client: &'static [u8],
}

macro_rules! recording {
    ($name:literal) => {
        Recording {
            server: include_bytes!(concat!("fixtures/", $name, ".server.bin")),
            client: include_bytes!(concat!("fixtures/", $name, ".client.bin")),
        }
    };
}

fn with_password(password: &str) -> ClientConfig {
    ClientConfig {
        password: Some(password.into()),
        ..ClientConfig::default()
    }
}

#[test]
fn authenticates_to_tigervnc_with_vnc_authentication() {
    let rec = recording!("tigervnc-3.8-vncauth");
    let mut session = ClientSession::new(with_password("justvnc-secret"));

    receive(&mut session, rec.server).unwrap();

    assert_eq!(
        drain_transmit(&mut session),
        [rec.client, SET_ENCODINGS].concat()
    );
    let Ok(Some(Event::Connected(desktop))) = session.poll_event() else {
        panic!("expected Connected");
    };
    assert_eq!(desktop.name.as_bytes(), b"justvnc-test");
}

#[test]
fn holds_what_the_host_gives_it_during_the_login_until_connected() {
    let rec = recording!("tigervnc-3.8-vncauth");
    // SetPixelFormat as RFC 6143 7.5.1 lays it out: type 0, padding, then the format.
    let set_pixel_format = [
        0, 0, 0, 0, 16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0,
    ];
    let config = ClientConfig {
        pixel_format: Some(PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        }),
        ..with_password("justvnc-secret")
    };
    let (last, login) = rec.server.split_last().unwrap();
    // Before the server's first byte, its challenge, its SecurityResult, ServerInit and the end.
    for given_at in [0, 14, 30, 34, login.len()] {
        let mut session = ClientSession::new(config.clone());
        let (before, after) = login.split_at(given_at);

        receive(&mut session, before).unwrap();
        give_input(&mut session);
        let mut sent = drain_transmit(&mut session);
        receive(&mut session, after).unwrap();
        sent.extend(drain_transmit(&mut session));

        assert_eq!(sent, rec.client, "{given_at}");
        assert_eq!(session.poll_event(), Ok(None));
        receive(&mut session, &[*last]).unwrap();
        assert!(matches!(
            session.poll_event(),
            Ok(Some(Event::Connected(_)))
        ));
        assert_eq!(
            drain_transmit(&mut session),
            [&set_pixel_format, SET_ENCODINGS, INPUT].concat(),
            "{given_at}"
        );
    }
}

#[test]
fn pads_a_short_password_with_zeroes() {
    let rec = recording!("x11vnc-3.8-vncauth-short-password");
    let mut session = ClientSession::new(with_password("abc"));

    receive(&mut session, rec.server).unwrap();

    assert_eq!(
        drain_transmit(&mut session),
        [rec.client, SET_ENCODINGS].concat()
    );
    assert!(matches!(
        session.poll_event(),
        Ok(Some(Event::Connected(_)))
    ));
}

#[test]
fn reports_tigervnc_rejecting_a_wrong_password_with_its_reason() {
    let rec = recording!("tigervnc-3.8-vncauth-wrong-password");
    let mut session = ClientSession::new(with_password("wrong-pw"));

    let result = receive(&mut session, rec.server);

    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure".into())
        })
    );
    assert_eq!(drain_transmit(&mut session), rec.client);
}

/// What a 3.8 server sent, with the version a Mac reports in front.
fn reporting_3_889(server: &[u8]) -> Vec<u8> {
    [b"RFB 003.889\n", &server[VERSION_3_8.len()..]].concat()
}

#[test]
fn logs_in_to_a_server_above_3_8_by_the_rules_of_3_8() {
    // Version, security type None, ClientInit with the shared flag set.
    let none = Recording {
        server: TIGERVNC_NONE,
        client: b"RFB 003.008\n\x01\x01",
    };
    for (rec, config) in [
        (none, ClientConfig::default()),
        (
            recording!("tigervnc-3.8-vncauth"),
            with_password("justvnc-secret"),
        ),
    ] {
        let mut session = ClientSession::new(config);

        receive(&mut session, &reporting_3_889(rec.server)).unwrap();

        assert_eq!(
            drain_transmit(&mut session),
            [rec.client, SET_ENCODINGS].concat()
        );
        let Ok(Some(Event::Connected(desktop))) = session.poll_event() else {
            panic!("expected Connected");
        };
        assert_eq!((desktop.width, desktop.height), (1024, 768));
        assert_eq!(desktop.name.as_bytes(), b"justvnc-test");
    }
}

#[test]
fn reports_the_reason_when_a_server_above_3_8_fails_the_login() {
    let rec = recording!("tigervnc-3.8-vncauth-wrong-password");
    let mut session = ClientSession::new(with_password("wrong-pw"));

    let result = receive(&mut session, &reporting_3_889(rec.server));

    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure".into())
        })
    );
    assert_eq!(drain_transmit(&mut session), rec.client);
}

#[test]
fn reports_the_reason_when_a_server_above_3_8_refuses_the_connection() {
    let mut session = ClientSession::new(ClientConfig::default());

    let result = receive(&mut session, &reporting_3_889(TIGHTVNC_REFUSED));

    assert_eq!(
        result,
        Err(HandshakeError::ConnectionRefused {
            reason: "Sorry, loopback connections are not enabled".into()
        })
    );
    assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n");
}

fn assert_connects_to_x11vnc(rec: Recording, config: ClientConfig) {
    let mut session = ClientSession::new(config);

    receive(&mut session, rec.server).unwrap();

    assert_eq!(
        drain_transmit(&mut session),
        [rec.client, SET_ENCODINGS].concat()
    );
    let Ok(Some(Event::Connected(desktop))) = session.poll_event() else {
        panic!("expected Connected");
    };
    assert_eq!((desktop.width, desktop.height), (800, 600));
    assert_eq!(desktop.name.as_bytes(), b"justvnc-x11vnc");
    // x11vnc sends 0xff for true-colour-flag; any non-zero value means true.
    assert!(desktop.pixel_format.true_colour);
}

#[test]
fn connects_to_a_3_3_server_without_authentication() {
    assert_connects_to_x11vnc(recording!("x11vnc-3.3-none"), ClientConfig::default());
}

#[test]
fn authenticates_to_a_3_3_server_that_chose_vnc_authentication() {
    assert_connects_to_x11vnc(
        recording!("x11vnc-3.3-vncauth"),
        with_password("justvnc-secret"),
    );
}

#[test]
fn connects_to_a_3_7_server_without_authentication() {
    assert_connects_to_x11vnc(recording!("x11vnc-3.7-none"), ClientConfig::default());
}

#[test]
fn reports_a_3_7_authentication_failure_without_a_reason() {
    let rec = recording!("x11vnc-3.7-vncauth-wrong-password");
    let mut session = ClientSession::new(with_password("wrong-pw"));

    let result = receive(&mut session, rec.server);

    assert_eq!(result, Err(HandshakeError::SecurityFailed { reason: None }));
    assert_eq!(drain_transmit(&mut session), rec.client);
}

const SERVER_VERSION_3_3: &[u8] = b"RFB 003.003
";

#[test]
fn reports_the_reason_when_a_3_3_server_refuses_the_connection() {
    let mut session = ClientSession::new(ClientConfig::default());

    let mut bytes = [SERVER_VERSION_3_3, &[0, 0, 0, 0], &[0, 0, 0, 4]].concat();
    bytes.extend_from_slice(b"busy");
    let result = receive(&mut session, &bytes);

    assert_eq!(
        result,
        Err(HandshakeError::ConnectionRefused {
            reason: "busy".into()
        })
    );
}

#[test]
fn rejects_a_security_type_a_3_3_server_may_not_choose() {
    let mut session = ClientSession::new(with_password("justvnc-secret"));

    let result = receive(&mut session, &[SERVER_VERSION_3_3, &[0, 0, 0, 16]].concat());

    assert_eq!(
        result,
        Err(HandshakeError::UnexpectedSecurityType { value: 16 })
    );
}

#[test]
fn asks_for_a_password_when_a_3_3_server_chooses_vnc_authentication() {
    let mut session = ClientSession::new(ClientConfig::default());

    let result = receive(&mut session, &[SERVER_VERSION_3_3, &[0, 0, 0, 2]].concat());

    assert_eq!(result, Err(HandshakeError::PasswordRequired));
}

#[test]
fn picks_the_first_usable_security_type_in_the_servers_order() {
    for (offered, expected) in [([2, 1], 2), ([1, 2], 1)] {
        let mut session = ClientSession::new(with_password("justvnc-secret"));

        session
            .receive(&[VERSION_3_8, &[2], &offered].concat())
            .unwrap();

        assert_eq!(
            drain_transmit(&mut session),
            [b"RFB 003.008\n".as_slice(), &[expected]].concat()
        );
    }
}

#[test]
fn keeps_the_password_out_of_debug_output() {
    let config = with_password("justvnc-secret");
    let mut session = ClientSession::new(config.clone());
    let rec = recording!("tigervnc-3.8-vncauth");
    receive(&mut session, &rec.server[..20]).unwrap();

    for debug in [format!("{config:?}"), format!("{session:?}")] {
        assert!(!debug.contains("justvnc-secret"), "{debug}");
        // The bytes of the password, as a derived Debug of a Vec<u8> would print them.
        assert!(!debug.contains("106, 117, 115, 116"), "{debug}");
    }
}
