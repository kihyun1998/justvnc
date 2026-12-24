//! VeNCrypt (security type 19) in the client role, replayed from bytes. What crosses inside TLS is
//! given to the session decrypted, as its host does.

mod common;

use common::{drain_events, drain_transmit, without_set_encodings};
use justvnc_client::{ClientConfig, ClientSession, Encryption, Error, Event, HandshakeError};

/// What the server sent and what the recording client, whose login the server took, sent back, both
/// before TLS and inside it.
struct Recording {
    server: &'static [u8],
    client: &'static [u8],
    tls_server: &'static [u8],
    tls_client: &'static [u8],
}

macro_rules! recording {
    ($name:literal) => {
        Recording {
            server: include_bytes!(concat!("fixtures/", $name, ".server.bin")),
            client: include_bytes!(concat!("fixtures/", $name, ".client.bin")),
            tls_server: &[],
            tls_client: &[],
        }
    };
    ($name:literal, tls) => {
        Recording {
            tls_server: include_bytes!(concat!("fixtures/", $name, ".tls.server.bin")),
            tls_client: include_bytes!(concat!("fixtures/", $name, ".tls.client.bin")),
            ..recording!($name)
        }
    };
}

fn config(username: Option<&str>, password: Option<&str>) -> ClientConfig {
    ClientConfig {
        username: username.map(Into::into),
        password: password.map(Into::into),
        ..ClientConfig::default()
    }
}

fn requiring_encryption(config: ClientConfig) -> ClientConfig {
    ClientConfig {
        encryption: Encryption::Require,
        ..config
    }
}

fn receive(session: &mut ClientSession, data: &[u8]) -> Result<(), HandshakeError> {
    session.receive(data).map_err(|e| match e {
        Error::Handshake(e) => e,
        other => panic!("expected a handshake error, got {other:?}"),
    })
}

fn assert_connected(session: &mut ClientSession) {
    let events = drain_events(session);
    let [Event::Connected(desktop)] = &events[..] else {
        panic!("expected only Connected, got {events:?}");
    };
    assert_eq!((desktop.width, desktop.height), (1024, 768));
    assert_eq!(desktop.name.as_bytes(), b"justvnc-test");
}

#[test]
fn logs_in_unencrypted_with_a_type_from_vencrypts_own_list() {
    for (rec, config) in [
        (
            recording!("tigervnc-3.8-vencrypt-vncauth"),
            config(None, Some("justvnc-secret")),
        ),
        (recording!("tigervnc-3.8-vencrypt-none"), config(None, None)),
    ] {
        let mut session = ClientSession::new(config).with_tls();

        receive(&mut session, rec.server).unwrap();

        let sent = drain_transmit(&mut session);
        assert_eq!(without_set_encodings(&sent, rec.client.len()), rec.client);
        assert_connected(&mut session);
        assert!(!session.is_encrypted());
    }
}

#[test]
fn logs_in_over_tls_with_a_certificate_subtype() {
    let username = Some("justvnc");
    let password = Some("justvnc-secret");
    for (rec, config) in [
        (
            recording!("tigervnc-3.8-vencrypt-x509none", tls),
            config(None, None),
        ),
        (
            recording!("tigervnc-3.8-vencrypt-x509vnc", tls),
            config(None, password),
        ),
        (
            recording!("tigervnc-3.8-vencrypt-x509plain", tls),
            config(username, password),
        ),
    ] {
        for config in [config.clone(), requiring_encryption(config)] {
            let mut session = ClientSession::new(config).with_tls();

            receive(&mut session, rec.server).unwrap();

            assert_eq!(drain_transmit(&mut session), rec.client);
            assert_eq!(drain_events(&mut session), [Event::StartTls]);
            assert!(!session.is_encrypted());

            session.tls_started();

            assert!(session.is_encrypted());
            receive(&mut session, rec.tls_server).unwrap();
            let sent = drain_transmit(&mut session);
            assert_eq!(
                without_set_encodings(&sent, rec.tls_client.len()),
                rec.tls_client
            );
            assert_connected(&mut session);
            assert!(session.is_encrypted());
        }
    }
}

const VERSION_3_8: &[u8] = b"RFB 003.008\n";
/// What the client has sent once it took VeNCrypt and its version 0.2.
const TOOK_VENCRYPT: &[u8] = b"RFB 003.008\n\x13\x00\x02";

/// A 3.8 server that offers VeNCrypt alone, up to its list of `subtypes`.
fn offering(subtypes: &[u32]) -> Vec<u8> {
    let list: Vec<u8> = subtypes.iter().flat_map(|s| s.to_be_bytes()).collect();
    let count = u8::try_from(subtypes.len()).unwrap();
    [VERSION_3_8, &[1, 19, 0, 2, 0, count], &list].concat()
}

/// `rec` as a server that speaks 3.7 sends it. TigerVNC always says 3.8, and the recording client
/// answered 3.7.
fn from_a_3_7_server(rec: &Recording) -> Vec<u8> {
    [b"RFB 003.007\n", &rec.server[VERSION_3_8.len()..]].concat()
}

#[test]
fn reads_no_security_result_after_none_from_vencrypts_list_under_3_7() {
    let rec = recording!("tigervnc-3.7-vencrypt-none");
    let mut session = ClientSession::new(config(None, None)).with_tls();

    receive(&mut session, &from_a_3_7_server(&rec)).unwrap();

    let sent = drain_transmit(&mut session);
    assert_eq!(without_set_encodings(&sent, rec.client.len()), rec.client);
    assert_connected(&mut session);
}

#[test]
fn reads_a_security_result_after_x509none_under_3_7() {
    let rec = recording!("tigervnc-3.7-vencrypt-x509none", tls);
    let mut session = ClientSession::new(config(None, None)).with_tls();

    receive(&mut session, &from_a_3_7_server(&rec)).unwrap();
    assert_eq!(drain_transmit(&mut session), rec.client);
    assert_eq!(drain_events(&mut session), [Event::StartTls]);
    session.tls_started();
    receive(&mut session, rec.tls_server).unwrap();

    let sent = drain_transmit(&mut session);
    assert_eq!(
        without_set_encodings(&sent, rec.tls_client.len()),
        rec.tls_client
    );
    assert_connected(&mut session);
}

#[test]
fn reports_tigervnc_rejecting_a_user_with_its_reason() {
    let rec = recording!("tigervnc-3.8-vencrypt-x509plain-wrong-password", tls);
    let mut session = ClientSession::new(config(Some("justvnc"), Some("wrong-pw"))).with_tls();
    receive(&mut session, rec.server).unwrap();
    drain_transmit(&mut session);
    session.tls_started();

    let result = receive(&mut session, rec.tls_server);

    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure: invalid password or username".into())
        })
    );
    assert_eq!(drain_transmit(&mut session), rec.tls_client);
}

#[test]
fn gives_the_same_result_wherever_the_input_is_split() {
    let rec = recording!("tigervnc-3.8-vencrypt-x509vnc", tls);
    let run = |plain_split: usize, tls_split: usize| {
        let config = config(None, Some("justvnc-secret"));
        let mut session = ClientSession::new(config).with_tls();
        let (first, second) = rec.server.split_at(plain_split);
        receive(&mut session, first).unwrap();
        receive(&mut session, second).unwrap();
        assert_eq!(drain_transmit(&mut session), rec.client);
        assert_eq!(drain_events(&mut session), [Event::StartTls]);
        session.tls_started();
        let (first, second) = rec.tls_server.split_at(tls_split);
        receive(&mut session, first).unwrap();
        receive(&mut session, second).unwrap();
        let sent = drain_transmit(&mut session);
        assert_eq!(
            without_set_encodings(&sent, rec.tls_client.len()),
            rec.tls_client
        );
        assert_connected(&mut session);
    };

    for split in 0..=rec.server.len() {
        run(split, 0);
    }
    for split in 0..=rec.tls_server.len() {
        run(0, split);
    }
}

#[test]
fn takes_vencrypt_wherever_the_server_lists_it() {
    for offered in [[19, 1, 2], [1, 19, 2], [2, 1, 19]] {
        let config = config(None, Some("justvnc-secret"));
        let mut session = ClientSession::new(config).with_tls();

        receive(&mut session, &[VERSION_3_8, &[3], &offered].concat()).unwrap();

        assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x13");
    }
}

#[test]
fn leaves_vencrypt_alone_for_a_host_that_cannot_do_tls() {
    let mut session = ClientSession::new(config(None, Some("justvnc-secret")));

    receive(&mut session, &[VERSION_3_8, &[2, 19, 2]].concat()).unwrap();

    assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x02");
}

/// The subtypes offered, the user name, the password, and what comes of them.
type Case<T> = (
    &'static [u32],
    Option<&'static str>,
    Option<&'static str>,
    T,
);

#[test]
fn takes_the_first_certificate_subtype_the_credentials_allow_before_any_other() {
    let user = Some("justvnc");
    let password = Some("justvnc-secret");
    // 1 None, 2 VNC authentication, 256 Plain, 257 to 259 TLS without a certificate, 260 X509None,
    // 261 X509Vnc, 262 X509Plain.
    let cases: [Case<u32>; 9] = [
        (&[2, 261], None, password, 261),
        (&[1, 260], None, None, 260),
        (&[260, 261], None, password, 260),
        (&[261, 260], None, password, 261),
        (&[261, 260], None, None, 260),
        (&[262, 261, 260], None, password, 261),
        (&[262, 261, 260], user, password, 262),
        (&[258, 2, 1], None, password, 2),
        (&[256, 257, 259, 1], user, password, 1),
    ];
    for (offered, username, password, expected) in cases {
        let mut session = ClientSession::new(config(username, password)).with_tls();

        receive(&mut session, &offering(offered)).unwrap();

        assert_eq!(
            drain_transmit(&mut session),
            [TOOK_VENCRYPT, &expected.to_be_bytes()].concat(),
            "{offered:?}"
        );
    }
}

#[test]
fn says_which_credential_is_missing_instead_of_logging_in_unencrypted() {
    let user = Some("justvnc");
    let password = Some("justvnc-secret");
    let credentials =
        |username, password| HandshakeError::CredentialsRequired { username, password };
    let cases: [Case<HandshakeError>; 6] = [
        (&[261, 1], None, None, HandshakeError::PasswordRequired),
        (&[1, 262], None, None, credentials(true, true)),
        (&[262, 2], None, password, credentials(true, false)),
        (&[262, 1], user, None, credentials(false, true)),
        // The error is about the server's first.
        (&[262, 261], user, None, credentials(false, true)),
        (&[258, 2], None, None, HandshakeError::PasswordRequired),
    ];
    for (offered, username, password, expected) in cases {
        let mut session = ClientSession::new(config(username, password)).with_tls();

        let result = receive(&mut session, &offering(offered));

        assert_eq!(result, Err(expected), "{offered:?}");
        assert_eq!(drain_transmit(&mut session), TOOK_VENCRYPT);
    }
}

#[test]
fn refuses_a_list_with_nothing_it_can_use() {
    for (offered, expected) in [
        (
            vec![256, 257, 258, 259],
            HandshakeError::NoSupportedVeNCryptSubtype {
                offered: vec![256, 257, 258, 259],
            },
        ),
        (vec![], HandshakeError::NoVeNCryptSubtypes),
    ] {
        let config = config(Some("justvnc"), Some("justvnc-secret"));
        let mut session = ClientSession::new(config).with_tls();

        let result = receive(&mut session, &offering(&offered));

        assert_eq!(result, Err(expected));
        assert_eq!(drain_transmit(&mut session), TOOK_VENCRYPT);
    }
}

#[test]
fn speaks_only_vencrypt_0_2() {
    for (major, minor) in [(0, 1), (0, 3), (1, 2)] {
        let mut session = ClientSession::new(config(None, None)).with_tls();

        let result = receive(
            &mut session,
            &[VERSION_3_8, &[1, 19, major, minor]].concat(),
        );

        assert_eq!(
            result,
            Err(HandshakeError::UnsupportedVeNCryptVersion { major, minor })
        );
        assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x13");
    }
}

#[test]
fn reports_a_server_that_refuses_the_version_or_the_subtype() {
    let mut session = ClientSession::new(config(None, None)).with_tls();
    let result = receive(&mut session, &[VERSION_3_8, &[1, 19, 0, 2, 1]].concat());
    assert_eq!(result, Err(HandshakeError::VeNCryptVersionRefused));

    // rfbproto: any value but 1 refuses the subtype.
    for answer in [0, 2] {
        let mut session = ClientSession::new(config(None, None)).with_tls();
        let result = receive(&mut session, &[offering(&[260]), vec![answer]].concat());
        assert_eq!(
            result,
            Err(HandshakeError::VeNCryptSubtypeRefused { subtype: 260 })
        );
        assert_eq!(drain_events(&mut session), []);
    }
}

#[test]
fn refuses_bytes_that_arrive_before_tls() {
    let go_ahead = [offering(&[262]), vec![1]].concat();
    let config = config(Some("justvnc"), Some("justvnc-secret"));
    for chunks in [
        vec![[&go_ahead[..], &[0]].concat()],
        vec![go_ahead.clone(), vec![0]],
    ] {
        let mut session = ClientSession::new(config.clone()).with_tls();
        let (last, before) = chunks.split_last().unwrap();
        for chunk in before {
            receive(&mut session, chunk).unwrap();
        }

        let result = receive(&mut session, last);

        assert_eq!(result, Err(HandshakeError::DataBeforeTls));
        drain_transmit(&mut session);
        session.tls_started();
        assert_eq!(drain_transmit(&mut session), [], "a credential was sent");
        assert!(!session.is_encrypted());
    }
}

#[test]
fn an_unencrypted_login_fails_where_encryption_is_required() {
    let unavailable = |offered: &[u32]| HandshakeError::EncryptionUnavailable {
        offered: offered.to_vec(),
    };
    let version_3_3 = b"RFB 003.003\n";
    let cases: [(Vec<u8>, &[u8], HandshakeError); 4] = [
        (
            [VERSION_3_8, &[2, 1, 2]].concat(),
            VERSION_3_8,
            unavailable(&[1, 2]),
        ),
        (offering(&[258, 2]), TOOK_VENCRYPT, unavailable(&[258, 2])),
        (
            [version_3_3, &[0, 0, 0, 1][..]].concat(),
            version_3_3,
            unavailable(&[1]),
        ),
        (
            [version_3_3, &[0, 0, 0, 2][..]].concat(),
            version_3_3,
            unavailable(&[2]),
        ),
    ];
    for password in [None, Some("justvnc-secret")] {
        for (server, sent, expected) in &cases {
            let config = requiring_encryption(config(None, password));
            let mut session = ClientSession::new(config).with_tls();

            let result = receive(&mut session, server);

            assert_eq!(result, Err(expected.clone()));
            assert_eq!(drain_transmit(&mut session), *sent);
        }
    }
}

#[test]
fn encryption_cannot_be_had_from_a_host_that_cannot_do_tls() {
    let config = requiring_encryption(config(None, Some("justvnc-secret")));
    let mut session = ClientSession::new(config);

    let result = receive(&mut session, &[VERSION_3_8, &[2, 19, 2]].concat());

    assert_eq!(
        result,
        Err(HandshakeError::EncryptionUnavailable {
            offered: vec![19, 2]
        })
    );
    assert_eq!(drain_transmit(&mut session), VERSION_3_8);
}

#[test]
fn ignores_tls_started_where_the_server_does_not_wait_for_it() {
    let config = config(Some("justvnc"), Some("justvnc-secret"));
    let mut session = ClientSession::new(config).with_tls();

    session.tls_started();
    receive(&mut session, &offering(&[262])).unwrap();
    session.tls_started();

    assert!(!session.is_encrypted());
    let plain = [TOOK_VENCRYPT, &[0, 0, 1, 6]].concat();
    assert_eq!(drain_transmit(&mut session), plain);
    receive(&mut session, &[1]).unwrap();
    assert_eq!(drain_events(&mut session), [Event::StartTls]);
}

#[test]
fn keeps_a_password_waiting_to_be_sent_out_of_debug_output() {
    let config = config(Some("justvnc"), Some("justvnc-secret"));
    let mut session = ClientSession::new(config).with_tls();
    receive(&mut session, &[offering(&[262]), vec![1]].concat()).unwrap();
    session.tls_started();

    let debug = format!("{session:?}");

    assert!(!debug.contains("justvnc-secret"), "{debug}");
    // "just", as a derived Debug of the bytes would print it.
    assert!(!debug.contains("106, 117, 115, 116"), "{debug}");
    // The password is there to be sent.
    assert!(drain_transmit(&mut session).ends_with(b"justvnc-secret"));
}
