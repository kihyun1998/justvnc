//! The server side of the handshake, checked against real servers: fed what the recorder sent,
//! configured as the recorded server was, it must send what that server sent.

use justvnc_proto::client::ClientHandshake;
use justvnc_proto::server::{Credentials, SecurityType, ServerHandshake, Step};
use justvnc_proto::vnc_auth::CHALLENGE_LEN;
use justvnc_proto::{HandshakeError, Limits, Password, ProtocolVersion, ServerInit};

macro_rules! fixture {
    ($name:literal) => {
        fixture!($name, "")
    };
    ($name:literal, $part:literal) => {
        (
            include_bytes!(concat!(
                "../../justvnc-client/tests/fixtures/",
                $name,
                $part,
                ".server.bin"
            ))
            .as_slice(),
            include_bytes!(concat!(
                "../../justvnc-client/tests/fixtures/",
                $name,
                $part,
                ".client.bin"
            ))
            .as_slice(),
        )
    };
}

const PASSWORD: &[u8] = b"justvnc-secret";

/// What a recorded server sent: its version, security types, challenge and ServerInit, and how
/// many bytes its handshake took.
struct Recorded {
    version: ProtocolVersion,
    security: Vec<SecurityType>,
    challenge: [u8; CHALLENGE_LEN],
    init: Option<ServerInit>,
    len: usize,
}

fn security_type(value: u8) -> SecurityType {
    match value {
        1 => SecurityType::None,
        2 => SecurityType::VncAuth,
        _ => panic!("security type {value}"),
    }
}

fn recorded(server: &[u8]) -> Recorded {
    let version = ProtocolVersion::parse(server[..12].try_into().unwrap()).unwrap();
    let (security, mut at) = if version == ProtocolVersion::V3_3 {
        (vec![security_type(server[15])], 16)
    } else {
        let count = usize::from(server[12]);
        let types = server[13..13 + count]
            .iter()
            .map(|&t| security_type(t))
            .collect();
        (types, 13 + count)
    };
    let mut challenge = [0; CHALLENGE_LEN];
    if security.contains(&SecurityType::VncAuth) {
        challenge.copy_from_slice(&server[at..at + CHALLENGE_LEN]);
    }
    // The ServerInit, read by the client role, which is tested against the same recordings.
    let mut client = ClientHandshake::new(false, Some(Password::new(PASSWORD)), Limits::default());
    let init = client.receive(server).ok().flatten();
    at = server.len() - client.take_remaining().len();
    Recorded {
        version,
        security,
        challenge,
        init,
        len: at,
    }
}

/// What a handshake sent, and how it ended: with the shared flag once the client sent ClientInit.
type Served = (Vec<u8>, Result<Option<bool>, HandshakeError>);

/// Runs the server side on the recorder's bytes, `chunk` bytes at a time, deciding every login
/// with `PASSWORD`.
fn serve(rec: &Recorded, client: &[u8], chunk: usize) -> Served {
    let mut handshake = ServerHandshake::new(rec.version, rec.security.clone(), rec.challenge);
    go_on(&mut handshake, rec.init.as_ref(), client, chunk)
}

/// Runs `handshake` on `client`, `chunk` bytes at a time, up to where it waits for TLS.
fn go_on(
    handshake: &mut ServerHandshake,
    init: Option<&ServerInit>,
    client: &[u8],
    chunk: usize,
) -> Served {
    let mut sent = handshake.take_transmit();
    let mut shared = None;
    for piece in client.chunks(chunk) {
        let mut step = handshake.receive(piece);
        loop {
            match step {
                Ok(Some(Step::Authenticate(credentials))) => {
                    if credentials.matches_password(PASSWORD) {
                        handshake.accept();
                    } else {
                        handshake.reject(reason_for(&credentials));
                    }
                }
                Ok(Some(Step::NoAuthentication)) => handshake.accept(),
                Ok(Some(Step::ClientInit { shared: flag })) => {
                    handshake.server_init(init.unwrap());
                    shared = Some(flag);
                }
                Ok(Some(Step::StartTls) | None) => break,
                Err(e) => {
                    sent.extend(handshake.take_transmit());
                    return (sent, Err(e));
                }
            }
            step = handshake.receive(&[]);
        }
        sent.extend(handshake.take_transmit());
    }
    (sent, Ok(shared))
}

/// TigerVNC's reasons.
fn reason_for(credentials: &Credentials) -> &'static str {
    match credentials {
        Credentials::VncAuth { .. } => "Authentication failure",
        Credentials::Password { .. } => "Authentication failure: invalid password or username",
    }
}

/// The server's bytes, with the true-colour flag of ServerInit written as 1: x11vnc sends 0xff,
/// and a flag is any non-zero value.
fn normalised(server: &[u8], rec: &Recorded) -> Vec<u8> {
    let mut expected = server[..rec.len].to_vec();
    if let Some(init) = &rec.init {
        let start = rec.len - 24 - init.name.as_bytes().len();
        expected[start + 4 + 3] = u8::from(expected[start + 4 + 3] != 0);
    }
    expected
}

fn check(server: &[u8], client: &[u8], ends: Result<Option<bool>, HandshakeError>) {
    let rec = recorded(server);
    for chunk in [client.len(), 1] {
        let (sent, result) = serve(&rec, client, chunk);
        assert_eq!(sent, normalised(server, &rec), "chunk {chunk}");
        assert_eq!(result, ends, "chunk {chunk}");
    }
}

#[test]
fn serves_3_8_with_none_as_tigervnc_does() {
    let (server, client) = fixture!("tigervnc-3.8-none-retro-update");
    // The recorder's handshake: version, security type, then ClientInit asking to share.
    check(server, &client[..14], Ok(Some(true)));
}

#[test]
fn serves_3_8_with_vnc_authentication_as_tigervnc_does() {
    let (server, client) = fixture!("tigervnc-3.8-vncauth");
    check(server, client, Ok(Some(true)));
}

#[test]
fn refuses_a_wrong_password_with_tigervncs_3_8_reason() {
    let (server, client) = fixture!("tigervnc-3.8-vncauth-wrong-password");
    check(
        server,
        client,
        Err(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure".into()),
        }),
    );
}

#[test]
fn serves_3_8_with_vnc_authentication_as_x11vnc_does() {
    let (server, client) = fixture!("x11vnc-3.8-vncauth-short-password");
    let rec = recorded(server);
    // The recorder used a password x11vnc accepted; this test only knows PASSWORD, so it
    // checks the bytes up to the challenge and that the response is offered for a decision.
    let mut handshake = ServerHandshake::new(rec.version, rec.security.clone(), rec.challenge);
    let mut sent = handshake.take_transmit();
    let step = handshake.receive(client).unwrap();
    sent.extend(handshake.take_transmit());
    assert_eq!(sent, server[..12 + 2 + CHALLENGE_LEN]);
    assert_eq!(
        step,
        Some(Step::Authenticate(Credentials::VncAuth {
            challenge: rec.challenge,
            response: client[13..13 + CHALLENGE_LEN].try_into().unwrap(),
        }))
    );
}

#[test]
fn serves_3_7_with_none_as_x11vnc_does() {
    let (server, client) = fixture!("x11vnc-3.7-none");
    check(server, client, Ok(Some(true)));
}

#[test]
fn refuses_a_wrong_password_under_3_7_without_a_reason() {
    let (server, client) = fixture!("x11vnc-3.7-vncauth-wrong-password");
    check(
        server,
        client,
        Err(HandshakeError::SecurityFailed { reason: None }),
    );
}

#[test]
fn serves_3_3_with_none_as_x11vnc_does() {
    let (server, client) = fixture!("x11vnc-3.3-none");
    check(server, client, Ok(Some(true)));
}

#[test]
fn serves_3_3_with_vnc_authentication_as_x11vnc_does() {
    let (server, client) = fixture!("x11vnc-3.3-vncauth");
    check(server, client, Ok(Some(true)));
}

fn version_answer(server: ProtocolVersion, client: &[u8; 12]) -> Vec<u8> {
    let mut handshake = ServerHandshake::new(
        server,
        vec![SecurityType::VncAuth, SecurityType::None],
        [7; CHALLENGE_LEN],
    );
    handshake.take_transmit();
    handshake.receive(client).unwrap();
    handshake.take_transmit()
}

#[test]
fn speaks_3_3_to_a_client_that_reports_3_5() {
    // rfbproto: 3.5 was wrongly reported by some clients and is taken as 3.3, where the server
    // picks the security type: its first, here VNC authentication with its challenge.
    let answer = version_answer(ProtocolVersion::V3_8, b"RFB 003.005\n");

    assert_eq!(answer, [&[0, 0, 0, 2][..], &[7; CHALLENGE_LEN]].concat());
}

#[test]
fn offers_its_security_types_in_order_under_3_7_and_later() {
    for client in [b"RFB 003.007\n", b"RFB 003.008\n", b"RFB 003.889\n"] {
        assert_eq!(version_answer(ProtocolVersion::V3_8, client), [2, 2, 1]);
    }
}

#[test]
fn speaks_no_higher_than_the_version_it_offered() {
    // A client asking for 3.8 from a 3.3 server still gets the server-chosen security type.
    let answer = version_answer(ProtocolVersion::V3_3, b"RFB 003.008\n");

    assert_eq!(answer[..4], [0, 0, 0, 2]);
}

#[test]
fn refuses_a_client_version_that_is_not_rfb_3() {
    let mut handshake =
        ServerHandshake::new(ProtocolVersion::V3_8, vec![SecurityType::None], [0; 16]);

    assert_eq!(
        handshake.receive(b"RFB 004.000\n"),
        Err(HandshakeError::UnsupportedClientVersion {
            client: ProtocolVersion { major: 4, minor: 0 }
        })
    );
    let mut handshake =
        ServerHandshake::new(ProtocolVersion::V3_8, vec![SecurityType::None], [0; 16]);
    assert_eq!(
        handshake.receive(b"HTTP/1.1 200"),
        Err(HandshakeError::MalformedVersion)
    );
}

#[test]
fn refuses_a_security_type_it_did_not_offer() {
    let mut handshake =
        ServerHandshake::new(ProtocolVersion::V3_8, vec![SecurityType::VncAuth], [0; 16]);

    let result = handshake.receive(b"RFB 003.008\n\x01");

    assert_eq!(
        result,
        Err(HandshakeError::UnexpectedSecurityType { value: 1 })
    );
}

/// A handshake offering None that waits for the host to confirm it, fed `client`.
fn confirming_none(version: ProtocolVersion, client: &[u8]) -> (ServerHandshake, Option<Step>) {
    let mut handshake = ServerHandshake::new(version, vec![SecurityType::None], [0; CHALLENGE_LEN])
        .confirming_none();
    handshake.take_transmit();
    let step = handshake.receive(client).unwrap();
    (handshake, step)
}

#[test]
fn waits_for_the_host_before_answering_security_type_none() {
    let (mut handshake, step) = confirming_none(ProtocolVersion::V3_8, b"RFB 003.008\n\x01\x01");

    assert_eq!(step, Some(Step::NoAuthentication));
    assert_eq!(
        handshake.take_transmit(),
        [1, 1],
        "the types only, no SecurityResult yet"
    );
    handshake.accept();
    assert_eq!(handshake.take_transmit(), [0, 0, 0, 0]);
    assert_eq!(
        handshake.receive(&[]),
        Ok(Some(Step::ClientInit { shared: true }))
    );
}

#[test]
fn refuses_security_type_none_under_3_8_with_a_reason() {
    let (mut handshake, _) = confirming_none(ProtocolVersion::V3_8, b"RFB 003.008\n\x01");
    handshake.take_transmit();

    handshake.reject("Target unreachable");

    assert_eq!(
        handshake.take_transmit(),
        [&[0, 0, 0, 1, 0, 0, 0, 18][..], b"Target unreachable"].concat()
    );
    assert_eq!(
        handshake.receive(&[]),
        Err(HandshakeError::SecurityFailed {
            reason: Some("Target unreachable".into())
        })
    );
}

#[test]
fn refuses_security_type_none_before_3_8_by_sending_nothing() {
    // There is no SecurityResult after None before 3.8, so a refusal is the connection closing.
    for (version, client) in [
        (ProtocolVersion::V3_7, &b"RFB 003.007\n\x01"[..]),
        (ProtocolVersion::V3_3, &b"RFB 003.003\n"[..]),
    ] {
        let (mut handshake, step) = confirming_none(version, client);
        assert_eq!(step, Some(Step::NoAuthentication), "{version:?}");
        handshake.take_transmit();

        handshake.reject("Target unreachable");

        assert_eq!(handshake.take_transmit(), [], "{version:?}");
        assert_eq!(
            handshake.receive(&[]),
            Err(HandshakeError::SecurityFailed { reason: None })
        );
    }
}

#[test]
fn accepts_security_type_none_before_3_8_by_going_on_to_client_init() {
    let (mut handshake, _) = confirming_none(ProtocolVersion::V3_7, b"RFB 003.007\n\x01\x00");
    handshake.take_transmit();

    handshake.accept();

    assert_eq!(handshake.take_transmit(), []);
    assert_eq!(
        handshake.receive(&[]),
        Ok(Some(Step::ClientInit { shared: false }))
    );
}

/// TigerVNC's side of a VeNCrypt login and the recorder's, before TLS and inside it.
macro_rules! tls_fixture {
    ($name:literal) => {{
        let (server, client) = fixture!($name);
        let (tls_server, tls_client) = fixture!($name, ".tls");
        [server, client, tls_server, tls_client]
    }};
}

/// The logins the recorded TigerVNC offered, in its order.
const X509: [SecurityType; 3] = [
    SecurityType::X509Plain,
    SecurityType::X509Vnc,
    SecurityType::X509None,
];

/// Checks that the server role sends what TigerVNC sent, before TLS and inside it.
fn check_over_tls(recording: [&[u8]; 4], ends: Result<Option<bool>, HandshakeError>) {
    let [server, client, tls_server, tls_client] = recording;
    // The recorder's ClientInit is answered with a ServerInit of 36 bytes, its name "justvnc-test".
    let init = tls_server.last_chunk::<36>().and_then(|init| {
        let none = b"RFB 003.008\n\x01\x01\0\0\0\0";
        let mut reader = ClientHandshake::new(false, None, Limits::default());
        reader.receive(&[none, &init[..]].concat()).ok().flatten()
    });
    // Where VNC authentication is chosen, its challenge comes first.
    let challenge = *tls_server.first_chunk().unwrap();
    for chunk in [client.len().max(tls_client.len()), 1] {
        let mut handshake = ServerHandshake::new(ProtocolVersion::V3_8, X509.to_vec(), challenge);

        let before = go_on(&mut handshake, None, client, chunk);
        assert_eq!(before, (server.to_vec(), Ok(None)), "chunk {chunk}");
        assert!(!handshake.is_encrypted());

        handshake.tls_started();
        let inside = go_on(&mut handshake, init.as_ref(), tls_client, chunk);
        assert_eq!(inside, (tls_server.to_vec(), ends.clone()), "chunk {chunk}");
        assert!(handshake.is_encrypted());
    }
}

#[test]
fn serves_x509none_as_tigervnc_does() {
    check_over_tls(
        tls_fixture!("tigervnc-3.8-vencrypt-x509none"),
        Ok(Some(true)),
    );
}

#[test]
fn serves_x509none_under_3_7_as_tigervnc_does() {
    // The SecurityResult that None has only from 3.8 on comes here too.
    check_over_tls(
        tls_fixture!("tigervnc-3.7-vencrypt-x509none"),
        Ok(Some(true)),
    );
}

#[test]
fn serves_x509vnc_as_tigervnc_does() {
    check_over_tls(
        tls_fixture!("tigervnc-3.8-vencrypt-x509vnc"),
        Ok(Some(true)),
    );
}

#[test]
fn serves_x509plain_as_tigervnc_does() {
    check_over_tls(
        tls_fixture!("tigervnc-3.8-vencrypt-x509plain"),
        Ok(Some(true)),
    );
}

#[test]
fn refuses_a_wrong_password_over_tls_with_tigervncs_reason() {
    check_over_tls(
        tls_fixture!("tigervnc-3.8-vencrypt-x509plain-wrong-password"),
        Err(HandshakeError::SecurityFailed {
            reason: Some("Authentication failure: invalid password or username".into()),
        }),
    );
}

/// A handshake offering `security`, fed `client`, and what it sent after its version.
fn fed(
    security: &[SecurityType],
    client: &[u8],
) -> (
    ServerHandshake,
    Vec<u8>,
    Result<Option<Step>, HandshakeError>,
) {
    let mut handshake = ServerHandshake::new(ProtocolVersion::V3_8, security.to_vec(), [7; 16]);
    handshake.take_transmit();
    let step = handshake.receive(client);
    let sent = handshake.take_transmit();
    (handshake, sent, step)
}

/// A 3.8 client that takes security type 19 and VeNCrypt 0.2, up to its subtype.
const VENCRYPT: &[u8] = b"RFB 003.008\n\x13\x00\x02";

fn choosing(subtype: u32) -> Vec<u8> {
    [VENCRYPT, &subtype.to_be_bytes()].concat()
}

/// A handshake offering `login` alone, once TLS is up.
fn inside_tls(login: SecurityType, subtype: u32) -> ServerHandshake {
    let (mut handshake, _, step) = fed(&[login], &choosing(subtype));
    assert_eq!(step, Ok(Some(Step::StartTls)));
    handshake.tls_started();
    handshake
}

#[test]
fn offers_the_logins_over_tls_together_where_the_first_of_them_stands() {
    let security = [
        SecurityType::X509Vnc,
        SecurityType::VncAuth,
        SecurityType::X509None,
    ];

    let (_, sent, step) = fed(&security, VENCRYPT);

    // Security types 19 and 2, VeNCrypt's version 0.2 and its acceptance, and subtypes 261 and 260.
    assert_eq!(
        sent,
        b"\x02\x13\x02\x00\x02\x00\x02\0\0\x01\x05\0\0\x01\x04"
    );
    assert_eq!(step, Ok(None));
}

#[test]
fn hands_the_user_name_and_the_password_of_x509plain_to_the_host() {
    let mut handshake = inside_tls(SecurityType::X509Plain, 262);

    let step = handshake.receive(b"\0\0\0\x05\0\0\0\x03J\xc3\xb6rgpw!");

    assert_eq!(
        step,
        Ok(Some(Step::Authenticate(Credentials::Password {
            username: Some("J\u{f6}rg".into()),
            password: Password::new("pw!"),
        })))
    );
}

#[test]
fn refuses_a_user_name_that_is_not_utf_8_without_asking_the_host() {
    let mut handshake = inside_tls(SecurityType::X509Plain, 262);

    let result = handshake.receive(b"\0\0\0\x01\0\0\0\x01\xffp");

    let reason = "The user name is not UTF-8";
    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some(reason.into())
        })
    );
    assert_eq!(
        handshake.take_transmit(),
        [b"\0\0\0\x01\0\0\0\x1a", reason.as_bytes()].concat()
    );
}

#[test]
fn refuses_longer_credentials_than_tigervnc_takes_before_they_arrive() {
    for (lengths, field) in [
        (b"\0\0\x04\x01\0\0\0\x01", "username-length"),
        (b"\0\0\x04\0\0\0\x04\x01", "password-length"),
    ] {
        let mut handshake = inside_tls(SecurityType::X509Plain, 262);

        assert_eq!(
            handshake.receive(lengths),
            Err(HandshakeError::LimitExceeded {
                field,
                length: 1025,
                max: 1024
            })
        );
    }
    let mut handshake = inside_tls(SecurityType::X509Plain, 262);
    assert_eq!(handshake.receive(b"\0\0\x04\0\0\0\x04\0"), Ok(None));
}

#[test]
fn refuses_a_vencrypt_version_other_than_0_2() {
    for version in [[0, 1], [0, 0], [0, 3], [1, 2]] {
        let client = [b"RFB 003.008\n\x13", &version[..]].concat();

        let (_, sent, result) = fed(&[SecurityType::X509None], &client);

        let [major, minor] = version;
        assert_eq!(
            result,
            Err(HandshakeError::UnsupportedVeNCryptVersion { major, minor })
        );
        // Security type 19, version 0.2, and TigerVNC's refusal of the client's.
        assert_eq!(sent, [1, 19, 0, 2, 0xff]);
    }
}

#[test]
fn refuses_a_vencrypt_subtype_it_did_not_offer() {
    // X509None, the anonymous TLSNone, and Plain without TLS.
    for subtype in [260, 257, 256] {
        let security = [SecurityType::X509Vnc, SecurityType::None];

        let (_, sent, result) = fed(&security, &choosing(subtype));

        assert_eq!(
            result,
            Err(HandshakeError::UnexpectedVeNCryptSubtype { value: subtype })
        );
        assert_eq!(sent.last(), Some(&0), "the subtype is refused");
    }
}

#[test]
fn refuses_what_a_client_sends_before_tls() {
    let early = [&choosing(260)[..], &[1]].concat();
    let (_, _, step) = fed(&[SecurityType::X509None], &early);
    assert_eq!(step, Ok(Some(Step::StartTls)));

    let (mut handshake, ..) = fed(&[SecurityType::X509None], &early);
    assert_eq!(handshake.receive(&[]), Err(HandshakeError::DataBeforeTls));
    handshake.tls_started();
    assert_eq!(handshake.take_transmit(), []);
    assert_eq!(handshake.receive(&[]), Err(HandshakeError::DataBeforeTls));

    let (mut handshake, ..) = fed(&[SecurityType::X509None], &choosing(260));
    assert_eq!(handshake.receive(&[]), Ok(None));
    assert_eq!(handshake.receive(&[1]), Err(HandshakeError::DataBeforeTls));

    let (mut handshake, ..) = fed(&[SecurityType::X509None], &early);
    handshake.tls_started();
    assert_eq!(handshake.receive(&[]), Err(HandshakeError::DataBeforeTls));
}

#[test]
fn waits_for_the_host_before_answering_x509none() {
    let mut handshake =
        ServerHandshake::new(ProtocolVersion::V3_7, vec![SecurityType::X509None], [0; 16])
            .confirming_none();
    assert_eq!(handshake.receive(&choosing(260)), Ok(Some(Step::StartTls)));
    handshake.take_transmit();

    handshake.tls_started();

    assert_eq!(handshake.receive(&[]), Ok(Some(Step::NoAuthentication)));
    assert_eq!(handshake.take_transmit(), []);
    handshake.reject("Target unreachable");
    // Under 3.7 a SecurityResult without a reason.
    assert_eq!(handshake.take_transmit(), [0, 0, 0, 1]);
}

#[test]
fn takes_the_first_login_that_3_3_has() {
    let security = [
        SecurityType::X509Plain,
        SecurityType::VncAuth,
        SecurityType::None,
    ];

    let (_, sent, step) = fed(&security, b"RFB 003.003\n");

    assert_eq!(step, Ok(None));
    assert_eq!(sent, [&[0, 0, 0, 2][..], &[7; CHALLENGE_LEN]].concat());
}

#[test]
fn refuses_a_3_3_client_where_every_login_is_encrypted() {
    let (mut handshake, sent, result) = fed(&X509, b"RFB 003.003\n");

    let refused = Err(HandshakeError::NoSecurityTypeForVersion {
        version: ProtocolVersion::V3_3,
    });
    assert_eq!(result, refused);
    let reason = b"RFB 3.3 has none of the logins this server offers";
    // Security type 0, and the reason after its length.
    assert_eq!(sent, [b"\0\0\0\0\0\0\0\x31", &reason[..]].concat());
    assert_eq!(handshake.receive(&[0; 16]), refused);
    assert_eq!(handshake.take_transmit(), []);
}

#[test]
fn says_whether_credentials_hold_a_password() {
    let challenge = [7; CHALLENGE_LEN];
    let vnc_auth = Credentials::VncAuth {
        challenge,
        response: justvnc_proto::vnc_auth::response(b"justvnc-secret", &challenge),
    };
    let password = Credentials::Password {
        username: None,
        password: Password::new("justvnc-secret"),
    };

    assert!(vnc_auth.matches_password(b"justvnc-secret"));
    assert!(vnc_auth.matches_password(b"justvnc-"), "only 8 bytes count");
    assert!(!vnc_auth.matches_password(b"justvnc_"));
    assert!(password.matches_password(b"justvnc-secret"));
    for wrong in [&b"justvnc-"[..], b"justvnc-secret2", b"justvnc-secreT", b""] {
        assert!(!password.matches_password(wrong), "{wrong:?}");
    }
}

#[test]
fn shows_no_password_in_its_debug_output() {
    let mut handshake = inside_tls(SecurityType::X509Plain, 262);
    // "Secr" and the first bytes of a password that is still on its way.
    let step = handshake.receive(b"\0\0\0\0\0\0\0\x0aSecr").unwrap();
    assert_eq!(step, None);
    let waiting = format!("{handshake:?}");

    let step = handshake.receive(b"et-one").unwrap();

    for shown in [waiting, format!("{handshake:?} {step:?}")] {
        assert!(!shown.contains("83, 101, 99, 114"), "{shown}");
        assert!(!shown.contains("Secr"), "{shown}");
    }
}
