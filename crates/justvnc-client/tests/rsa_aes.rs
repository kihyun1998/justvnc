//! RSA-AES (security types 5, 129, 6 and 130) in the client role, against a scripted server.
#![cfg(feature = "rsa-aes")]

mod common;

use common::rsa_aes::{
    ASKS_PASSWORD, ASKS_USERNAME_AND_PASSWORD, CLIENT_KEY_LEN, CLIENT_RANDOM, FixedRng,
    ScriptedServer, client_key, encrypts_session, key_message,
};
use common::{
    INPUT, VERSION_3_8, config, drain_events, drain_transmit, give_input, receive,
    requiring_encryption, server_init, without_set_encodings,
};
use justvnc_client::{
    ClientConfig, ClientSession, Error, Event, HandshakeError, Host, MessageError, Rect, ServerKey,
};

const BOTH: Host = Host {
    tls: true,
    server_keys: true,
};
const SERVER_KEYS: Host = Host {
    tls: false,
    server_keys: true,
};

const TYPES: [u8; 4] = [129, 5, 130, 6];

/// Messages of a login with the password `justvnc-secret`, encrypted by pycryptodome
/// (`interop/rsa_aes_answers.py`).
struct Answers {
    asks_password: &'static str,
    security_result: &'static str,
    server_init: &'static str,
    credentials: &'static str,
    client_init: &'static str,
}

const AES_128: Answers = Answers {
    asks_password: "00013e7df2151970582d137376d5d16c47e167",
    security_result: "0004e5f00a8dcf538dafa15b3056dfe621fe69f3d0b0",
    server_init: concat!(
        "002448a6fce5f362fc1d06494f9f8548aca32f5fe59ca4ceb0cdd8883f9fcb8a99859d48",
        "7028e13dcc735860502231d847d76756fe4c"
    ),
    credentials: "0010c53b77381b99e30c283dcda4d9f0b9f314133652c00acf0cf9f274643b1a4c2e",
    client_init: "00015dc2407d5c639e142e347a8e418a99c9f5",
};

const AES_256: Answers = Answers {
    asks_password: "0001f478eb609c688f91c7efd9a7d329080742",
    security_result: "0004abaeedda54bd2030149b156c89572479139d97ac",
    server_init: concat!(
        "00244ea130fff71758dda9e4521b42e36d28b94feb0ba8cbbd6093a5fa95c3f574c39993",
        "b9bde72cf59517fb54ea9b0b921ee35152e4"
    ),
    credentials: "00106cfd9d068cd7cd694785570b27fd2d97378f4c97368dd1222622dfced9d5c458",
    client_init: "00016d240e90f414029c28cbb16af429b2b73e",
};

fn bytes(hex: &str) -> Vec<u8> {
    let (digits, _) = hex.as_bytes().as_chunks::<2>();
    digits
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn with_password() -> ClientConfig {
    config(None, Some("justvnc-secret"))
}

fn offering(security_types: &[u8]) -> Vec<u8> {
    let count = u8::try_from(security_types.len()).unwrap();
    [VERSION_3_8, &[count], security_types].concat()
}

/// A session that waits for the answer about the key of a server that offers `security_type` alone.
fn asked(config: ClientConfig, security_type: u8) -> (ClientSession, ScriptedServer) {
    let server = ScriptedServer::new(security_type);
    let mut session = ClientSession::with_host(config, SERVER_KEYS);
    receive(&mut session, &offering(&[security_type])).unwrap();
    receive(&mut session, &server.key()).unwrap();
    let sent = drain_transmit(&mut session);
    assert_eq!(sent, [VERSION_3_8, &[security_type]].concat());
    let events = drain_events(&mut session);
    assert!(matches!(events[..], [Event::ServerKey(_)]), "{events:?}");
    (session, server)
}

/// The host's answer: it accepts the key, with fixed numbers in place of random ones.
fn accept(session: &mut ClientSession) {
    session.accept_server_key_with(client_key(), &mut FixedRng::starting_with(&CLIENT_RANDOM));
}

/// [`asked`], and then the login up to the server's question for credentials.
fn exchanged(config: ClientConfig, security_type: u8) -> (ClientSession, ScriptedServer) {
    let (mut session, mut server) = asked(config, security_type);
    accept(&mut session);
    let (_, random, hash) = server.exchange(&drain_transmit(&mut session));
    receive(&mut session, &random).unwrap();
    receive(&mut session, &hash).unwrap();
    assert_eq!(
        server.open(&drain_transmit(&mut session)),
        [server.client_hash().to_vec()]
    );
    (session, server)
}

/// [`exchanged`], and then the login up to ServerInit.
fn connected(security_type: u8) -> (ClientSession, ScriptedServer) {
    let (mut session, mut server) = exchanged(with_password(), security_type);
    receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
    for message in [&[0; 4], server_init()] {
        receive(&mut session, &server.after_login(message)).unwrap();
    }
    let events = drain_events(&mut session);
    assert!(matches!(events[..], [Event::Connected(_)]), "{events:?}");
    let mut sent = drain_transmit(&mut session);
    if !encrypts_session(security_type) {
        sent.truncate(2 + 16 + 16);
    }
    server.open(&sent);
    (session, server)
}

#[test]
fn logs_in_with_each_type_as_another_implementation_encrypts_it() {
    for security_type in TYPES {
        let answers = if security_type >= 128 {
            AES_256
        } else {
            AES_128
        };
        let encrypted = encrypts_session(security_type);
        let config = if encrypted {
            requiring_encryption(with_password())
        } else {
            with_password()
        };
        let (mut session, mut server) = asked(config, security_type);

        accept(&mut session);

        let (random, server_random, hash) = server.exchange(&drain_transmit(&mut session));
        assert_eq!(random, CLIENT_RANDOM[..random.len()]);
        assert_eq!(random.len(), if security_type >= 128 { 32 } else { 16 });

        receive(&mut session, &server_random).unwrap();
        receive(&mut session, &hash).unwrap();

        assert_eq!(
            server.open(&drain_transmit(&mut session)),
            [server.client_hash().to_vec()]
        );

        receive(&mut session, &bytes(answers.asks_password)).unwrap();

        assert_eq!(drain_transmit(&mut session), bytes(answers.credentials));

        if encrypted {
            receive(&mut session, &bytes(answers.security_result)).unwrap();
            assert_eq!(drain_transmit(&mut session), bytes(answers.client_init));
            receive(&mut session, &bytes(answers.server_init)).unwrap();
        } else {
            receive(&mut session, &[0; 4]).unwrap();
            assert_eq!(drain_transmit(&mut session), [1]);
            receive(&mut session, server_init()).unwrap();
        }

        let events = drain_events(&mut session);
        let [Event::Connected(desktop)] = &events[..] else {
            panic!("expected only Connected, got {events:?}");
        };
        assert_eq!((desktop.width, desktop.height), (48, 24));
        assert_eq!(session.is_encrypted(), encrypted);
    }
}

#[test]
fn carries_the_messages_after_the_login_encrypted_or_not() {
    let area = Rect {
        x: 0,
        y: 0,
        width: 48,
        height: 24,
    };
    let request = [3, 0, 0, 0, 0, 0, 0, 48, 0, 24];
    for security_type in TYPES {
        let (mut session, mut server) = connected(security_type);

        session.request_update(false, area);
        let sent = drain_transmit(&mut session);
        if encrypts_session(security_type) {
            assert_ne!(sent, request);
            assert_eq!(server.open(&sent), [request.to_vec()]);
        } else {
            assert_eq!(sent, request);
        }
        receive(&mut session, &server.after_login(&[2])).unwrap();

        assert_eq!(drain_events(&mut session), [Event::Bell]);
    }
}

#[test]
fn makes_its_own_key_and_random_number() {
    let numbers = [(), ()].map(|()| {
        let (mut session, mut server) = asked(with_password(), 129);
        session.accept_server_key();
        let sent = drain_transmit(&mut session);
        let (client_random, random, hash) = server.exchange(&sent);
        receive(&mut session, &random).unwrap();
        receive(&mut session, &hash).unwrap();
        receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
        let credentials = server.open(&drain_transmit(&mut session)).pop().unwrap();
        assert_eq!(credentials, b"\0\x0ejustvnc-secret");
        (sent[..CLIENT_KEY_LEN].to_vec(), client_random)
    });

    assert_ne!(numbers[0].0, numbers[1].0);
    assert_ne!(numbers[0].1, numbers[1].1);
}

#[test]
fn prefers_an_encrypted_session_whatever_the_servers_order() {
    let cases: [(&[u8], Host, u8); 12] = [
        (&[1, 2, 6, 130, 19, 5, 129], BOTH, 129),
        (&[1, 2, 6, 130, 19, 5], BOTH, 5),
        (&[1, 2, 6, 130, 19], BOTH, 19),
        (&[1, 2, 6, 130], BOTH, 130),
        (&[1, 2, 6], BOTH, 6),
        (&[1, 2], BOTH, 1),
        (&[2, 1], BOTH, 2),
        (&[1, 2, 6, 130, 19], SERVER_KEYS, 130),
        (
            &[129, 5, 130, 6, 19, 2],
            Host {
                tls: true,
                server_keys: false,
            },
            19,
        ),
        (&[129, 5, 130, 6, 19, 2], Host::default(), 2),
        // RSA-AES in two steps is not known.
        (&[133, 13, 2], BOTH, 2),
        (&[133, 13, 5, 2], BOTH, 5),
    ];
    for (offered, host, chosen) in cases {
        let mut session = ClientSession::with_host(with_password(), host);

        receive(&mut session, &offering(offered)).unwrap();

        let sent = drain_transmit(&mut session);
        assert_eq!(
            sent,
            [VERSION_3_8, &[chosen]].concat(),
            "{offered:?} {host:?}"
        );
    }
}

#[test]
fn takes_none_before_a_login_that_protects_only_a_password_nobody_set() {
    let cases: [(&[u8], Host, u8); 9] = [
        (&[130, 1], SERVER_KEYS, 1),
        (&[6, 1], SERVER_KEYS, 1),
        (&[2, 130, 6, 1], SERVER_KEYS, 1),
        // Without None there is no other way in.
        (&[130], SERVER_KEYS, 130),
        (&[2, 6], SERVER_KEYS, 6),
        // These encrypt the session as well.
        (&[1, 130, 129], SERVER_KEYS, 129),
        (&[1, 6, 5], SERVER_KEYS, 5),
        (&[1, 130, 19], BOTH, 19),
        (&[1, 130, 5, 19], BOTH, 5),
    ];
    for (offered, host, chosen) in cases {
        let mut session = ClientSession::with_host(config(Some("me"), None), host);

        receive(&mut session, &offering(offered)).unwrap();

        let sent = drain_transmit(&mut session);
        assert_eq!(sent, [VERSION_3_8, &[chosen]].concat(), "{offered:?}");
    }
}

#[test]
fn refuses_a_login_that_leaves_the_session_unencrypted_where_encryption_is_required() {
    for (offered, host) in [
        (&[6, 130, 2, 1][..], BOTH),
        (&[130], SERVER_KEYS),
        (&[6], SERVER_KEYS),
        (&[129, 5, 2], Host::default()),
    ] {
        let config = requiring_encryption(with_password());
        let mut session = ClientSession::with_host(config, host);

        let result = receive(&mut session, &offering(offered));

        assert_eq!(
            result,
            Err(HandshakeError::EncryptionUnavailable {
                offered: offered.iter().map(|&t| u32::from(t)).collect()
            })
        );
        assert_eq!(drain_transmit(&mut session), VERSION_3_8);
    }
}

#[test]
fn shows_the_servers_key_with_its_fingerprints() {
    // The key and both fingerprints are from `interop/rsa_aes_answers.py`.
    let modulus: Vec<u8> = std::iter::once(0xc1).chain(1..128).collect();
    let key = key_message(1024, &modulus, &[1, 0, 1]);
    let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
    receive(&mut session, &offering(&[5])).unwrap();

    receive(&mut session, &key).unwrap();

    assert_eq!(
        drain_events(&mut session),
        [Event::ServerKey(ServerKey {
            encoded: key,
            fingerprint: "9e-e4-a0-52-94-0b-b1-cb".into(),
            sha256: bytes("03c1764fdcce49999dcbb120d01f9c2c6d371a670a26e222dc6afb02bbcecc93")
                .try_into()
                .unwrap(),
        })]
    );
}

#[test]
fn sends_nothing_until_the_host_accepts_the_key() {
    let (mut session, _) = asked(with_password(), 129);

    assert_eq!(session.receive(&[]), Ok(()));

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(drain_events(&mut session), []);
    assert!(!session.is_encrypted());
}

#[test]
fn refuses_bytes_that_arrive_before_the_answer_about_the_key() {
    let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
    let server = ScriptedServer::new(5);
    let greeting = [offering(&[5]), server.key(), vec![1]].concat();

    let result = receive(&mut session, &greeting);

    assert_eq!(result, Err(HandshakeError::DataBeforeClientKey));
    drain_transmit(&mut session);
    accept(&mut session);
    assert_eq!(drain_transmit(&mut session), []);
}

#[test]
fn ignores_an_answer_about_a_key_nobody_asked_about() {
    let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
    session.accept_server_key();
    receive(&mut session, &offering(&[5])).unwrap();
    session.accept_server_key();
    accept(&mut session);

    assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x05");
    receive(&mut session, &ScriptedServer::new(5).key()).unwrap();
    assert!(matches!(
        drain_events(&mut session)[..],
        [Event::ServerKey(_)]
    ));
}

#[test]
fn takes_a_server_key_of_1024_to_8192_bits() {
    let odd = |bits: u32| {
        let mut modulus = vec![0xff; bits.div_ceil(8) as usize];
        modulus[0] >>= (8 - bits % 8) % 8;
        modulus
    };
    for bits in [1024, 1025, 2048, 8191, 8192] {
        let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
        receive(&mut session, &offering(&[5])).unwrap();

        receive(&mut session, &key_message(bits, &odd(bits), &[1, 0, 1])).unwrap();

        let events = drain_events(&mut session);
        assert!(matches!(events[..], [Event::ServerKey(_)]), "{bits}");
    }
    for bits in [0, 1, 1023, 8193, u32::MAX] {
        let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
        receive(&mut session, &offering(&[5])).unwrap();

        // Refused by the size alone, before the key.
        let result = receive(&mut session, &bits.to_be_bytes());

        assert_eq!(
            result,
            Err(HandshakeError::UnsupportedServerKeySize { bits })
        );
    }
}

#[test]
fn refuses_a_server_key_it_cannot_encrypt_to() {
    let modulus = [0xff; 128];
    let mut even = modulus;
    even[127] = 0xfe;
    let mut short = modulus;
    short[0] = 0;
    for (modulus, exponent) in [
        (even, &[1, 0, 1][..]),
        (short, &[1, 0, 1]),
        ([0; 128], &[1, 0, 1]),
        (modulus, &[]),
        (modulus, &[1]),
        (modulus, &[1, 0, 0]),
        (modulus, &modulus),
    ] {
        let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
        receive(&mut session, &offering(&[5])).unwrap();

        let result = receive(&mut session, &key_message(1024, &modulus, exponent));

        assert_eq!(
            result,
            Err(HandshakeError::InvalidServerKey),
            "{exponent:?}"
        );
        assert_eq!(
            session.poll_event(),
            Err(Error::Handshake(HandshakeError::InvalidServerKey))
        );
    }
}

#[test]
fn refuses_a_server_key_shorter_than_it_says() {
    let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
    receive(&mut session, &offering(&[5])).unwrap();

    // 2040 bits, which would do if it said so.
    let result = receive(&mut session, &key_message(2048, &[0xff; 255], &[1, 0, 1]));

    assert_eq!(result, Err(HandshakeError::InvalidServerKey));
}

#[test]
fn sends_the_credentials_the_server_asks_for() {
    let long = "x".repeat(255);
    for (asks, username, password, expected) in [
        (ASKS_PASSWORD, None, "pw", "\0\x02pw".to_owned()),
        (ASKS_PASSWORD, Some("me"), "pw", "\0\x02pw".to_owned()),
        (
            ASKS_USERNAME_AND_PASSWORD,
            Some("me"),
            "pw",
            "\x02me\x02pw".to_owned(),
        ),
        (
            ASKS_USERNAME_AND_PASSWORD,
            Some("é"),
            "",
            "\x02é\0".to_owned(),
        ),
    ] {
        let (mut session, mut server) = exchanged(config(username, Some(password)), 5);

        receive(&mut session, &server.seal(&[asks])).unwrap();

        let sent = server.open(&drain_transmit(&mut session));
        assert_eq!(sent, [expected.into_bytes()]);
    }
    let (mut session, mut server) = exchanged(config(Some(&long), Some(&long)), 5);

    receive(&mut session, &server.seal(&[ASKS_USERNAME_AND_PASSWORD])).unwrap();

    let sent = server.open(&drain_transmit(&mut session));
    let field = [&[255], long.as_bytes()].concat();
    assert_eq!(sent, [[field.clone(), field].concat()]);
}

#[test]
fn sends_no_credential_where_one_is_missing_or_too_long() {
    let long = "x".repeat(256);
    let required = |username, password| HandshakeError::CredentialsRequired { username, password };
    let too_long = |username, password| HandshakeError::CredentialsTooLong { username, password };
    for (asks, username, password, expected) in [
        (
            ASKS_PASSWORD,
            Some("me"),
            None,
            HandshakeError::PasswordRequired,
        ),
        (ASKS_PASSWORD, None, Some(&*long), too_long(false, true)),
        (
            ASKS_USERNAME_AND_PASSWORD,
            None,
            Some("pw"),
            required(true, false),
        ),
        (
            ASKS_USERNAME_AND_PASSWORD,
            Some("me"),
            None,
            required(false, true),
        ),
        (ASKS_USERNAME_AND_PASSWORD, None, None, required(true, true)),
        (
            ASKS_USERNAME_AND_PASSWORD,
            Some(&*long),
            Some("pw"),
            too_long(true, false),
        ),
        (
            ASKS_USERNAME_AND_PASSWORD,
            Some(&*long),
            Some(&*long),
            too_long(true, true),
        ),
        (
            0,
            Some("me"),
            Some("pw"),
            HandshakeError::UnexpectedCredentialsAsked { value: 0 },
        ),
        (
            3,
            Some("me"),
            Some("pw"),
            HandshakeError::UnexpectedCredentialsAsked { value: 3 },
        ),
    ] {
        let (mut session, mut server) = exchanged(config(username, password), 129);

        let result = receive(&mut session, &server.seal(&[asks]));

        assert_eq!(result, Err(expected));
        assert_eq!(drain_transmit(&mut session), []);
        assert!(!session.is_encrypted());
    }
}

#[test]
fn a_server_that_saw_other_keys_gets_no_credential() {
    for security_type in TYPES {
        let (mut session, mut server) = asked(with_password(), security_type);
        accept(&mut session);
        let (_, random, hash) = server.exchange(&drain_transmit(&mut session));
        // A hash of something else, encrypted as the server encrypts its first message.
        let mut other = ScriptedServer::new(security_type);
        let (mut twin, _) = asked(with_password(), security_type);
        accept(&mut twin);
        other.exchange_without_hash(&drain_transmit(&mut twin));
        let other_hash = other.seal(&vec![0; hash.len() - 18]);
        receive(&mut session, &random).unwrap();
        drain_transmit(&mut session);

        let result = receive(&mut session, &other_hash);

        assert_eq!(result, Err(HandshakeError::ServerHashMismatch));
        assert_eq!(drain_transmit(&mut session), []);
    }
}

/// Every message from the server's random number on, for a login with 129.
fn server_messages() -> Vec<Vec<u8>> {
    let (mut session, mut server) = asked(with_password(), 129);
    accept(&mut session);
    let (_, random, hash) = server.exchange(&drain_transmit(&mut session));
    let mut messages = vec![random, hash];
    for content in [&[ASKS_PASSWORD][..], &[0; 4], server_init(), &[2]] {
        messages.push(server.seal(content));
    }
    messages
}

#[test]
fn a_changed_byte_in_any_message_ends_the_session() {
    let messages = server_messages();
    for (index, message) in messages.iter().enumerate() {
        // Both bytes of the length, the first byte of the content and the last of the code.
        for at in [0, 1, 2, message.len() - 1] {
            let (mut session, _) = asked(with_password(), 129);
            accept(&mut session);
            drain_transmit(&mut session);
            let mut stream = messages.clone();
            stream[index][at] ^= 1;
            // What a length that grew waits for.
            stream.push(vec![0; 512]);

            let result = session.receive(&stream.concat());

            let expected = if index < 5 {
                Error::Handshake(HandshakeError::AlteredMessage)
            } else {
                Error::Message(MessageError::AlteredMessage)
            };
            assert_eq!(result, Err(expected.clone()), "message {index}, byte {at}");
            assert_eq!(session.receive(&[]), Err(expected.clone()));
            if index == 5 {
                assert!(matches!(
                    session.poll_event(),
                    Ok(Some(Event::Connected(_)))
                ));
            }
            assert_eq!(session.poll_event(), Err(expected));
        }
    }
}

#[test]
fn a_length_that_grew_during_the_login_is_refused_without_waiting_for_more() {
    let messages = server_messages();
    for index in [1, 2] {
        let (mut session, _) = asked(with_password(), 129);
        accept(&mut session);
        let mut stream = messages[..=index].to_vec();
        stream[index][1] += 1;

        let result = receive(&mut session, &stream.concat());

        assert_eq!(result, Err(HandshakeError::AlteredMessage));
    }
}

#[test]
fn a_repeated_message_is_refused() {
    let (mut session, mut server) = connected(129);
    let bell = server.seal(&[2]);
    receive(&mut session, &bell).unwrap();

    let result = session.receive(&bell);

    assert_eq!(result, Err(Error::Message(MessageError::AlteredMessage)));
}

#[test]
fn gives_the_same_result_wherever_the_input_is_split() {
    let before = [offering(&[129]), ScriptedServer::new(129).key()].concat();
    let after = server_messages().concat();
    let run = |size: usize| {
        let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
        for part in before.chunks(size) {
            receive(&mut session, part).unwrap();
        }
        let mut events = drain_events(&mut session);
        accept(&mut session);
        let mut sent = drain_transmit(&mut session);
        for part in after.chunks(size) {
            receive(&mut session, part).unwrap();
            sent.extend(drain_transmit(&mut session));
        }
        events.extend(drain_events(&mut session));
        (events, sent)
    };

    let at_once = run(usize::MAX);

    assert!(
        matches!(
            at_once.0[..],
            [Event::ServerKey(_), Event::Connected(_), Event::Bell]
        ),
        "{:?}",
        at_once.0
    );
    // One byte at a time stops at every point there is.
    for size in [1, 2, 3, 7, 19, 64] {
        assert_eq!(run(size), at_once, "{size}");
    }
}

#[test]
fn an_rfb_message_may_cross_encrypted_ones_and_share_one() {
    let (mut session, mut server) = exchanged(with_password(), 5);
    receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
    // SecurityResult with half of ServerInit, the rest with a bell, and an empty message.
    let (first, second) = server_init().split_at(17);
    receive(&mut session, &server.seal(&[&[0; 4], first].concat())).unwrap();
    assert_eq!(drain_events(&mut session), []);
    receive(&mut session, &server.seal(&[second, &[2]].concat())).unwrap();
    receive(&mut session, &server.seal(&[])).unwrap();
    // ServerCutText "hi", cut in its header, then two bells in one message.
    receive(&mut session, &server.seal(&[3, 0, 0])).unwrap();
    receive(&mut session, &server.seal(b"\0\0\0\0\x02hi\x02\x02")).unwrap();

    let events = drain_events(&mut session);

    assert!(matches!(events[0], Event::Connected(_)), "{events:?}");
    assert_eq!(
        events[1..],
        [
            Event::Bell,
            Event::CutText("hi".into()),
            Event::Bell,
            Event::Bell
        ]
    );
}

#[test]
fn takes_the_largest_message_a_server_can_send() {
    let (mut session, mut server) = connected(129);

    receive(&mut session, &server.seal(&[2; 65535])).unwrap();

    assert_eq!(drain_events(&mut session).len(), 65535);
}

#[test]
fn cuts_what_it_sends_into_messages_of_at_most_2048_bytes() {
    let (mut session, mut server) = connected(129);
    let text = "a".repeat(5_000);

    session.send_cut_text(&text).unwrap();

    let messages = server.open(&drain_transmit(&mut session));
    let lengths: Vec<usize> = messages.iter().map(Vec::len).collect();
    assert_eq!(lengths, [2048, 2048, 912]);
    let header = [&[6, 0, 0, 0][..], &5_000u32.to_be_bytes()].concat();
    assert_eq!(messages.concat(), [&header, text.as_bytes()].concat());
}

#[test]
fn reports_why_the_server_refused_the_credentials() {
    for security_type in TYPES {
        let (mut session, mut server) = exchanged(with_password(), security_type);
        receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
        let refusal = b"\0\0\0\x01\0\0\0\x02no";

        let result = receive(&mut session, &server.after_login(refusal));

        assert_eq!(
            result,
            Err(HandshakeError::SecurityFailed {
                reason: Some("no".into())
            })
        );
    }
}

#[test]
fn reads_a_security_result_under_3_7_too() {
    let mut server = ScriptedServer::new(5);
    let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
    receive(&mut session, b"RFB 003.007\n\x01\x05").unwrap();
    receive(&mut session, &server.key()).unwrap();
    drain_transmit(&mut session);
    accept(&mut session);
    let (_, random, hash) = server.exchange(&drain_transmit(&mut session));
    receive(&mut session, &[random, hash].concat()).unwrap();
    receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();

    let result = receive(&mut session, &server.seal(&[0, 0, 0, 1]));

    assert_eq!(result, Err(HandshakeError::SecurityFailed { reason: None }));
}

#[test]
fn asks_for_the_same_things_as_an_unencrypted_session() {
    let (mut session, mut server) = exchanged(with_password(), 129);
    receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
    server.open(&drain_transmit(&mut session));
    receive(
        &mut session,
        &server.seal(&[&[0; 4], server_init()].concat()),
    )
    .unwrap();

    let sent = server.open(&drain_transmit(&mut session)).concat();

    // ClientInit, and then nothing but SetEncodings.
    assert_eq!(without_set_encodings(&sent, 1), [1]);
}

#[test]
fn holds_what_the_host_gives_it_during_the_login_until_connected() {
    for given_at in 0..5 {
        let mut server = ScriptedServer::new(129);
        let mut session = ClientSession::with_host(with_password(), SERVER_KEYS);
        let give = |point: usize, session: &mut ClientSession| {
            if point == given_at {
                give_input(session);
            }
        };

        give(0, &mut session);
        receive(&mut session, &offering(&[129])).unwrap();
        receive(&mut session, &server.key()).unwrap();
        let chosen = [VERSION_3_8, &[129]].concat();
        assert_eq!(drain_transmit(&mut session), chosen);
        give(1, &mut session);
        accept(&mut session);
        let (_, random, hash) = server.exchange(&drain_transmit(&mut session));
        give(2, &mut session);
        receive(&mut session, &[random, hash].concat()).unwrap();
        let sent = server.open(&drain_transmit(&mut session));
        assert_eq!(sent, [server.client_hash().to_vec()]);
        give(3, &mut session);
        receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();
        let sent = server.open(&drain_transmit(&mut session));
        assert_eq!(sent, [b"\0\x0ejustvnc-secret"]);
        give(4, &mut session);
        receive(&mut session, &server.seal(&[0; 4])).unwrap();
        assert_eq!(server.open(&drain_transmit(&mut session)), [[1]]);
        receive(&mut session, &server.seal(server_init())).unwrap();

        let events = drain_events(&mut session);
        assert!(matches!(events.last(), Some(Event::Connected(_))));
        let sent = server.open(&drain_transmit(&mut session)).concat();
        assert_eq!(without_set_encodings(&sent, 0), INPUT, "{given_at}");
    }
}

#[test]
fn keeps_secrets_out_of_debug_output() {
    let (mut session, mut server) = exchanged(with_password(), 129);
    let during = format!("{session:?}");
    receive(&mut session, &server.seal(&[ASKS_PASSWORD])).unwrap();

    let debug = format!("{during}{session:?}{:?}", client_key());

    assert!(!debug.contains("justvnc-secret"), "{debug}");
    // "just" and the random number's start, as a derived Debug prints bytes.
    assert!(!debug.contains("106, 117, 115, 116"), "{debug}");
    assert!(!debug.contains("1, 2, 3, 4"), "{debug}");
}
