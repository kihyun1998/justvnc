//! RSA-AES (security types 5, 129, 6 and 130) in the server role, against the client role's handshake
//! and against messages another implementation encrypted. The keys are made when a test runs.
#![cfg(feature = "rsa-aes")]

#[path = "../../justvnc-client/tests/common/rsa_aes/answers.rs"]
mod answers;
#[path = "../../justvnc-client/tests/common/rsa_aes/crypto.rs"]
#[allow(dead_code)]
mod crypto;

use std::cell::RefCell;
use std::sync::LazyLock;

use answers::{AES_128, AES_256, Answers, CLIENT_RANDOM, SERVER_RANDOM};
use crypto::{CLIENT_KEY_LEN, FixedRng, encrypts_session, random_len};
use justvnc_proto::client::rand_core::Rng;
use justvnc_proto::client::{ClientHandshake, ClientKey};
use justvnc_proto::server::{Credentials, SecurityType, ServerHandshake, Step};
use justvnc_proto::{
    HandshakeError, InvalidRsaKey, Limits, Password, ProtocolVersion, RsaAes, RsaKey, ServerInit,
};
use rsa::PrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

const TYPES: [(SecurityType, u8); 4] = [
    (SecurityType::RsaAes128, 5),
    (SecurityType::RsaAes256, 129),
    (SecurityType::RsaAes128LoginOnly, 6),
    (SecurityType::RsaAes256LoginOnly, 130),
];

static PRIVATE_KEY: LazyLock<PrivateKey> = LazyLock::new(|| private_key(b"server", 2048));
static SERVER_KEY: LazyLock<RsaKey> = LazyLock::new(|| {
    let der = PRIVATE_KEY.to_pkcs8_der().unwrap();
    RsaKey::from_der(der.as_bytes()).unwrap()
});
static CLIENT_KEY: LazyLock<ClientKey> =
    LazyLock::new(|| ClientKey::generate(&mut FixedRng::starting_with(b"client")));

fn private_key(seed: &[u8], bits: usize) -> PrivateKey {
    PrivateKey::new(&mut FixedRng::starting_with(seed), bits).unwrap()
}

thread_local! {
    static RNG: RefCell<FixedRng> = RefCell::new(FixedRng::starting_with(&[]));
}

fn random(bytes: &mut [u8]) {
    RNG.with_borrow_mut(|rng| rng.fill_bytes(bytes));
}

fn bytes(hex: &str) -> Vec<u8> {
    let (digits, _) = hex.as_bytes().as_chunks::<2>();
    digits
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A server that offers `login` alone, whose random number is `SERVER_RANDOM`.
fn server(login: SecurityType, asks_username: bool) -> ServerHandshake {
    let number = login_number(login);
    RNG.set(FixedRng::starting_with(
        &SERVER_RANDOM[..random_len(number)],
    ));
    let rsa_aes = Some(RsaAes {
        key: SERVER_KEY.clone(),
        asks_username,
    });
    ServerHandshake::with_rsa_aes(ProtocolVersion::V3_8, vec![login], [0; 16], rsa_aes, random)
}

fn login_number(login: SecurityType) -> u8 {
    TYPES.iter().find(|(t, _)| *t == login).unwrap().1
}

fn client(username: Option<&str>, password: &str) -> ClientHandshake {
    let handshake = ClientHandshake::new(true, Some(Password::new(password)), Limits::default())
        .with_server_keys();
    match username {
        Some(username) => handshake.with_username(username),
        None => handshake,
    }
}

/// The client's answer to the server's key: it accepts it.
fn accept_key(client: &mut ClientHandshake) {
    let rng = &mut FixedRng::starting_with(&CLIENT_RANDOM);
    client.accept_server_key(CLIENT_KEY.clone(), rng);
}

/// The desktop in the answers: 48x24, named "justvnc-test".
fn desktop() -> ServerInit {
    let recording = include_bytes!(
        "../../justvnc-client/tests/fixtures/tigervnc-3.8-none-retro-update.server.bin"
    );
    let mut reader = ClientHandshake::new(false, None, Limits::default());
    reader.receive(&recording[..54]).unwrap().unwrap()
}

/// Both sides joined back to back, and what each sent.
struct Pair {
    server: ServerHandshake,
    client: ClientHandshake,
    /// How many bytes at a time the server is fed.
    chunk: usize,
    from_server: Vec<u8>,
    from_client: Vec<u8>,
    credentials: Vec<Credentials>,
    desktop: Option<ServerInit>,
    server_error: Option<HandshakeError>,
    client_error: Option<HandshakeError>,
}

impl Pair {
    fn new(server: ServerHandshake, client: ClientHandshake) -> Self {
        Self {
            server,
            client,
            chunk: usize::MAX,
            from_server: Vec::new(),
            from_client: Vec::new(),
            credentials: Vec::new(),
            desktop: None,
            server_error: None,
            client_error: None,
        }
    }

    /// Moves bytes both ways until neither side has anything to send. The host takes the password
    /// "justvnc-secret".
    fn run(mut self) -> Self {
        loop {
            let to_client = self.server.take_transmit();
            self.from_server.extend(&to_client);
            if self.client_error.is_none() {
                match self.client.receive(&to_client) {
                    Ok(desktop) => self.desktop = self.desktop.or(desktop),
                    Err(error) => self.client_error = Some(error),
                }
            }
            accept_key(&mut self.client);
            let to_server = self.client.take_transmit();
            self.from_client.extend(&to_server);
            if to_client.is_empty() && to_server.is_empty() {
                return self;
            }
            for part in to_server.chunks(self.chunk) {
                self.feed_server(part);
            }
        }
    }

    fn feed_server(&mut self, mut bytes: &[u8]) {
        while self.server_error.is_none() {
            match self.server.receive(bytes) {
                Ok(Some(Step::Authenticate(credentials))) => {
                    if credentials.matches_password(b"justvnc-secret") {
                        self.server.accept();
                    } else {
                        self.server.reject("no");
                    }
                    self.credentials.push(credentials);
                }
                Ok(Some(Step::ClientInit { shared: true })) => self.server.server_init(&desktop()),
                Ok(None) => return,
                Ok(Some(step)) => panic!("{step:?}"),
                Err(error) => self.server_error = Some(error),
            }
            bytes = &[];
        }
    }
}

fn without_user_name(password: &str) -> Credentials {
    Credentials::Password {
        username: None,
        password: Password::new(password),
    }
}

/// The version, the count of one security type and its number.
const OFFER_LEN: usize = 12 + 2;
/// The server's key message, and the message with its random number, encrypted to a key of 2048 bits.
const SERVER_KEY_LEN: usize = 4 + 2 * 256;
const RANDOM_MESSAGE_LEN: usize = 2 + 256;

#[test]
fn logs_a_client_in_with_each_type_as_another_implementation_encrypts_it() {
    for (login, number) in TYPES {
        let answers: Answers = if number >= 128 { AES_256 } else { AES_128 };

        let pair = Pair::new(server(login, false), client(None, "justvnc-secret")).run();

        assert_eq!((pair.server_error, pair.client_error), (None, None));
        let (offer, sent) = pair.from_server.split_at(OFFER_LEN);
        assert_eq!(offer, [b"RFB 003.008\n", &[1, number][..]].concat());
        assert_eq!(sent[..SERVER_KEY_LEN], SERVER_KEY.server_key().encoded);
        let hash_len = if number >= 128 { 32 } else { 20 };
        let after_hash = SERVER_KEY_LEN + RANDOM_MESSAGE_LEN + 2 + hash_len + 16;
        // The question for a password, SecurityResult and ServerInit.
        let expected = if encrypts_session(number) {
            [
                bytes(answers.asks_password),
                bytes(answers.security_result),
                bytes(answers.server_init),
            ]
            .concat()
        } else {
            [
                &bytes(answers.asks_password)[..],
                &[0; 4],
                &desktop().to_bytes(),
            ]
            .concat()
        };
        assert_eq!(sent[after_hash..], expected, "{login:?}");
        assert_eq!(pair.credentials, [without_user_name("justvnc-secret")]);
        assert_eq!(pair.desktop, Some(desktop()));
        assert!(pair.server.is_done());
        assert_eq!(pair.server.is_encrypted(), encrypts_session(number));
    }
}

#[test]
fn takes_what_another_implementation_encrypted() {
    for (login, number) in TYPES {
        let answers: Answers = if number >= 128 { AES_256 } else { AES_128 };
        let honest = Pair::new(server(login, false), client(None, "justvnc-secret")).run();
        let hash_len = if number >= 128 { 32 } else { 20 };
        let up_to_hash = 12 + 1 + CLIENT_KEY_LEN + RANDOM_MESSAGE_LEN + 2 + hash_len + 16;
        let client_init = if encrypts_session(number) {
            bytes(answers.client_init)
        } else {
            vec![1]
        };
        let sent = [
            &honest.from_client[..up_to_hash],
            &bytes(answers.credentials),
            &client_init,
        ]
        .concat();
        let mut pair = Pair::new(server(login, false), client(None, ""));

        pair.feed_server(&sent);

        assert_eq!(pair.server_error, None);
        assert_eq!(pair.credentials, [without_user_name("justvnc-secret")]);
        assert!(pair.server.is_done());
    }
}

#[test]
fn asks_for_a_user_name_where_the_host_wants_one() {
    for (login, _) in TYPES {
        let pair = Pair::new(
            server(login, true),
            client(Some("J\u{f6}rg"), "justvnc-secret"),
        )
        .run();

        assert_eq!(
            pair.credentials,
            [Credentials::Password {
                username: Some("J\u{f6}rg".into()),
                password: Password::new("justvnc-secret"),
            }]
        );
        assert!(pair.server.is_done());
    }
}

#[test]
fn passes_the_longest_credentials_on() {
    let longest = "a".repeat(255);

    let pair = Pair::new(
        server(SecurityType::RsaAes256, true),
        client(Some(&longest), &longest),
    )
    .run();

    assert_eq!(
        pair.credentials,
        [Credentials::Password {
            username: Some(longest.clone()),
            password: Password::new(longest),
        }]
    );
}

#[test]
fn tells_a_client_with_a_wrong_password_why() {
    for (login, _) in TYPES {
        let pair = Pair::new(server(login, false), client(None, "wrong")).run();

        let refused = Some(HandshakeError::SecurityFailed {
            reason: Some("no".into()),
        });
        assert_eq!(pair.server_error, refused, "{login:?}");
        assert_eq!(pair.client_error, refused, "{login:?}");
        assert_eq!(pair.desktop, None);
    }
}

#[test]
fn gives_the_same_result_wherever_the_input_is_split() {
    for (login, _) in TYPES {
        let run = |chunk| {
            let pair = Pair {
                chunk,
                ..Pair::new(server(login, false), client(None, "justvnc-secret"))
            }
            .run();
            (pair.from_server, pair.credentials, pair.server_error)
        };

        let at_once = run(usize::MAX);

        assert_eq!(at_once.2, None);
        // One byte at a time stops at every point there is.
        for chunk in [1, 2, 3, 7, 19] {
            assert_eq!(run(chunk), at_once, "{login:?}, {chunk}");
        }
    }
}

/// A client written out here, for what an honest one never sends. It knows the server's random
/// number beforehand.
struct ScriptedClient {
    number: u8,
    key: Vec<u8>,
    server_key: Vec<u8>,
    random: Vec<u8>,
}

impl ScriptedClient {
    fn new(login: SecurityType) -> Self {
        static KEY: LazyLock<Vec<u8>> = LazyLock::new(|| {
            let der = private_key(b"scripted", 2048).to_pkcs8_der().unwrap();
            RsaKey::from_der(der.as_bytes())
                .unwrap()
                .server_key()
                .encoded
        });
        let number = login_number(login);
        Self {
            number,
            key: KEY.clone(),
            server_key: SERVER_KEY.server_key().encoded,
            random: CLIENT_RANDOM[..random_len(number)].to_vec(),
        }
    }

    /// Its version, its choice and its key.
    fn up_to_key(&self) -> Vec<u8> {
        [b"RFB 003.008\n", &[self.number][..], &self.key].concat()
    }

    fn random_message(&self) -> Vec<u8> {
        crypto::encrypt_random(&self.server_key, &self.random)
    }

    fn seal(&self, index: u128, content: &[u8]) -> Vec<u8> {
        let server_random = &SERVER_RANDOM[..self.random.len()];
        let key = crypto::aes_key(self.number, server_random, &self.random);
        crypto::seal(&key, index, content)
    }

    fn hash(&self) -> Vec<u8> {
        crypto::hash(self.number, &self.key, &self.server_key)
    }

    /// Everything up to its hash, whole.
    fn up_to_hash(&self) -> Vec<u8> {
        [
            self.up_to_key(),
            self.random_message(),
            self.seal(0, &self.hash()),
        ]
        .concat()
    }
}

#[test]
fn refuses_a_client_key_it_cannot_encrypt_to() {
    let mut script = ScriptedClient::new(SecurityType::RsaAes256);
    for bits in [0, 1023, 8193, u32::MAX] {
        script.key = bits.to_be_bytes().to_vec();
        let mut server = server(SecurityType::RsaAes256, false);

        let result = server.receive(&script.up_to_key());

        assert_eq!(
            result,
            Err(HandshakeError::UnsupportedClientKeySize { bits })
        );
    }
    // An even modulus.
    let mut script = ScriptedClient::new(SecurityType::RsaAes256);
    script.key[4 + 255] &= 0xfe;
    let mut server = server(SecurityType::RsaAes256, false);
    assert_eq!(
        server.receive(&script.up_to_key()),
        Err(HandshakeError::InvalidClientKey)
    );
}

#[test]
fn a_client_that_saw_other_keys_is_not_asked_for_credentials() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    let mut server = server(SecurityType::RsaAes256, false);
    let start = [script.up_to_key(), script.random_message()].concat();
    server.receive(&start).unwrap();
    server.take_transmit();
    let other = crypto::hash(129, &script.server_key, &script.key);

    let result = server.receive(&script.seal(0, &other));

    assert_eq!(result, Err(HandshakeError::ClientHashMismatch));
    assert_eq!(server.take_transmit(), []);
}

#[test]
fn a_random_number_that_does_not_decrypt_shows_only_at_the_clients_hash() {
    // An honest message, one of the wrong length inside, one that was changed, and one above the
    // modulus.
    let honest = ScriptedClient::new(SecurityType::RsaAes256);
    let short = ScriptedClient {
        random: CLIENT_RANDOM[..16].to_vec(),
        ..ScriptedClient::new(SecurityType::RsaAes256)
    };
    let mut changed = honest.random_message();
    changed[100] ^= 1;
    let above = [&256u16.to_be_bytes()[..], &[0xff; 256]].concat();
    let answers = [
        honest.random_message(),
        short.random_message(),
        changed,
        above,
    ]
    .map(|message| {
        let mut server = server(SecurityType::RsaAes256, false);
        assert_eq!(server.receive(&honest.up_to_key()), Ok(None));
        server.take_transmit();

        assert_eq!(server.receive(&message), Ok(None));

        let answer = server.take_transmit();
        assert_eq!(answer.len(), 2 + 32 + 16, "the server's hash");
        (answer, server.receive(&honest.seal(0, &honest.hash())))
    });

    assert_eq!(answers[0].1, Ok(None));
    for (_, result) in &answers[1..] {
        assert_eq!(result, &Err(HandshakeError::AlteredMessage));
    }
}

#[test]
fn a_client_cannot_know_what_replaces_a_random_number_that_does_not_decrypt() {
    let honest = ScriptedClient::new(SecurityType::RsaAes256);
    let short = ScriptedClient {
        random: CLIENT_RANDOM[..16].to_vec(),
        ..ScriptedClient::new(SecurityType::RsaAes256)
    };
    // One of the wrong length inside, and one above the modulus.
    let above = [&256u16.to_be_bytes()[..], &[0xff; 256]].concat();
    for (message, guess) in [(short.random_message(), short.random), (above, vec![0; 32])] {
        let mut server = server(SecurityType::RsaAes256, false);
        server.receive(&honest.up_to_key()).unwrap();
        assert_eq!(server.receive(&message), Ok(None));
        let key = crypto::aes_key(129, &SERVER_RANDOM, &guess);

        let result = server.receive(&crypto::seal(&key, 0, &honest.hash()));

        assert_eq!(result, Err(HandshakeError::AlteredMessage));
    }
}

#[test]
fn hands_over_what_arrives_before_server_init() {
    for login in [SecurityType::RsaAes128, SecurityType::RsaAes128LoginOnly] {
        let script = ScriptedClient::new(login);
        let encrypted = encrypts_session(script.number);
        let send = |index, content: &[u8]| {
            if encrypted {
                script.seal(index, content)
            } else {
                content.to_vec()
            }
        };
        let mut server = server(login, false);
        server.receive(&script.up_to_hash()).unwrap();
        server.receive(&script.seal(1, b"\0\x01p")).unwrap();
        server.accept();
        let step = server.receive(&send(2, &[1]));
        assert_eq!(step, Ok(Some(Step::ClientInit { shared: true })));
        // Longer than any message of the login.
        let messages = [6; 2048];

        assert_eq!(server.receive(&send(3, &messages)), Ok(None));
        server.server_init(&desktop());

        let remaining = server.take_remaining();
        let waiting = server.take_channel().read().unwrap();
        if encrypted {
            assert_eq!((remaining, waiting), (vec![], Some(messages.to_vec())));
        } else {
            assert_eq!((remaining, waiting), (messages.to_vec(), None));
        }
    }
}

#[test]
fn a_3_3_client_gets_no_rsa_aes() {
    let answer = |security| {
        let rsa_aes = Some(RsaAes {
            key: SERVER_KEY.clone(),
            asks_username: false,
        });
        let mut handshake = ServerHandshake::with_rsa_aes(
            ProtocolVersion::V3_8,
            security,
            [7; 16],
            rsa_aes,
            random,
        );
        handshake.take_transmit();
        let step = handshake.receive(b"RFB 003.003\n");
        (step, handshake.take_transmit())
    };

    let (step, sent) = answer(vec![SecurityType::RsaAes256, SecurityType::VncAuth]);
    assert_eq!(step, Ok(None));
    assert_eq!(sent, [&[0, 0, 0, 2][..], &[7; 16]].concat());

    let version = ProtocolVersion::V3_3;
    let (step, sent) = answer(vec![SecurityType::RsaAes256]);
    assert_eq!(
        step,
        Err(HandshakeError::NoSecurityTypeForVersion { version })
    );
    assert_eq!(sent[..4], [0; 4]);
}

#[test]
fn a_changed_byte_in_any_message_ends_the_login_before_the_host_is_asked() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    let messages = [
        script.up_to_key(),
        script.random_message(),
        script.seal(0, &script.hash()),
        script.seal(1, b"\0\x0ejustvnc-secret"),
    ];
    let whole = server(SecurityType::RsaAes256, false).receive(&messages.concat());
    let asked = Step::Authenticate(without_user_name("justvnc-secret"));
    assert_eq!(whole, Ok(Some(asked)));

    for index in 1..messages.len() {
        // Both bytes of the length, the first byte after it and the last.
        for at in [0, 1, 2, messages[index].len() - 1] {
            let mut stream = messages.clone();
            stream[index][at] ^= 1;
            // The zeros are what a length that grew waits for.
            let stream = [&stream.concat()[..], &[0; 512]].concat();
            let mut server = server(SecurityType::RsaAes256, false);

            let result = server.receive(&stream);

            let refused = Err(HandshakeError::AlteredMessage);
            assert_eq!(result, refused, "message {index}, byte {at}");
            assert_eq!(server.receive(&[]), refused);
        }
    }
    // A changed byte of its key: the hash no longer fits.
    let mut stream = messages.concat();
    stream[12 + 1 + 4 + 100] ^= 1;
    let result = server(SecurityType::RsaAes256, false).receive(&stream);
    assert_eq!(result, Err(HandshakeError::ClientHashMismatch));
}

#[test]
fn a_message_longer_than_the_login_needs_is_refused_without_waiting_for_it() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    for (start, length) in [
        (
            [script.up_to_key(), script.random_message()].concat(),
            33u16,
        ),
        (script.up_to_hash(), 1 + 255 + 1 + 255 + 1),
    ] {
        let mut server = server(SecurityType::RsaAes256, false);
        assert_eq!(server.receive(&start), Ok(None));

        assert_eq!(
            server.receive(&length.to_be_bytes()),
            Err(HandshakeError::AlteredMessage)
        );
    }
}

#[test]
fn takes_credentials_in_several_messages() {
    let script = ScriptedClient::new(SecurityType::RsaAes128);
    let mut server = server(SecurityType::RsaAes128, true);
    server.receive(&script.up_to_hash()).unwrap();

    for (index, part) in [&b"\x07just"[..], b"", b"vnc\x02p"].iter().enumerate() {
        assert_eq!(
            server.receive(&script.seal(1 + index as u128, part)),
            Ok(None)
        );
    }

    assert_eq!(
        server.receive(&script.seal(4, b"w")),
        Ok(Some(Step::Authenticate(Credentials::Password {
            username: Some("justvnc".into()),
            password: Password::new("pw"),
        })))
    );
}

#[test]
fn passes_on_no_user_name_nobody_asked_for() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    let mut server = server(SecurityType::RsaAes256, false);
    server.receive(&script.up_to_hash()).unwrap();

    let step = server.receive(&script.seal(1, b"\x01\xff\x02pw"));

    assert_eq!(step, Ok(Some(Step::Authenticate(without_user_name("pw")))));
}

#[test]
fn refuses_a_user_name_that_is_not_utf_8() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    let mut server = server(SecurityType::RsaAes256, true);
    server.receive(&script.up_to_hash()).unwrap();

    let result = server.receive(&script.seal(1, b"\x01\xff\x02pw"));

    assert_eq!(
        result,
        Err(HandshakeError::SecurityFailed {
            reason: Some("The user name is not UTF-8".into())
        })
    );
}

#[test]
fn reads_a_key_from_the_files_openssl_and_tigervnc_use() {
    let key = &*PRIVATE_KEY;
    let expected = SERVER_KEY.server_key();
    for pem in [
        key.to_pkcs8_pem(LineEnding::LF).unwrap(),
        key.to_pkcs1_pem(LineEnding::LF).unwrap(),
        key.to_pkcs8_pem(LineEnding::CRLF).unwrap(),
    ] {
        assert_eq!(RsaKey::from_pem(&pem).unwrap().server_key(), expected);
    }
    let pkcs1 = key.to_pkcs1_der().unwrap();
    let from_der = RsaKey::from_der(pkcs1.as_bytes()).unwrap();
    assert_eq!(from_der.server_key(), expected);
}

#[test]
fn refuses_what_is_not_a_private_key_it_can_use() {
    let public = PRIVATE_KEY
        .as_public_key()
        .to_public_key_pem(LineEnding::LF);
    for pem in ["", "PRIVATE KEY", &public.unwrap()] {
        assert_eq!(RsaKey::from_pem(pem).err(), Some(InvalidRsaKey), "{pem}");
    }
    // PKCS#1 of a key of 12 bits: the modulus 3233, the exponents 17 and 2753, and the primes.
    let small = b"\x30\x1d\x02\x01\x00\x02\x02\x0c\xa1\x02\x01\x11\x02\x02\x0a\xc1\
        \x02\x01\x3d\x02\x01\x35\x02\x01\x35\x02\x01\x31\x02\x01\x26";
    for der in [&[][..], b"\x30\x00", small] {
        assert_eq!(RsaKey::from_der(der).err(), Some(InvalidRsaKey));
    }
}

#[test]
#[should_panic(expected = "an RSA-AES login needs a key")]
fn takes_no_rsa_aes_login_without_a_key() {
    let security = vec![SecurityType::None, SecurityType::RsaAes256];
    ServerHandshake::new(ProtocolVersion::V3_8, security, [0; 16]);
}

#[test]
fn keeps_secrets_out_of_debug_output() {
    let script = ScriptedClient::new(SecurityType::RsaAes256);
    let mut server = server(SecurityType::RsaAes256, false);
    let start = [script.up_to_key(), script.random_message()].concat();
    server.receive(&start).unwrap();
    let during = format!("{server:?}");
    server.receive(&script.seal(0, &script.hash())).unwrap();
    server.receive(&script.seal(1, b"\0\x0eSecr")).unwrap();

    let debug = format!("{during}{server:?}{:?}", *SERVER_KEY);

    // "Secr", and the start of both random numbers.
    for secret in ["83, 101, 99, 114", "160, 161, 162", "1, 2, 3, 4"] {
        assert!(!debug.contains(secret), "{debug}");
    }
}
