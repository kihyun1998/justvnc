//! Runs the client side of the handshake on arbitrary server bytes.
//!
//! Input: a flags byte, a chunk size (0: all at once), then the server's bytes. Flags: bit 0, a
//! password is set; bit 1, a user name is set; bit 2, the host can do TLS; bit 3, encryption is
//! required; bit 4, the host can judge a server's key, and accepts every one. With bit 2 or 4, a
//! U16 length comes before the server's bytes: how many of them arrive before the host starts TLS
//! or accepts the key, where the handshake asks for it.
//!
//! With bit 5 the target plays the RSA-AES server after the key is accepted. It sends a random
//! number and the right hash, and then the rest of the input as that server's messages, each a U8
//! length and its content. The first is encrypted, and the ones after it only where the security
//! type encrypts the session.
//!
//! With bit 6 the handshake knows MS-Logon, its random numbers fixed, and with bit 7 as well it may
//! choose II.
//!
//! Without a password the handshake must not choose a login that only protects one (130 and 6)
//! where the server offers None as well. It must not choose MS-Logon where it does not know it or
//! where encryption is required, nor II (113) where it may not.
#![no_main]

#[path = "../../crates/justvnc-client/tests/common/rsa_aes/crypto.rs"]
mod crypto;

use std::sync::LazyLock;

use crypto::{CLIENT_KEY_LEN, FixedRng};
use justvnc_proto::client::{ClientHandshake, ClientKey};
use justvnc_proto::{HandshakeError, Limits, Password, ServerInit};
use libfuzzer_sys::fuzz_target;

/// Where the handshake ended up: what it returned, what it sent and what it left over.
type Outcome = (Result<Option<ServerInit>, HandshakeError>, Vec<u8>, Vec<u8>);

const PASSWORD: u8 = 1;
const USERNAME: u8 = 2;
const TLS: u8 = 4;
const ENCRYPTION_REQUIRED: u8 = 8;
const SERVER_KEYS: u8 = 16;
const PLAYS_SERVER: u8 = 32;
const MS_LOGON: u8 = 64;
const MS_LOGON_II: u8 = 128;

const CLIENT_RANDOM: [u8; 32] = [0xa5; 32];
const SERVER_RANDOM: [u8; 32] = [0x5a; 32];

static CLIENT_KEY: LazyLock<ClientKey> =
    LazyLock::new(|| ClientKey::generate(&mut FixedRng::starting_with(&[])));

/// What an RSA-AES server sends once it has the client's key message, which `sent` starts with.
fn play_server(security_type: u8, server_key: &[u8], sent: &[u8], contents: &[u8]) -> Vec<u8> {
    let client_key = &sent[..CLIENT_KEY_LEN];
    let size = crypto::random_len(security_type);
    let (client_random, server_random) = (&CLIENT_RANDOM[..size], &SERVER_RANDOM[..size]);
    let key = crypto::aes_key(security_type, client_random, server_random);
    let mut stream = crypto::encrypt_random(client_key, server_random);
    let hash = crypto::hash(security_type, server_key, client_key);
    stream.extend(crypto::seal(&key, 0, &hash));
    let mut rest = contents;
    let mut index = 1;
    while let Some((&length, after)) = rest.split_first() {
        let (content, after) = after.split_at(usize::from(length).min(after.len()));
        if index == 1 || crypto::encrypts_session(security_type) {
            stream.extend(crypto::seal(&key, index, content));
        } else {
            stream.extend(content);
        }
        index += 1;
        rest = after;
    }
    stream
}

/// Feeds `before_answer` and then `rest`, each in chunks of `size`.
fn run(flags: u8, before_answer: &[u8], rest: &[u8], size: usize) -> Outcome {
    let password = (flags & PASSWORD != 0).then(|| Password::new("justvnc-secret"));
    let mut handshake = ClientHandshake::new(false, password, Limits::default());
    if flags & USERNAME != 0 {
        handshake = handshake.with_username("justvnc");
    }
    if flags & TLS != 0 {
        handshake = handshake.with_tls();
    }
    if flags & ENCRYPTION_REQUIRED != 0 {
        handshake = handshake.requiring_encryption();
    }
    if flags & SERVER_KEYS != 0 {
        handshake = handshake.with_server_keys();
    }
    if flags & MS_LOGON != 0 {
        handshake = handshake.with_ms_logon(|bytes| bytes.fill(0xa5));
    }
    if flags & MS_LOGON_II != 0 {
        handshake = handshake.allowing_ms_logon_ii();
    }
    let mut transmit = Vec::new();
    let mut result = Ok(None);
    let mut rest = rest.to_vec();
    for answered in [false, true] {
        let part = if answered { &rest } else { before_answer };
        for chunk in part.chunks(size) {
            result = handshake.receive(chunk);
            transmit.extend(handshake.take_transmit());
            if !matches!(result, Ok(None)) {
                break;
            }
        }
        if answered || !matches!(result, Ok(None)) {
            break;
        }
        handshake.tls_started();
        if let Some(key) = handshake.server_key().map(|key| key.encoded.clone()) {
            let security_type = *transmit.last().unwrap();
            let offered = &before_answer[13..][..usize::from(before_answer[12])];
            assert!(
                flags & PASSWORD != 0
                    || crypto::encrypts_session(security_type)
                    || !offered.contains(&1),
                "chose {security_type} from {offered:?} without a password"
            );
            handshake.accept_server_key(
                CLIENT_KEY.clone(),
                &mut FixedRng::starting_with(&CLIENT_RANDOM),
            );
            let sent = handshake.take_transmit();
            if flags & PLAYS_SERVER != 0 {
                rest = play_server(security_type, &key, &sent, &rest);
            }
            transmit.extend(sent);
        }
        transmit.extend(handshake.take_transmit());
    }
    // A 3.3 client sends no security type.
    if !transmit.starts_with(b"RFB 003.003\n") {
        let ms_logon = flags & MS_LOGON != 0 && flags & ENCRYPTION_REQUIRED == 0;
        match transmit.get(12) {
            Some(118 | 119) => assert!(ms_logon, "chose MS-Logon"),
            Some(113) => assert!(ms_logon && flags & MS_LOGON_II != 0, "chose MS-Logon II"),
            _ => {}
        }
    }
    if flags & ENCRYPTION_REQUIRED != 0 && matches!(result, Ok(Some(_))) {
        assert!(handshake.is_encrypted(), "logged in unencrypted");
    }
    (result, transmit, handshake.take_remaining())
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, chunk], server)) = data.split_first_chunk::<2>() else {
        return;
    };
    let (before_answer, rest) = match server.split_first_chunk::<2>() {
        Some((&length, server)) if flags & (TLS | SERVER_KEYS) != 0 => {
            server.split_at(usize::from(u16::from_be_bytes(length)).min(server.len()))
        }
        _ => (server, &[][..]),
    };
    let at_once = run(flags, before_answer, rest, usize::MAX);
    if chunk != 0 {
        let (result, transmit, remaining) = run(flags, before_answer, rest, usize::from(chunk));
        assert_eq!(
            (result, transmit),
            (at_once.0, at_once.1),
            "the handshake depends on how its bytes arrive"
        );
        // Chunks after the one that completed ServerInit were never fed.
        assert!(at_once.2.starts_with(&remaining));
    }
});
