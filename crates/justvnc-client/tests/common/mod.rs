//! Helpers shared by the session tests.
#![allow(dead_code)]

#[cfg(feature = "rsa-aes")]
pub mod rsa_aes;
#[cfg(feature = "tls")]
pub mod tls;

use justvnc_client::{
    ClientConfig, ClientSession, Encryption, Error, Event, HandshakeError, Limits, Rect,
};

pub const VERSION_3_8: &[u8] = b"RFB 003.008\n";

/// What TigerVNC sent up to the end of ServerInit: a 48x24 desktop, 32 bits per pixel,
/// little-endian, red, green and blue at shifts 16, 8 and 0.
const HANDSHAKE: &[u8] = include_bytes!("../fixtures/tigervnc-3.8-none-retro-update.server.bin")
    .first_chunk::<54>()
    .unwrap();

/// The ServerInit in `HANDSHAKE`.
pub fn server_init() -> &'static [u8] {
    &HANDSHAKE[18..]
}

pub fn config(username: Option<&str>, password: Option<&str>) -> ClientConfig {
    ClientConfig {
        username: username.map(Into::into),
        password: password.map(Into::into),
        ..ClientConfig::default()
    }
}

pub fn requiring_encryption(config: ClientConfig) -> ClientConfig {
    ClientConfig {
        encryption: Encryption::Require,
        ..config
    }
}

/// Gives up where client and server wait for each other, so that a mistake fails instead of hanging.
#[cfg(feature = "tokio")]
pub async fn in_time<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(20), work)
        .await
        .expect("client and server wait for each other")
}

/// A session that has finished `HANDSHAKE`, with nothing left to send or report.
pub fn connected(config: ClientConfig) -> ClientSession {
    let mut session = ClientSession::new(config);
    session.receive(HANDSHAKE).unwrap();
    drain_transmit(&mut session);
    drain_events(&mut session);
    session
}

pub fn connected_with(max_cut_text_length: u32) -> ClientSession {
    connected(ClientConfig {
        limits: Limits {
            max_cut_text_length,
            ..Limits::default()
        },
        ..ClientConfig::default()
    })
}

/// Feeds `data`, expecting any error to come from the handshake.
pub fn receive(session: &mut ClientSession, data: &[u8]) -> Result<(), HandshakeError> {
    session.receive(data).map_err(|e| match e {
        Error::Handshake(e) => e,
        other => panic!("expected a handshake error, got {other:?}"),
    })
}

pub fn drain_events(session: &mut ClientSession) -> Vec<Event> {
    std::iter::from_fn(|| session.poll_event()).collect()
}

pub fn drain_transmit(session: &mut ClientSession) -> Vec<u8> {
    std::iter::from_fn(|| session.poll_transmit())
        .flatten()
        .collect()
}

/// Gives `session` one of each message a host can send before the server has said more: a key, a
/// pointer position, clipboard text and an update request.
pub fn give_input(session: &mut ClientSession) {
    let area = Rect {
        x: 0,
        y: 0,
        width: 48,
        height: 24,
    };
    session.key_event(true, 0x61);
    session.pointer_event(1, 2, 3);
    session.send_cut_text("secret text").unwrap();
    session.request_update(true, area);
}

/// What [`give_input`] gives, as RFC 6143 7.5 lays it out.
pub const INPUT: &[u8] = b"\x04\x01\0\0\0\0\0\x61\
    \x05\x01\0\x02\0\x03\
    \x06\0\0\0\0\0\0\x0bsecret text\
    \x03\x01\0\0\0\0\0\x30\0\x18";

/// `client` (bytes a client sent) with the SetEncodings message that starts at `at` cut out.
///
/// Recordings keep the SetEncodings the session sent when they were made. The list grows with
/// each encoding, and the server's answers stay valid, so tests compare everything else and
/// `handshake.rs` alone pins the list.
pub fn without_set_encodings(client: &[u8], at: usize) -> Vec<u8> {
    assert_eq!(client[at], 2, "no SetEncodings at byte {at}");
    let count = usize::from(u16::from_be_bytes([client[at + 2], client[at + 3]]));
    let end = at + 4 + 4 * count;
    [&client[..at], &client[end..]].concat()
}
