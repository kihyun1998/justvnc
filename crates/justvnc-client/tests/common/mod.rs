//! Helpers shared by the session tests.
#![allow(dead_code)]

#[cfg(feature = "tls")]
pub mod tls;

use justvnc_client::{ClientConfig, ClientSession, Error, Event, HandshakeError};

pub const VERSION_3_8: &[u8] = b"RFB 003.008\n";

/// What TigerVNC sent up to the end of ServerInit: a 48x24 desktop, 32 bits per pixel,
/// little-endian, red, green and blue at shifts 16, 8 and 0.
const HANDSHAKE: &[u8] = include_bytes!("../fixtures/tigervnc-3.8-none-retro-update.server.bin")
    .first_chunk::<54>()
    .unwrap();

/// A session that has finished `HANDSHAKE`, with nothing left to send or report.
pub fn connected(config: ClientConfig) -> ClientSession {
    let mut session = ClientSession::new(config);
    session.receive(HANDSHAKE).unwrap();
    drain_transmit(&mut session);
    drain_events(&mut session);
    session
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
