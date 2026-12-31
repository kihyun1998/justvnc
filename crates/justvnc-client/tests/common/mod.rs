//! Helpers shared by the session tests.
#![allow(dead_code)]

#[cfg(feature = "rsa-aes")]
pub mod rsa_aes;
#[cfg(all(feature = "rsa-aes", feature = "tokio"))]
pub mod rsa_aes_tokio;
#[cfg(feature = "tokio")]
pub mod tigervnc;
#[cfg(feature = "tls")]
pub mod tls;

use justvnc_client::{
    ClientConfig, ClientSession, DecodeError, Encryption, Error, Event, HandshakeError, Limits,
    MessageError, Rect, Rectangle,
};

pub const VERSION_3_8: &[u8] = b"RFB 003.008\n";

/// What a 3.8 server sends up to the end of its list of security types.
pub fn offering(security_types: &[u8]) -> Vec<u8> {
    let count = u8::try_from(security_types.len()).unwrap();
    [VERSION_3_8, &[count], security_types].concat()
}

pub fn bytes(hex: &str) -> Vec<u8> {
    let (digits, _) = hex.as_bytes().as_chunks::<2>();
    digits
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// What TigerVNC sent up to the end of ServerInit: a 48x24 desktop, 32 bits per pixel,
/// little-endian, red, green and blue at shifts 16, 8 and 0.
const HANDSHAKE: &[u8] = include_bytes!("../fixtures/tigervnc-3.8-none-retro-update.server.bin")
    .first_chunk::<54>()
    .unwrap();

/// `HANDSHAKE` with a desktop of `width` x `height`.
pub fn handshake_of_size(width: u16, height: u16) -> Vec<u8> {
    let mut handshake = HANDSHAKE.to_vec();
    handshake[18..20].copy_from_slice(&width.to_be_bytes());
    handshake[20..22].copy_from_slice(&height.to_be_bytes());
    handshake
}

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

/// A client that logs in as "alice" with `password`.
pub fn knowing(password: &str) -> ClientConfig {
    config(Some("alice"), Some(password))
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

/// A FramebufferUpdate (RFC 6143 7.6.1) of one Tight rectangle, a 1x1 fill at the origin.
pub const ONE_PIXEL: &[u8] = &[
    0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 7, 0x80, 1, 2, 3,
];

/// As [`ONE_PIXEL`], of one ZRLE rectangle whose 4 bytes of data are no zlib stream.
pub const UNDECODABLE: &[u8] = &[
    0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 16, 0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff,
];

pub fn undecodable() -> Error {
    Error::Decode(DecodeError::Corrupt("ZRLE zlib stream is invalid"))
}

pub const BELL: &[u8] = &[2];

/// RFC 6143 section 7.6.4, ServerCutText.
pub const CUT_TEXT: &[u8] = &[3, 0, 0, 0, 0, 0, 0, 2, b'h', b'i'];

pub const REQUEST: u32 = 0x8000_0000;

/// A fence as rfbproto lays it out, the same both ways: type 248, 3 bytes of padding, the flags,
/// the payload's length and the payload.
pub fn fence(flags: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u8;
    [
        &[248, 0, 0, 0][..],
        &flags.to_be_bytes(),
        &[length],
        payload,
    ]
    .concat()
}

/// SetColourMapEntries (RFC 6143 7.6.2), which the session does not handle.
pub const UNSUPPORTED: &[u8] = &[1];

pub fn unsupported() -> Error {
    Error::Message(MessageError::UnsupportedMessage { message_type: 1 })
}

/// rfbproto Extended Clipboard *caps*: text, every action, and no text unasked.
pub const SERVER_CAPS: [u8; 16] = [
    3, 0, 0, 0, 0xff, 0xff, 0xff, 0xf8, 0x1f, 0, 0, 1, 0, 0, 0, 0,
];

/// What [`ONE_PIXEL`] is reported as: the fill is red, green, blue, and the pixel 0x00RRGGBB
/// little-endian.
pub fn one_pixel_events() -> [Event; 3] {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    let pixels = vec![3, 2, 1, 0];
    [
        Event::UpdateStarted,
        Event::Rectangle(Rectangle { rect, pixels }),
        Event::UpdateComplete,
    ]
}

/// Feeds `data`, expecting any error to come from the handshake.
pub fn receive(session: &mut ClientSession, data: &[u8]) -> Result<(), HandshakeError> {
    session.receive(data).map_err(|e| match e {
        Error::Handshake(e) => e,
        other => panic!("expected a handshake error, got {other:?}"),
    })
}

pub fn drain_events(session: &mut ClientSession) -> Vec<Event> {
    std::iter::from_fn(|| session.poll_event().unwrap()).collect()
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

pub const EXTENDED_CLIPBOARD: i32 = 0xc0a1_e5ce_u32 as i32;

/// The SetEncodings `session`, a new one, sends after the server's ServerInit.
pub fn first_set_encodings(session: &mut ClientSession) -> Vec<u8> {
    session.receive(HANDSHAKE).unwrap();
    // Version, security type and ClientInit come before it.
    drain_transmit(session).split_off(14)
}

/// The list in `message`, one SetEncodings (RFC 6143 7.5.2) and nothing else.
pub fn encodings_in(message: &[u8]) -> Vec<i32> {
    let (header, list) = message.split_at(4);
    let (numbers, rest) = list.as_chunks::<4>();
    assert_eq!(header[..2], [2, 0]);
    assert_eq!(header[2..], (numbers.len() as u16).to_be_bytes());
    assert_eq!(rest, []);
    numbers.iter().map(|e| i32::from_be_bytes(*e)).collect()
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
