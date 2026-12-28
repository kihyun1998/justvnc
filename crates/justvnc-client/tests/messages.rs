mod common;

use common::{connected, drain_events, drain_transmit};
use justvnc_client::{ClientConfig, ClientSession, CutTextError, Event, Limits, NotLatin1};
use justvnc_proto::CutText;

/// TigerVNC answering an X clipboard change to "from-x\né" (UTF-8) and one `xkbbell`.
const CUT_TEXT_AND_BELL: &[u8] =
    include_bytes!("fixtures/tigervnc-3.8-none-cut-text-and-bell.server.bin");

#[test]
fn reports_tigervncs_clipboard_text_and_bells() {
    let mut session = ClientSession::new(ClientConfig::default());

    session.receive(CUT_TEXT_AND_BELL).unwrap();

    let events = drain_events(&mut session);
    assert!(matches!(events[0], Event::Connected(_)));
    // TigerVNC turns the UTF-8 X selection into Latin-1, and one xkbbell rings three times.
    assert_eq!(
        events[1..],
        [
            Event::CutText("from-x\né".into()),
            Event::Bell,
            Event::Bell,
            Event::Bell,
        ]
    );
}

/// Server bytes up to the end of ServerInit in the recording.
const HANDSHAKE_LEN: usize = 54;

fn connected_with(max_cut_text_length: u32) -> ClientSession {
    connected(ClientConfig {
        limits: Limits {
            max_cut_text_length,
            ..Limits::default()
        },
        ..ClientConfig::default()
    })
}

#[test]
fn takes_clipboard_text_as_long_as_the_limit() {
    let mut session = connected_with(8);

    session
        .receive(&CUT_TEXT_AND_BELL[HANDSHAKE_LEN..])
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::CutText("from-x\né".into()),
            Event::Bell,
            Event::Bell,
            Event::Bell,
        ]
    );
}

#[test]
fn skips_clipboard_text_longer_than_the_limit_wherever_its_bytes_are_split() {
    let messages = &CUT_TEXT_AND_BELL[HANDSHAKE_LEN..];
    let expected = [Event::CutTextTooLong, Event::Bell, Event::Bell, Event::Bell];
    for at in 0..messages.len() {
        let mut session = connected_with(7);

        session.receive(&messages[..at]).unwrap();
        session.receive(&messages[at..]).unwrap();

        assert_eq!(drain_events(&mut session), expected, "split at {at}");
    }

    let mut session = connected_with(7);
    for byte in messages.chunks(1) {
        session.receive(byte).unwrap();
    }
    assert_eq!(drain_events(&mut session), expected, "byte by byte");
}

#[test]
fn reports_clipboard_text_longer_than_the_limit_before_it_arrives() {
    let mut session = connected_with(7);
    let length = i32::MAX.to_be_bytes();

    session
        .receive(&[&[3, 0, 0, 0][..], &length].concat())
        .unwrap();
    assert_eq!(drain_events(&mut session), [Event::CutTextTooLong]);

    const BELL: u8 = 2;
    session.receive(&[BELL; 4096]).unwrap();
    assert_eq!(drain_events(&mut session), []);
}

#[test]
fn sends_key_events() {
    let mut session = connected(ClientConfig::default());

    session.key_event(true, 0x61);
    session.key_event(false, 0xff0d);

    // RFC 6143 7.5.4: type 4, down-flag, 2 bytes padding, keysym as U32.
    assert_eq!(
        drain_transmit(&mut session),
        [4, 1, 0, 0, 0, 0, 0, 0x61, 4, 0, 0, 0, 0, 0, 0xff, 0x0d]
    );
}

#[test]
fn sends_pointer_events() {
    let mut session = connected(ClientConfig::default());

    session.pointer_event(0b0000_0101, 300, 2);

    // RFC 6143 7.5.5: type 5, button-mask, then x and y as U16.
    assert_eq!(
        drain_transmit(&mut session),
        [5, 0b0000_0101, 0x01, 0x2c, 0, 2]
    );
}

#[test]
fn sends_clipboard_text_as_latin1() {
    let mut session = connected(ClientConfig::default());

    session.send_cut_text("café\r\nline2").unwrap();

    // RFC 6143 7.5.6: type 6, 3 bytes padding, length as U32, Latin-1 text with LF line ends.
    let mut expected = vec![6, 0, 0, 0, 0, 0, 0, 10];
    expected.extend_from_slice(b"caf\xe9\nline2");
    assert_eq!(drain_transmit(&mut session), expected);
}

#[test]
fn refuses_clipboard_text_latin1_cannot_hold() {
    let mut session = connected(ClientConfig::default());

    assert_eq!(
        session.send_cut_text("안녕"),
        Err(CutTextError::NotLatin1(NotLatin1 { character: '안' }))
    );
    assert_eq!(drain_transmit(&mut session), []);
}

#[test]
fn keeps_a_carriage_return_that_does_not_end_a_line() {
    assert_eq!(CutText::from_text("a\rb").unwrap().as_bytes(), b"a\rb");
}
