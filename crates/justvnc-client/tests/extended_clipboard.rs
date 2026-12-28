//! Extended Clipboard (rfbproto): text crosses as UTF-8 with a server that offers it.

mod common;

use std::io::Write;

use common::{INPUT, connected, connected_with, drain_events, drain_transmit, give_input};
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use justvnc_client::{
    ClientConfig, ClientSession, CutTextError, DecodeError, Error, Event, Limits, MessageError,
    NotLatin1,
};

/// TigerVNC 1.13.1 after an X clipboard change to "첫째 줄\n둘째 줄", and the scripted client of
/// `interop/record_server_messages.py --extended-clipboard` that answered it.
const TIGERVNC: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none-extended-clipboard.server.bin");
const TIGERVNC_CLIENT: &[u8] =
    include_bytes!("fixtures/tigervnc-3.8-none-extended-clipboard.client.bin");

const RECORDED_THROUGH_SERVER_INIT: usize = 54;
const RECORDED_THROUGH_SET_ENCODINGS: usize = 14 + 12;

const TEXT: u32 = 1;
const HTML: u32 = 1 << 2;
const CAPS: u32 = 1 << 24;
const REQUEST: u32 = 1 << 25;
const PEEK: u32 = 1 << 26;
const NOTIFY: u32 = 1 << 27;
const PROVIDE: u32 = 1 << 28;

const SERVER: u8 = 3;
const CLIENT: u8 = 6;

fn message(message_type: u8, flags: u32, data: &[u8]) -> Vec<u8> {
    let length = -(4 + data.len() as i32);
    [
        &[message_type, 0, 0, 0][..],
        &length.to_be_bytes(),
        &flags.to_be_bytes(),
        data,
    ]
    .concat()
}

fn tigervnc_caps() -> Vec<u8> {
    message(SERVER, 0x1f00_0001, &[0; 4])
}

/// What x11vnc 0.9.16 on libvncserver 0.9.14 sends: no *notify*, and 1 MiB of text unasked.
fn x11vnc_caps() -> Vec<u8> {
    message(SERVER, 0x1700_0001, &(1u32 << 20).to_be_bytes())
}

fn own_caps() -> Vec<u8> {
    message(CLIENT, 0x1f00_0001, &[0; 4])
}

fn sized(text: &[u8]) -> Vec<u8> {
    [&(text.len() as u32).to_be_bytes()[..], text].concat()
}

fn finished_stream(content: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

/// A stream cut after a sync flush, as TigerVNC sends it.
fn flushed_stream(content: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content).unwrap();
    encoder.flush().unwrap();
    encoder.get_ref().clone()
}

fn provide(text: &[u8]) -> Vec<u8> {
    message(SERVER, PROVIDE | TEXT, &flushed_stream(&sized(text)))
}

fn latin1_cut_text(text: &[u8]) -> Vec<u8> {
    [&[SERVER, 0, 0, 0][..], &sized(text)].concat()
}

fn sent_text(provide: &[u8]) -> Vec<u8> {
    let (header, zlib) = provide.split_at(12);
    assert_eq!(header, &message(CLIENT, PROVIDE | TEXT, zlib)[..12]);
    assert_eq!(zlib[zlib.len() - 4..], [0, 0, 0xff, 0xff]);
    let mut content = Vec::with_capacity(4 << 20);
    let status = Decompress::new(true)
        .decompress_vec(zlib, &mut content, FlushDecompress::Sync)
        .unwrap();
    assert_ne!(status, Status::StreamEnd);
    let (size, text) = content.split_at(4);
    assert_eq!(size, (text.len() as u32).to_be_bytes());
    text.to_vec()
}

fn after_caps(caps: &[u8]) -> ClientSession {
    let mut session = connected_with(Limits::default().max_cut_text_length);
    session.receive(caps).unwrap();
    drain_transmit(&mut session);
    drain_events(&mut session);
    session
}

#[test]
fn takes_korean_text_tigervnc_offers() {
    let mut session = ClientSession::new(ClientConfig::default());
    session
        .receive(&TIGERVNC[..RECORDED_THROUGH_SERVER_INIT])
        .unwrap();
    drain_transmit(&mut session);

    session
        .receive(&TIGERVNC[RECORDED_THROUGH_SERVER_INIT..])
        .unwrap();

    assert_eq!(
        drain_events(&mut session)[1..],
        [
            Event::ServerTakesUtf8,
            Event::CutText("첫째 줄\n둘째 줄".into())
        ]
    );
    assert_eq!(
        drain_transmit(&mut session),
        TIGERVNC_CLIENT[RECORDED_THROUGH_SET_ENCODINGS..]
    );
}

#[test]
fn takes_extended_messages_split_at_every_point() {
    let messages = &TIGERVNC[RECORDED_THROUGH_SERVER_INIT..];
    for at in 0..=messages.len() {
        let mut session = connected_with(1024);

        session.receive(&messages[..at]).unwrap();
        session.receive(&messages[at..]).unwrap();

        assert_eq!(
            drain_events(&mut session),
            [
                Event::ServerTakesUtf8,
                Event::CutText("첫째 줄\n둘째 줄".into())
            ],
            "split at {at}"
        );
        assert_eq!(
            drain_transmit(&mut session),
            TIGERVNC_CLIENT[RECORDED_THROUGH_SET_ENCODINGS..],
            "split at {at}"
        );
    }
}

#[test]
fn answers_every_caps_and_reports_utf8_once() {
    let mut session = connected_with(1024);

    session
        .receive(&[tigervnc_caps(), tigervnc_caps()].concat())
        .unwrap();

    assert_eq!(
        drain_transmit(&mut session),
        [own_caps(), own_caps()].concat()
    );
    assert_eq!(drain_events(&mut session), [Event::ServerTakesUtf8]);
}

#[test]
fn refuses_text_outside_latin1_until_the_server_takes_utf8() {
    let mut session = connected_with(1024);

    assert_eq!(
        session.send_cut_text("안녕"),
        Err(CutTextError::NotLatin1(NotLatin1 { character: '안' }))
    );
    assert_eq!(drain_transmit(&mut session), []);
    session.receive(&tigervnc_caps()).unwrap();
    drain_transmit(&mut session);

    assert_eq!(session.send_cut_text("안녕"), Ok(()));
    assert_eq!(
        drain_transmit(&mut session),
        message(CLIENT, NOTIFY | TEXT, &[])
    );
}

#[test]
fn goes_on_in_latin1_with_a_server_that_does_not_take_text_provided() {
    let without_text = message(
        SERVER,
        CAPS | REQUEST | PEEK | NOTIFY | PROVIDE | HTML,
        &[0; 4],
    );
    let without_provide = message(SERVER, CAPS | REQUEST | PEEK | NOTIFY | TEXT, &[0; 4]);
    for caps in [without_text, without_provide] {
        let mut session = connected_with(1024);

        session.receive(&caps).unwrap();

        assert_eq!(drain_transmit(&mut session), own_caps());
        assert_eq!(drain_events(&mut session), []);
        assert!(session.send_cut_text("안녕").is_err());
        session.send_cut_text("caf\u{e9}").unwrap();
        assert_eq!(
            drain_transmit(&mut session),
            [&[CLIENT, 0, 0, 0][..], &sized(b"caf\xe9")].concat()
        );
    }
}

#[test]
fn provides_the_latest_text_each_time_it_is_requested() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("old").unwrap();
    session.send_cut_text("첫째\n둘째\r\n셋째\r").unwrap();
    drain_transmit(&mut session);

    for _ in 0..2 {
        session
            .receive(&message(SERVER, REQUEST | TEXT, &[]))
            .unwrap();

        // rfbproto: lines end with CRLF, and a NUL follows the text. A lone CR ends no line.
        assert_eq!(
            sent_text(&drain_transmit(&mut session)),
            "첫째\r\n둘째\r\n셋째\r\0".as_bytes()
        );
    }
    assert_eq!(drain_events(&mut session), []);
}

#[test]
fn provides_text_that_does_not_compress() {
    let mut state = 1u32;
    let noise: Vec<char> = (0..200_000)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            char::from_u32(0xac00 + (state >> 16) % 11172).unwrap()
        })
        .collect();
    for length in [300, 200_000] {
        let text = String::from_iter(&noise[..length]);
        let mut session = after_caps(&tigervnc_caps());
        session.send_cut_text(&text).unwrap();
        drain_transmit(&mut session);

        session
            .receive(&message(SERVER, REQUEST | TEXT, &[]))
            .unwrap();

        assert_eq!(
            sent_text(&drain_transmit(&mut session)),
            format!("{text}\0").as_bytes()
        );
    }
}

#[test]
fn answers_requests_that_arrive_together_with_one_provide() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("text").unwrap();
    drain_transmit(&mut session);
    let request = message(SERVER, REQUEST | TEXT, &[]);

    session.receive(&request.repeat(3)).unwrap();

    assert_eq!(sent_text(&drain_transmit(&mut session)), b"text\0");
    session.receive(&request).unwrap();
    assert_eq!(sent_text(&drain_transmit(&mut session)), b"text\0");
}

#[test]
fn does_not_answer_a_request_it_has_nothing_for() {
    let mut session = after_caps(&tigervnc_caps());

    session
        .receive(&message(SERVER, REQUEST | TEXT, &[]))
        .unwrap();
    assert_eq!(drain_transmit(&mut session), []);

    session.send_cut_text("text").unwrap();
    drain_transmit(&mut session);
    session
        .receive(&message(SERVER, REQUEST | HTML, &[]))
        .unwrap();
    assert_eq!(drain_transmit(&mut session), []);
}

fn holds_text(session: &mut ClientSession) -> bool {
    drain_transmit(session);
    session.receive(&message(SERVER, PEEK, &[])).unwrap();
    let answer = drain_transmit(session);
    let holds = answer == message(CLIENT, NOTIFY | TEXT, &[]);
    assert!(
        holds || answer == message(CLIENT, NOTIFY, &[]),
        "{answer:?}"
    );
    holds
}

#[test]
fn answers_a_peek_with_whether_it_holds_text() {
    let mut session = after_caps(&tigervnc_caps());

    assert!(!holds_text(&mut session));
    session.send_cut_text("text").unwrap();
    assert!(holds_text(&mut session));
}

#[test]
fn drops_its_text_once_the_server_has_its_own() {
    let announcements = [
        message(SERVER, NOTIFY | TEXT, &[]),
        provide(b"unasked\0"),
        latin1_cut_text(b"latin1"),
    ];
    for announcement in announcements {
        let mut session = after_caps(&tigervnc_caps());
        session.send_cut_text("ours").unwrap();

        session.receive(&announcement).unwrap();

        assert!(!holds_text(&mut session), "{announcement:?}");
    }
}

#[test]
fn keeps_its_text_when_the_server_announces_none() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("ours").unwrap();
    drain_transmit(&mut session);

    session
        .receive(&message(SERVER, NOTIFY | HTML, &[]))
        .unwrap();
    session
        .receive(&message(
            SERVER,
            PROVIDE | HTML,
            &flushed_stream(&sized(b"<b>")),
        ))
        .unwrap();

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(drain_events(&mut session), []);
    assert!(holds_text(&mut session));
}

#[test]
fn keeps_text_sent_while_a_requested_provide_was_on_its_way() {
    let mut session = after_caps(&tigervnc_caps());
    session
        .receive(&message(SERVER, NOTIFY | TEXT, &[]))
        .unwrap();
    session.send_cut_text("newer").unwrap();

    session.receive(&provide(b"older\0")).unwrap();

    assert_eq!(drain_events(&mut session), [Event::CutText("older".into())]);
    assert!(holds_text(&mut session));
    session.receive(&provide(b"unasked\0")).unwrap();
    assert!(!holds_text(&mut session));
}

#[test]
fn sends_x11vnc_latin1_text_and_then_provides_it() {
    let mut session = after_caps(&x11vnc_caps());

    session.send_cut_text("caf\u{e9}\nline2").unwrap();

    let sent = drain_transmit(&mut session);
    let latin1 = [&[CLIENT, 0, 0, 0][..], &sized(b"caf\xe9\nline2")].concat();
    assert_eq!(sent[..latin1.len()], latin1);
    assert_eq!(
        sent_text(&sent[latin1.len()..]),
        "caf\u{e9}\r\nline2\0".as_bytes()
    );
}

#[test]
fn refuses_latin1_text_x11vnc_would_disconnect_for() {
    // libvncserver 0.9.14 closes the connection at a ClientCutText of more than 1 MiB
    // (rfbserver.c, rfbProcessClientNormalMessage).
    let mut session = after_caps(&x11vnc_caps());

    assert_eq!(
        session.send_cut_text(&"\u{e9}".repeat((1 << 20) + 1)),
        Err(CutTextError::TooLong { max: 1 << 20 })
    );

    assert_eq!(drain_transmit(&mut session), []);
    session.receive(&[BELL]).unwrap();
    assert_eq!(drain_events(&mut session), [Event::Bell]);
}

#[test]
fn only_provides_x11vnc_text_latin1_cannot_hold() {
    let mut session = after_caps(&x11vnc_caps());

    session.send_cut_text("안녕").unwrap();

    assert_eq!(
        sent_text(&drain_transmit(&mut session)),
        "안녕\0".as_bytes()
    );
}

#[test]
fn provides_unasked_only_up_to_the_size_the_server_gave() {
    // "안녕" is 6 bytes of UTF-8, and the terminating NUL counts too.
    let caps = |size: u32| message(SERVER, 0x1700_0001, &size.to_be_bytes());
    let mut takes_7 = after_caps(&caps(7));
    let mut takes_6 = after_caps(&caps(6));

    assert_eq!(takes_7.send_cut_text("안녕"), Ok(()));
    assert_eq!(
        takes_6.send_cut_text("안녕"),
        Err(CutTextError::TooLong { max: 6 })
    );

    assert_eq!(
        sent_text(&drain_transmit(&mut takes_7)),
        "안녕\0".as_bytes()
    );
    assert_eq!(drain_transmit(&mut takes_6), []);
    takes_6
        .receive(&message(SERVER, REQUEST | TEXT, &[]))
        .unwrap();
    assert_eq!(
        sent_text(&drain_transmit(&mut takes_6)),
        "안녕\0".as_bytes()
    );
}

#[test]
fn measures_each_form_of_latin1_text_against_the_size_the_server_gave() {
    // "\u{e9}\r\nb" is 3 bytes in Latin-1 with LF, and 6 in UTF-8 with CRLF and a NUL.
    let latin1 = [&[CLIENT, 0, 0, 0][..], &sized(b"\xe9\nb")].concat();
    for size in 2..=6u32 {
        let mut session = after_caps(&message(SERVER, 0x1700_0001, &size.to_be_bytes()));

        let result = session.send_cut_text("\u{e9}\r\nb");

        let sent = drain_transmit(&mut session);
        if size < 3 {
            assert_eq!(result, Err(CutTextError::TooLong { max: size }));
            assert_eq!(sent, []);
            continue;
        }
        assert_eq!(result, Ok(()), "size {size}");
        let (message, provide) = sent.split_at(latin1.len());
        assert_eq!(message, latin1, "size {size}");
        if size < 6 {
            assert_eq!(provide, [], "size {size}");
        } else {
            assert_eq!(sent_text(provide), "\u{e9}\r\nb\0".as_bytes());
        }
    }
}

#[test]
fn reads_the_text_size_whatever_other_formats_the_caps_list() {
    // Sizes come lowest bit first: text, then html.
    let sizes = [7u32.to_be_bytes(), 0u32.to_be_bytes()].concat();
    let mut session = after_caps(&message(SERVER, CAPS | PROVIDE | TEXT | HTML, &sizes));

    session.send_cut_text("안녕").unwrap();

    assert_eq!(
        sent_text(&drain_transmit(&mut session)),
        "안녕\0".as_bytes()
    );
}

#[test]
fn takes_provides_whether_or_not_their_streams_are_finished() {
    let mut session = after_caps(&tigervnc_caps());
    let content = sized("가\0".as_bytes());

    for zlib in [
        finished_stream(&content),
        finished_stream(&content),
        flushed_stream(&content),
        flushed_stream(&content),
    ] {
        session
            .receive(&message(SERVER, PROVIDE | TEXT, &zlib))
            .unwrap();
        assert_eq!(drain_events(&mut session), [Event::CutText("가".into())]);
    }
}

#[test]
fn turns_the_wire_form_of_text_into_a_plain_string() {
    let mut session = after_caps(&tigervnc_caps());
    let cases: [(&[u8], &str); 6] = [
        (b"a\r\nb\r\n\0", "a\nb\n"),
        (b"a\rb\0", "a\rb"),
        (b"no nul", "no nul"),
        (b"two\0\0", "two\0"),
        (b"bad \xff utf-8\0", "bad \u{fffd} utf-8"),
        (b"", ""),
    ];
    for (wire, text) in cases {
        session.receive(&provide(wire)).unwrap();
        assert_eq!(drain_events(&mut session), [Event::CutText(text.into())]);
    }
}

#[test]
fn takes_latin1_text_from_a_server_that_takes_utf8() {
    let mut session = after_caps(&tigervnc_caps());

    session.receive(&latin1_cut_text(b"caf\xe9")).unwrap();

    assert_eq!(
        drain_events(&mut session),
        [Event::CutText("caf\u{e9}".into())]
    );
}

const BELL: u8 = 2;

#[test]
fn drops_text_over_the_limit_and_goes_on() {
    let mut session = connected_with(8);
    let claims_4_gib = message(SERVER, PROVIDE | TEXT, &flushed_stream(&[0xff; 4]));

    session.receive(&provide(b"1234567\0")).unwrap();
    session.receive(&provide(b"12345678\0")).unwrap();
    session.receive(&claims_4_gib).unwrap();
    session.receive(&[BELL]).unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::CutText("1234567".into()),
            Event::CutTextTooLong,
            Event::CutTextTooLong,
            Event::Bell
        ]
    );
}

#[test]
fn skips_a_message_too_long_on_the_wire_as_its_bytes_come() {
    let zlib_len = 100_000;
    let oversized = message(SERVER, PROVIDE | TEXT, &vec![0xaa; zlib_len]);
    let reserved_bit = message(SERVER, PROVIDE | TEXT | 1 << 16, &vec![0xaa; zlib_len]);
    let not_text = message(SERVER, PROVIDE | HTML, &vec![0xaa; zlib_len]);
    let not_provided = message(SERVER, NOTIFY | TEXT, &vec![0xaa; zlib_len]);
    let stream = [
        oversized,
        vec![BELL],
        reserved_bit,
        vec![BELL],
        not_text,
        vec![BELL],
        not_provided,
        vec![BELL],
    ]
    .concat();
    for chunk in [1, 13, 4096, stream.len()] {
        let mut session = connected_with(8);

        for piece in stream.chunks(chunk) {
            session.receive(piece).unwrap();
        }

        assert_eq!(
            drain_events(&mut session),
            [
                Event::CutTextTooLong,
                Event::Bell,
                Event::CutTextTooLong,
                Event::Bell,
                Event::Bell,
                Event::Bell
            ],
            "in pieces of {chunk}"
        );
    }
}

#[test]
fn drops_its_text_when_the_servers_was_too_long() {
    let too_long = [
        message(SERVER, PROVIDE | TEXT, &vec![0xaa; 100_000]),
        latin1_cut_text(b"123456789"),
    ];
    for announcement in too_long {
        let mut session = connected_with(8);
        session.receive(&tigervnc_caps()).unwrap();
        session.send_cut_text("ours").unwrap();

        session.receive(&announcement).unwrap();

        assert!(!holds_text(&mut session));
    }
}

#[test]
fn takes_text_within_the_limit_however_badly_it_compressed() {
    let text = [&[b'x'; 4095][..], b"\0"].concat();
    let mut session = connected_with(text.len() as u32);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
    for piece in sized(&text).chunks(16) {
        encoder.write_all(piece).unwrap();
        encoder.flush().unwrap();
    }
    let zlib = encoder.get_ref().clone();
    assert!(zlib.len() > text.len() * 3 / 2, "{} bytes", zlib.len());

    session
        .receive(&message(SERVER, PROVIDE | TEXT, &zlib))
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [Event::CutText("x".repeat(4095))]
    );
}

#[test]
fn ends_the_session_at_a_malformed_message() {
    let too_short = |length: i32| [&[SERVER, 0, 0, 0][..], &length.to_be_bytes()].concat();
    let malformed = |why| Error::Message(MessageError::Malformed(why));
    let corrupt = |why| Error::Decode(DecodeError::CorruptClipboard(why));
    let shorter_than_flags = malformed("Extended Clipboard message shorter than its flags");
    let no_action = malformed("Extended Clipboard message without exactly one known action");
    let ends_early = corrupt("zlib stream ends early");
    let text = flushed_stream(&sized(b"some text\0"));
    let cases = [
        (too_short(-1), shorter_than_flags.clone()),
        (too_short(-3), shorter_than_flags),
        (
            message(SERVER, CAPS | PROVIDE | TEXT | HTML, &[0; 7]),
            malformed("Extended Clipboard caps shorter than its sizes"),
        ),
        (message(SERVER, TEXT, &[]), no_action.clone()),
        (message(SERVER, NOTIFY | PROVIDE | TEXT, &[]), no_action),
        (
            message(SERVER, PROVIDE | TEXT, b"not zlib"),
            corrupt("zlib stream is invalid"),
        ),
        (message(SERVER, PROVIDE | TEXT, &[]), ends_early.clone()),
        (
            message(SERVER, PROVIDE | TEXT, &text[..text.len() / 2]),
            ends_early.clone(),
        ),
        (
            message(
                SERVER,
                PROVIDE | TEXT,
                &finished_stream(&[0, 0, 0, 9, b'x']),
            ),
            ends_early,
        ),
    ];
    for (bytes, error) in cases {
        let mut session = after_caps(&tigervnc_caps());

        assert_eq!(session.receive(&bytes), Err(error.clone()), "{bytes:?}");
        assert_eq!(session.receive(&[]), Err(error), "the error sticks");
    }
}

fn off_from_the_start(max_cut_text_length: u32) -> ClientSession {
    connected(ClientConfig {
        clipboard: false,
        limits: Limits {
            max_cut_text_length,
            ..Limits::default()
        },
        ..ClientConfig::default()
    })
}

/// Every kind of clipboard message, for a session that takes 8 bytes of text.
fn whatever_a_server_sends() -> Vec<Vec<u8>> {
    vec![
        tigervnc_caps(),
        message(SERVER, NOTIFY | TEXT, &[]),
        message(SERVER, REQUEST | TEXT, &[]),
        message(SERVER, PEEK, &[]),
        provide(b"theirs\0"),
        provide(b"12345678\0"),
        message(SERVER, PROVIDE | TEXT, b"not zlib"),
        message(SERVER, PROVIDE | TEXT, &vec![0xaa; 100_000]),
        latin1_cut_text(b"latin1"),
        latin1_cut_text(b"123456789"),
    ]
}

fn assert_silent(session: &mut ClientSession) {
    for message in whatever_a_server_sends() {
        session.receive(&message).unwrap();
        session.receive(&[BELL]).unwrap();

        let shown = &message[..message.len().min(16)];
        assert_eq!(drain_transmit(session), [], "{shown:?}");
        assert_eq!(drain_events(session), [Event::Bell], "{shown:?}");
    }
}

#[test]
fn neither_answers_nor_reports_the_servers_messages_where_the_clipboard_is_off() {
    assert_silent(&mut off_from_the_start(8));
}

#[test]
fn refuses_text_while_the_clipboard_is_off() {
    let mut session = off_from_the_start(1024);

    assert_eq!(
        session.send_cut_text("latin1"),
        Err(CutTextError::ClipboardOff)
    );

    assert_eq!(drain_transmit(&mut session), []);
}

#[test]
fn neither_answers_nor_reports_the_servers_messages_once_turned_off() {
    let mut session = connected_with(8);
    session.receive(&tigervnc_caps()).unwrap();
    session.send_cut_text("ours").unwrap();
    drain_transmit(&mut session);
    drain_events(&mut session);

    session.set_clipboard(false);

    assert_eq!(drain_transmit(&mut session), []);
    assert_silent(&mut session);
    assert_eq!(
        session.send_cut_text("latin1"),
        Err(CutTextError::ClipboardOff)
    );
    assert_eq!(drain_transmit(&mut session), []);
}

/// The SetEncodings a session sends after the server's ServerInit.
fn first_set_encodings(config: ClientConfig) -> Vec<u8> {
    let mut session = ClientSession::new(config);
    session
        .receive(&TIGERVNC[..RECORDED_THROUGH_SERVER_INIT])
        .unwrap();
    // Version, security type and ClientInit come before it.
    drain_transmit(&mut session).split_off(14)
}

fn assert_text_crosses_both_ways(session: &mut ClientSession) {
    session
        .receive(&message(SERVER, NOTIFY | TEXT, &[]))
        .unwrap();
    assert_eq!(
        drain_transmit(session),
        message(CLIENT, REQUEST | TEXT, &[])
    );
    session.receive(&provide("서버\0".as_bytes())).unwrap();
    assert_eq!(drain_events(session), [Event::CutText("서버".into())]);

    session.send_cut_text("호스트").unwrap();
    assert_eq!(drain_transmit(session), message(CLIENT, NOTIFY | TEXT, &[]));
    session
        .receive(&message(SERVER, REQUEST | TEXT, &[]))
        .unwrap();
    assert_eq!(sent_text(&drain_transmit(session)), "호스트\0".as_bytes());
}

#[test]
fn shares_the_clipboard_again_once_turned_on_again() {
    let mut session = after_caps(&tigervnc_caps());
    session.set_clipboard(false);

    session.set_clipboard(true);

    assert_eq!(
        drain_transmit(&mut session),
        first_set_encodings(ClientConfig::default())
    );
    assert_eq!(drain_events(&mut session), [Event::ServerTakesUtf8]);
    session.receive(&tigervnc_caps()).unwrap();
    assert_eq!(drain_transmit(&mut session), own_caps());
    assert_eq!(drain_events(&mut session), []);
    assert_text_crosses_both_ways(&mut session);
}

#[test]
fn offers_extended_clipboard_once_turned_on_after_being_off_from_the_start() {
    let mut session = off_from_the_start(1024);

    session.set_clipboard(true);

    assert_eq!(
        drain_transmit(&mut session),
        first_set_encodings(ClientConfig::default())
    );
    assert_eq!(drain_events(&mut session), []);
    assert!(session.send_cut_text("안녕").is_err());
    session.receive(&tigervnc_caps()).unwrap();
    assert_eq!(drain_transmit(&mut session), own_caps());
    assert_eq!(drain_events(&mut session), [Event::ServerTakesUtf8]);
    assert_text_crosses_both_ways(&mut session);
}

#[test]
fn takes_from_caps_that_came_while_off_what_the_server_takes() {
    let mut session = connected_with(1024);
    session.set_clipboard(false);
    session.receive(&x11vnc_caps()).unwrap();

    session.set_clipboard(true);

    drain_transmit(&mut session);
    assert_eq!(drain_events(&mut session), [Event::ServerTakesUtf8]);
    session.send_cut_text("안녕").unwrap();
    assert_eq!(
        sent_text(&drain_transmit(&mut session)),
        "안녕\0".as_bytes()
    );
}

#[test]
fn does_nothing_where_the_clipboard_is_already_as_asked() {
    let mut on = after_caps(&tigervnc_caps());
    let mut off = off_from_the_start(1024);

    on.set_clipboard(true);
    off.set_clipboard(false);

    for session in [&mut on, &mut off] {
        assert_eq!(drain_transmit(session), []);
        assert_eq!(drain_events(session), []);
    }
}

#[test]
fn offers_extended_clipboard_as_the_last_call_before_the_list_goes_out_said() {
    let off = ClientConfig {
        clipboard: false,
        ..ClientConfig::default()
    };
    for (calls, listed) in [
        (&[false][..], &off),
        (&[false, true], &ClientConfig::default()),
        (&[false, true, false], &off),
    ] {
        let mut session = ClientSession::new(ClientConfig::default());
        for &on in calls {
            session.set_clipboard(on);
        }

        session
            .receive(&TIGERVNC[..RECORDED_THROUGH_SERVER_INIT])
            .unwrap();

        assert_eq!(
            drain_transmit(&mut session)[14..],
            first_set_encodings(listed.clone()),
            "{calls:?}"
        );
    }
}

#[test]
fn reports_no_text_that_was_on_its_way_when_the_clipboard_was_turned_off() {
    let mut session = after_caps(&tigervnc_caps());
    session
        .receive(&message(SERVER, NOTIFY | TEXT, &[]))
        .unwrap();
    session.set_clipboard(false);
    drain_transmit(&mut session);

    session.receive(&provide(b"asked for\0")).unwrap();
    session.set_clipboard(true);

    assert_eq!(drain_events(&mut session), [Event::ServerTakesUtf8]);
    session.send_cut_text("ours").unwrap();
    session.receive(&provide(b"unasked\0")).unwrap();
    assert!(
        !holds_text(&mut session),
        "the provide while off was not counted"
    );
}

#[test]
fn answers_a_request_with_text_given_before_the_clipboard_was_off() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("ours").unwrap();
    drain_transmit(&mut session);
    session.set_clipboard(false);
    session.set_clipboard(true);
    drain_transmit(&mut session);

    session
        .receive(&message(SERVER, REQUEST | TEXT, &[]))
        .unwrap();

    assert_eq!(sent_text(&drain_transmit(&mut session)), b"ours\0");
}

#[test]
fn drops_its_text_when_the_server_gets_its_own_while_the_clipboard_is_off() {
    let announcements = [
        message(SERVER, NOTIFY | TEXT, &[]),
        provide(b"unasked\0"),
        message(SERVER, PROVIDE | TEXT, &vec![0xaa; 100_000]),
        latin1_cut_text(b"latin1"),
        latin1_cut_text(b"123456789"),
    ];
    for announcement in announcements {
        let mut session = connected_with(8);
        session.receive(&tigervnc_caps()).unwrap();
        session.send_cut_text("ours").unwrap();
        drain_transmit(&mut session);
        session.set_clipboard(false);

        session.receive(&announcement).unwrap();
        session.set_clipboard(true);

        let shown = &announcement[..announcement.len().min(16)];
        assert!(!holds_text(&mut session), "{shown:?}");
    }
}

#[test]
fn does_not_ask_for_text_the_server_announced_while_the_clipboard_was_off() {
    let mut session = after_caps(&tigervnc_caps());
    session.set_clipboard(false);
    session
        .receive(&message(SERVER, NOTIFY | TEXT, &[]))
        .unwrap();
    session.set_clipboard(true);
    drain_transmit(&mut session);

    session.receive(&tigervnc_caps()).unwrap();

    assert_eq!(drain_transmit(&mut session), own_caps());
}

#[test]
fn drops_what_waits_to_be_sent_for_the_clipboard_when_turned_off() {
    let mut session = after_caps(&tigervnc_caps());
    session.key_event(true, 0x61);
    session.send_cut_text("ours").unwrap();
    session.receive(&message(SERVER, PEEK, &[])).unwrap();
    session.pointer_event(1, 2, 3);

    session.set_clipboard(false);

    // RFC 6143 7.5.4 and 7.5.5: KeyEvent, then PointerEvent.
    assert_eq!(
        drain_transmit(&mut session),
        [4, 1, 0, 0, 0, 0, 0, 0x61, 5, 1, 0, 2, 0, 3]
    );
}

#[test]
fn does_not_send_text_given_during_the_login_when_turned_off_before_its_end() {
    let mut session = ClientSession::new(ClientConfig::default());
    give_input(&mut session);

    session.set_clipboard(false);
    session
        .receive(&TIGERVNC[..RECORDED_THROUGH_SERVER_INIT])
        .unwrap();

    let sent = drain_transmit(&mut session);
    assert!(!sent.windows(6).any(|bytes| bytes == b"secret"), "{sent:?}");
    assert!(sent.ends_with(&INPUT[INPUT.len() - 10..]), "{sent:?}");
}

#[test]
fn does_not_wait_for_text_whose_request_was_never_sent() {
    let mut session = after_caps(&tigervnc_caps());
    session
        .receive(&message(SERVER, NOTIFY | TEXT, &[]))
        .unwrap();
    session.set_clipboard(false);
    session.set_clipboard(true);
    session.send_cut_text("ours").unwrap();

    session.receive(&provide(b"unasked\0")).unwrap();

    assert!(!holds_text(&mut session));
}

#[test]
fn reports_no_clipboard_event_the_host_had_not_taken_when_it_turned_it_off() {
    let mut session = connected_with(8);
    let messages = [
        tigervnc_caps(),
        vec![BELL],
        latin1_cut_text(b"theirs"),
        latin1_cut_text(b"123456789"),
        vec![BELL],
    ];
    session.receive(&messages.concat()).unwrap();

    session.set_clipboard(false);

    assert_eq!(drain_events(&mut session), [Event::Bell, Event::Bell]);
}

#[test]
fn takes_a_provide_that_came_before_its_request_was_sent_when_turned_off() {
    let mut session = after_caps(&tigervnc_caps());
    session
        .receive(&[message(SERVER, NOTIFY | TEXT, &[]), provide(b"unasked\0")].concat())
        .unwrap();

    session.set_clipboard(false);

    assert_silent(&mut session);
}

#[test]
fn keeps_its_text_when_the_server_announces_none_while_the_clipboard_is_off() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("ours").unwrap();
    drain_transmit(&mut session);
    session.set_clipboard(false);

    session
        .receive(&message(SERVER, NOTIFY | HTML, &[]))
        .unwrap();
    session
        .receive(&message(
            SERVER,
            PROVIDE | HTML,
            &flushed_stream(&sized(b"<b>")),
        ))
        .unwrap();
    session.set_clipboard(true);

    assert!(holds_text(&mut session));
}

#[test]
fn forgets_text_the_server_was_not_told_of_when_turned_off() {
    let mut during_login = ClientSession::new(ClientConfig::default());
    during_login.send_cut_text("ours").unwrap();
    during_login.set_clipboard(false);
    during_login.set_clipboard(true);
    during_login
        .receive(&TIGERVNC[..RECORDED_THROUGH_SERVER_INIT])
        .unwrap();
    let mut to_tigervnc = after_caps(&tigervnc_caps());
    let mut to_x11vnc = after_caps(&x11vnc_caps());
    for session in [&mut to_tigervnc, &mut to_x11vnc] {
        session.send_cut_text("ours").unwrap();
        session.set_clipboard(false);
        session.set_clipboard(true);
    }

    for session in [&mut during_login, &mut to_tigervnc, &mut to_x11vnc] {
        assert!(!holds_text(session));
        session
            .receive(&message(SERVER, REQUEST | TEXT, &[]))
            .unwrap();
        assert_eq!(drain_transmit(session), []);
    }
}

#[test]
fn keeps_text_the_server_knows_of_when_only_an_answer_was_not_sent() {
    let mut session = after_caps(&tigervnc_caps());
    session.send_cut_text("ours").unwrap();
    drain_transmit(&mut session);
    session
        .receive(
            &[
                message(SERVER, PEEK, &[]),
                message(SERVER, REQUEST | TEXT, &[]),
            ]
            .concat(),
        )
        .unwrap();

    session.set_clipboard(false);
    session.set_clipboard(true);

    assert!(holds_text(&mut session));
}
