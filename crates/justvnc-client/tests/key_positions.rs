mod common;

use common::{connected, drain_events, drain_transmit, encodings_in, first_set_encodings};
use justvnc_client::{ClientConfig, ClientSession, Error, Event, MessageError};

/// The QEMU Extended Key Event pseudo-encoding (rfbproto).
const QEMU_EXTENDED_KEY_EVENT: i32 = -258;

/// What QEMU 9.1.2 sends after a SetEncodings that names -258: an update of that rectangle alone,
/// which has no data. It holds the desktop's size, here larger than the session's 48x24.
const SERVER_TAKES_POSITIONS: [u8; 16] = [
    0, 0, 0, 1, 0, 0, 0, 0, 0x02, 0xd0, 0x01, 0x90, 0xff, 0xff, 0xfe, 0xfe,
];

fn key_positions_config() -> ClientConfig {
    ClientConfig {
        key_positions: true,
        ..ClientConfig::default()
    }
}

#[test]
fn offers_key_positions_only_where_the_host_turned_them_on() {
    let by_default = encodings_in(&first_set_encodings(&mut ClientSession::new(
        ClientConfig::default(),
    )));
    let mut turned_on = encodings_in(&first_set_encodings(&mut ClientSession::new(
        key_positions_config(),
    )));

    assert!(!by_default.contains(&QEMU_EXTENDED_KEY_EVENT));
    let at = turned_on
        .iter()
        .position(|e| *e == QEMU_EXTENDED_KEY_EVENT)
        .expect("not offered");
    turned_on.remove(at);
    assert_eq!(turned_on, by_default);
}

#[test]
fn takes_the_rectangle_only_where_it_was_offered() {
    let mut offered = connected(key_positions_config());
    let mut not_offered = connected(ClientConfig::default());

    offered.receive(&SERVER_TAKES_POSITIONS).unwrap();
    let refused = not_offered.receive(&SERVER_TAKES_POSITIONS);

    assert_eq!(
        drain_events(&mut offered),
        [Event::UpdateStarted, Event::UpdateComplete]
    );
    assert_eq!(drain_transmit(&mut offered), []);
    assert_eq!(
        refused,
        Err(Error::Message(MessageError::UnsupportedEncoding {
            encoding: QEMU_EXTENDED_KEY_EVENT
        }))
    );
}

/// KeyEvent (RFC 6143 7.5.4): type 4, the down flag, 2 bytes of padding and the keysym.
fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    [&[4, u8::from(down), 0, 0][..], &keysym.to_be_bytes()].concat()
}

/// QEMU Extended Key Event Message (rfbproto): type 255, submessage 0, the down flag as a U16, the
/// keysym and the position as U32s.
fn extended_key_event(down: bool, keysym: u32, position: u8) -> Vec<u8> {
    [
        &[255, 0, 0, u8::from(down)][..],
        &keysym.to_be_bytes(),
        &[0, 0, 0, position],
    ]
    .concat()
}

const HANGUL: (u32, u8) = (0xff31, 0x72);
const RIGHT: (u32, u8) = (0xff53, 0xcd);
const Y: (u32, u8) = (0x79, 0x2c);

fn told_that_the_server_takes_positions() -> ClientSession {
    let mut session = connected(key_positions_config());
    session.receive(&SERVER_TAKES_POSITIONS).unwrap();
    session
}

#[test]
fn sends_the_keysym_and_the_position_once_the_server_takes_positions() {
    // TigerVNC 1.13.1 puts the rectangle, 0x0 there, ahead of the pixels of one update. The pixels
    // are one Raw one.
    let from_tigervnc = [
        0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xfe, 0xfe, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0,
        0, 0, 1, 2, 3, 0,
    ];
    for update in [&SERVER_TAKES_POSITIONS[..], &from_tigervnc] {
        let mut session = connected(key_positions_config());
        session.receive(update).unwrap();

        for (keysym, position) in [HANGUL, RIGHT, (0, 0x56)] {
            for down in [true, false] {
                session.key_event_with_position(down, keysym, position);
                assert_eq!(
                    drain_transmit(&mut session),
                    extended_key_event(down, keysym, position),
                    "down {down}, keysym {keysym:#x}"
                );
            }
        }
    }
}

#[test]
fn sends_a_key_event_where_the_server_has_not_said_that_it_takes_positions() {
    let before_the_rectangle = connected(key_positions_config());
    let switched_off = connected(ClientConfig::default());
    let mut one_byte_short = connected(key_positions_config());
    one_byte_short
        .receive(&SERVER_TAKES_POSITIONS[..15])
        .unwrap();

    for mut session in [before_the_rectangle, switched_off, one_byte_short] {
        for down in [true, true, false] {
            session.key_event_with_position(down, HANGUL.0, HANGUL.1);
            assert_eq!(drain_transmit(&mut session), key_event(down, HANGUL.0));
        }
        session.key_event_with_position(false, Y.0, Y.1);
        assert_eq!(
            drain_transmit(&mut session),
            key_event(false, Y.0),
            "a release whose press the session was not given"
        );
    }
}

#[test]
fn sends_a_key_event_for_a_key_whose_position_is_not_known() {
    let mut session = told_that_the_server_takes_positions();

    for (down, keysym) in [(true, 0x79), (true, 0x7a), (false, 0x79), (false, 0x7a)] {
        session.key_event_with_position(down, keysym, 0);
        assert_eq!(
            drain_transmit(&mut session),
            key_event(down, keysym),
            "position 0 made two keys one"
        );
    }
}

#[test]
fn releases_a_key_the_way_it_was_pressed_when_the_rectangle_comes_between() {
    let mut session = connected(key_positions_config());
    for (keysym, position) in [Y, RIGHT, Y] {
        session.key_event_with_position(true, keysym, position);
    }
    drain_transmit(&mut session);

    session.receive(&SERVER_TAKES_POSITIONS).unwrap();

    let mut give = |down, (keysym, position)| {
        session.key_event_with_position(down, keysym, position);
        drain_transmit(&mut session)
    };
    assert_eq!(give(true, Y), key_event(true, Y.0), "a repeat");
    assert_eq!(
        give(true, HANGUL),
        extended_key_event(true, HANGUL.0, HANGUL.1),
        "another key"
    );
    assert_eq!(give(false, Y), key_event(false, Y.0));
    assert_eq!(give(false, RIGHT), key_event(false, RIGHT.0));
    assert_eq!(
        give(false, HANGUL),
        extended_key_event(false, HANGUL.0, HANGUL.1)
    );
    for down in [true, false] {
        assert_eq!(
            give(down, Y),
            extended_key_event(down, Y.0, Y.1),
            "pressed anew"
        );
    }
}

#[test]
fn releases_the_keysym_that_was_pressed_where_the_release_has_another() {
    const SHIFT: (u32, u8) = (0xffe1, 0x2a);
    const SMALL_A: u32 = 0x61;
    const CAPITAL_A: u32 = 0x41;
    const A_POSITION: u8 = 0x1e;
    for announced_while_held in [false, true] {
        for released_as in [SMALL_A, 0] {
            let mut session = connected(key_positions_config());
            session.key_event_with_position(true, SMALL_A, A_POSITION);
            session.key_event_with_position(true, SHIFT.0, SHIFT.1);
            session.key_event_with_position(true, CAPITAL_A, A_POSITION);
            session.key_event_with_position(false, SHIFT.0, SHIFT.1);
            if announced_while_held {
                session.receive(&SERVER_TAKES_POSITIONS).unwrap();
            }
            drain_transmit(&mut session);

            session.key_event_with_position(false, released_as, A_POSITION);

            assert_eq!(
                drain_transmit(&mut session),
                key_event(false, CAPITAL_A),
                "released as {released_as:#x}, announced: {announced_while_held}"
            );
        }
    }
}

#[test]
fn releases_a_held_key_before_pressing_it_with_another_keysym() {
    const TWO: u32 = 0x32;
    const QUOTEDBL: u32 = 0x22;
    const POSITION: u8 = 0x03;
    for by_position in [false, true] {
        let message = |down, keysym| {
            if by_position {
                extended_key_event(down, keysym, POSITION)
            } else {
                key_event(down, keysym)
            }
        };
        for released_as in [TWO, QUOTEDBL, 0] {
            let mut session = connected(key_positions_config());
            if by_position {
                session.receive(&SERVER_TAKES_POSITIONS).unwrap();
            }
            let mut give = |down, keysym| {
                session.key_event_with_position(down, keysym, POSITION);
                drain_transmit(&mut session)
            };

            assert_eq!(give(true, TWO), message(true, TWO));
            assert_eq!(give(true, TWO), message(true, TWO), "a repeat");
            assert_eq!(
                give(true, QUOTEDBL),
                [message(false, TWO), message(true, QUOTEDBL)].concat(),
                "by position: {by_position}"
            );
            assert_eq!(give(true, QUOTEDBL), message(true, QUOTEDBL), "a repeat");
            assert_eq!(
                give(false, released_as),
                message(false, QUOTEDBL),
                "released as {released_as:#x}, by position: {by_position}"
            );
            assert_eq!(
                give(false, TWO),
                message(false, TWO),
                "a key that is no longer held"
            );
        }
    }
}

#[test]
fn a_repeat_without_a_keysym_carries_the_one_that_was_pressed() {
    let mut session = told_that_the_server_takes_positions();
    let mut give = |down, keysym| {
        session.key_event_with_position(down, keysym, Y.1);
        drain_transmit(&mut session)
    };

    give(true, Y.0);
    assert_eq!(give(true, 0), extended_key_event(true, Y.0, Y.1));
    assert_eq!(give(false, 0), extended_key_event(false, Y.0, Y.1));
}

#[test]
fn sends_nothing_where_a_key_event_would_have_no_keysym() {
    const UNNAMED: u8 = 0x56;
    let mut session = connected(key_positions_config());
    let give = |session: &mut ClientSession, down, keysym, position| {
        session.key_event_with_position(down, keysym, position);
        drain_transmit(session)
    };

    for down in [true, false, true] {
        assert_eq!(give(&mut session, down, 0, UNNAMED), []);
    }
    give(&mut session, true, Y.0, Y.1);
    session.receive(&SERVER_TAKES_POSITIONS).unwrap();

    for down in [true, false] {
        assert_eq!(give(&mut session, down, 0, 0), [], "no position either");
    }
    assert_eq!(
        give(&mut session, true, 0, Y.1),
        [],
        "a repeat of a key pressed by its keysym"
    );
    assert_eq!(give(&mut session, false, 0, Y.1), key_event(false, Y.0));
    for down in [true, false] {
        assert_eq!(
            give(&mut session, down, 0, UNNAMED),
            extended_key_event(down, 0, UNNAMED),
            "no KeyEvent pressed this one"
        );
    }
}

#[test]
fn sends_key_events_for_what_is_given_during_the_login() {
    let mut session = ClientSession::new(key_positions_config());
    session.key_event_with_position(true, Y.0, Y.1);
    assert_eq!(session.poll_transmit(), None);

    let sent = first_set_encodings(&mut session);
    assert!(sent.ends_with(&key_event(true, Y.0)), "{sent:?}");
    session.receive(&SERVER_TAKES_POSITIONS).unwrap();

    session.key_event_with_position(false, Y.0, Y.1);
    assert_eq!(drain_transmit(&mut session), key_event(false, Y.0));
}

#[test]
fn goes_on_after_a_later_list_brings_the_rectangle_again() {
    let mut session = told_that_the_server_takes_positions();
    drain_events(&mut session);
    session.key_event_with_position(true, HANGUL.0, HANGUL.1);
    drain_transmit(&mut session);

    session.set_clipboard(false);
    session.set_clipboard(true);
    let list = encodings_in(&drain_transmit(&mut session));
    assert!(list.contains(&QEMU_EXTENDED_KEY_EVENT), "{list:?}");
    session.receive(&SERVER_TAKES_POSITIONS).unwrap();

    assert_eq!(
        drain_events(&mut session),
        [Event::UpdateStarted, Event::UpdateComplete]
    );
    session.key_event_with_position(false, HANGUL.0, HANGUL.1);
    assert_eq!(
        drain_transmit(&mut session),
        extended_key_event(false, HANGUL.0, HANGUL.1)
    );
}
