mod common;

use common::{
    ONE_PIXEL, UNDECODABLE, connected, drain_events, drain_transmit, one_pixel_events, undecodable,
};
use justvnc_client::{ClientConfig, Error, Event, MessageError};

const BELL: &[u8] = &[2];

const BLOCK_BEFORE: u32 = 1;
const BLOCK_AFTER: u32 = 2;
const SYNC_NEXT: u32 = 4;
const REQUEST: u32 = 0x8000_0000;

/// A fence as rfbproto lays it out, the same both ways: type 248, 3 bytes of padding, the flags,
/// the payload's length and the payload.
fn fence(flags: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u8;
    [
        &[248, 0, 0, 0][..],
        &flags.to_be_bytes(),
        &[length],
        payload,
    ]
    .concat()
}

#[test]
fn answers_a_fence_with_its_payload_and_the_flags_it_keeps_to() {
    let cases = [
        (REQUEST, 0),
        (REQUEST | BLOCK_BEFORE, BLOCK_BEFORE),
        (REQUEST | BLOCK_AFTER, BLOCK_AFTER),
        (0xffff_ffff, BLOCK_BEFORE | BLOCK_AFTER),
        (REQUEST | SYNC_NEXT, 0),
    ];
    for (asked, kept) in cases {
        for payload in [&[][..], &[1], &[9; 64]] {
            let mut session = connected(ClientConfig::default());

            session.receive(&fence(asked, payload)).unwrap();

            assert_eq!(
                drain_transmit(&mut session),
                fence(kept, payload),
                "flags {asked:#x}"
            );
            assert_eq!(drain_events(&mut session), []);
        }
    }
}

#[test]
fn answers_a_fence_only_once_the_host_has_taken_every_event_before_it() {
    let mut session = connected(ClientConfig::default());
    let messages = [
        BELL,
        BELL,
        &fence(REQUEST, b"first"),
        &fence(REQUEST, b"second"),
        BELL,
        &fence(REQUEST, b"third"),
    ];
    session.receive(&messages.concat()).unwrap();
    session.receive(BELL).unwrap();

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(
        drain_transmit(&mut session),
        [fence(0, b"first"), fence(0, b"second")].concat()
    );
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(0, b"third"));
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(session.poll_event(), Ok(None));
    assert_eq!(drain_transmit(&mut session), []);

    session.receive(&fence(REQUEST, b"fourth")).unwrap();
    assert_eq!(drain_transmit(&mut session), fence(0, b"fourth"));
}

#[test]
fn never_answers_a_fence_after_a_rectangle_it_cannot_decode() {
    let mut session = connected(ClientConfig::default());
    let messages = [
        ONE_PIXEL,
        &fence(REQUEST, b"before"),
        UNDECODABLE,
        &fence(REQUEST, b"behind"),
    ];
    session.receive(&messages.concat()).unwrap();

    for event in one_pixel_events() {
        assert_eq!(drain_transmit(&mut session), []);
        assert_eq!(session.poll_event(), Ok(Some(event)));
    }
    assert_eq!(drain_transmit(&mut session), fence(0, b"before"));
    for _ in 0..3 {
        assert_eq!(session.poll_event(), Err(undecodable()));
        assert_eq!(drain_transmit(&mut session), []);
    }
    session.set_clipboard(false);
    assert_eq!(drain_transmit(&mut session), []);
}

#[test]
fn ignores_a_fence_that_asks_for_nothing() {
    let mut session = connected(ClientConfig::default());

    session.receive(&fence(BLOCK_BEFORE, b"answer")).unwrap();

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(drain_events(&mut session), []);
}

#[test]
fn ends_the_session_at_a_payload_over_64_bytes() {
    let mut session = connected(ClientConfig::default());

    let result = session.receive(&fence(REQUEST, &[0; 65]));

    assert_eq!(
        result,
        Err(Error::Message(MessageError::LimitExceeded {
            field: "fence-length",
            length: 65,
            max: 64
        }))
    );
}

/// rfbproto Extended Clipboard *peek*, which the session answers by itself with a *notify* that
/// lists nothing while the host has given it no text.
const PEEK: &[u8] = &[3, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 0x04, 0, 0, 0];
const NOTIFY_OF_NOTHING: &[u8] = &[6, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 0x08, 0, 0, 0];

#[test]
fn answers_what_comes_after_a_fence_after_the_fence() {
    let mut session = connected(ClientConfig::default());
    let fence_asked = fence(REQUEST | BLOCK_AFTER, b"wait");

    session
        .receive(&[BELL, PEEK, &fence_asked, PEEK].concat())
        .unwrap();

    assert_eq!(drain_transmit(&mut session), NOTIFY_OF_NOTHING);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(
        drain_transmit(&mut session),
        [&fence(BLOCK_AFTER, b"wait"), NOTIFY_OF_NOTHING].concat()
    );
}

#[test]
fn answers_what_comes_after_a_fence_without_block_after_ahead_of_the_hosts_next_text() {
    for asked in [REQUEST, REQUEST | BLOCK_BEFORE] {
        let mut session = connected(ClientConfig::default());

        session
            .receive(&[BELL, &fence(asked, b"ping"), PEEK].concat())
            .unwrap();
        session.send_cut_text("new").unwrap();

        // RFC 6143 section 7.5.6, ClientCutText.
        let new_text = &[6, 0, 0, 0, 0, 0, 0, 3, b'n', b'e', b'w'];
        assert_eq!(
            drain_transmit(&mut session),
            [NOTIFY_OF_NOTHING, new_text].concat(),
            "flags {asked:#x}"
        );
        assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
        assert_eq!(
            drain_transmit(&mut session),
            fence(asked & !REQUEST, b"ping")
        );
    }
}

#[test]
fn answers_what_comes_after_several_fences_after_the_last_with_block_after() {
    let mut session = connected(ClientConfig::default());
    let messages = [
        BELL,
        &fence(REQUEST | BLOCK_AFTER, b"first"),
        BELL,
        &fence(REQUEST | BLOCK_AFTER, b"last"),
        BELL,
        &fence(REQUEST, b"ping"),
        PEEK,
    ];

    session.receive(&messages.concat()).unwrap();

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(BLOCK_AFTER, b"first"));
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(
        drain_transmit(&mut session),
        [&fence(BLOCK_AFTER, b"last"), NOTIFY_OF_NOTHING].concat()
    );
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(0, b"ping"));
}

#[test]
fn sends_only_the_fences_answer_where_the_clipboard_was_turned_off_meanwhile() {
    let mut session = connected(ClientConfig::default());
    let fence_asked = fence(REQUEST | BLOCK_AFTER, b"wait");
    session
        .receive(&[BELL, &fence_asked, PEEK].concat())
        .unwrap();

    session.set_clipboard(false);

    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(BLOCK_AFTER, b"wait"));
}

/// RFC 6143 section 7.6.4, ServerCutText.
const CUT_TEXT: &[u8] = &[3, 0, 0, 0, 0, 0, 0, 2, b'h', b'i'];

#[test]
fn answers_a_fence_without_waiting_for_the_events_turning_the_clipboard_off_dropped() {
    let mut session = connected(ClientConfig::default());
    let messages = [
        CUT_TEXT,
        &fence(REQUEST, b"first"),
        BELL,
        &fence(REQUEST, b"second"),
        CUT_TEXT,
        CUT_TEXT,
        &fence(REQUEST, b"third"),
        BELL,
        CUT_TEXT,
        &fence(REQUEST, b"fourth"),
    ];
    session.receive(&messages.concat()).unwrap();
    assert_eq!(drain_transmit(&mut session), []);

    session.set_clipboard(false);

    assert_eq!(drain_transmit(&mut session), fence(0, b"first"));
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(
        drain_transmit(&mut session),
        [fence(0, b"second"), fence(0, b"third")].concat()
    );
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(0, b"fourth"));
    assert_eq!(session.poll_event(), Ok(None));

    session
        .receive(&[BELL, &fence(REQUEST, b"fifth")].concat())
        .unwrap();
    assert_eq!(drain_transmit(&mut session), []);
    assert_eq!(session.poll_event(), Ok(Some(Event::Bell)));
    assert_eq!(drain_transmit(&mut session), fence(0, b"fifth"));
}
