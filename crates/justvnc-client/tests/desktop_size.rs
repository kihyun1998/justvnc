mod common;

use common::{connected, drain_events, drain_transmit, without_set_encodings};
use justvnc_client::{
    ClientConfig, ClientSession, DesktopSizeAnswer, DesktopSizeError, Error, Event, Limits,
    MessageError, Rect,
};

/// TigerVNC 1.13.1 with a 48x24 desktop, asked for 64x32, then for 20000x600, then for 48x24 again,
/// which is smaller than its X server goes.
const TIGERVNC_SERVER: &[u8] =
    include_bytes!("fixtures/tigervnc-3.8-none-extended-desktop-size.server.bin");
const TIGERVNC_CLIENT: &[u8] =
    include_bytes!("fixtures/tigervnc-3.8-none-extended-desktop-size.client.bin");

fn whole(width: u16, height: u16) -> Rect {
    Rect {
        x: 0,
        y: 0,
        width,
        height,
    }
}

/// Feeds `server` byte by byte up to the end of its next update. Returns what the update reported
/// apart from pixels.
fn next_update(session: &mut ClientSession, server: &mut std::slice::Iter<u8>) -> Vec<Event> {
    let mut events = Vec::new();
    while events.last() != Some(&Event::UpdateComplete) {
        let byte = server.next().expect("the recording ended in an update");
        session.receive(&[*byte]).unwrap();
        events.extend(
            drain_events(session)
                .into_iter()
                .filter(|e| !matches!(e, Event::Rectangle(_))),
        );
    }
    events
}

#[test]
fn asks_tigervnc_for_sizes_and_reports_what_came_of_each() {
    let mut session = ClientSession::new(ClientConfig {
        desktop_size_requests: true,
        limits: Limits {
            max_framebuffer_width: 20000,
            ..Limits::default()
        },
        ..ClientConfig::default()
    });
    // Version, security type, SecurityResult and ServerInit.
    let (handshake, updates) = TIGERVNC_SERVER.split_at(54);
    let mut server = updates.iter();
    let update = |session: &mut ClientSession, server: &mut _| {
        session.request_update(true, whole(64, 32));
        next_update(session, server)
    };

    session.receive(handshake).unwrap();
    drain_events(&mut session);
    session.request_update(false, whole(48, 24));
    assert_eq!(
        next_update(&mut session, &mut server),
        [
            Event::UpdateStarted,
            Event::ServerTakesDesktopSize,
            Event::UpdateComplete
        ]
    );
    session.request_update(true, whole(48, 24));
    assert_eq!(
        next_update(&mut session, &mut server),
        [Event::UpdateStarted, Event::UpdateComplete]
    );

    session.request_desktop_size(64, 32).unwrap();
    session.request_update(true, whole(48, 24));
    assert_eq!(
        next_update(&mut session, &mut server),
        [
            Event::UpdateStarted,
            Event::DesktopResized {
                width: 64,
                height: 32
            },
            Event::DesktopSizeAnswered(DesktopSizeAnswer::Done),
            Event::UpdateComplete
        ]
    );
    assert_eq!(
        update(&mut session, &mut server),
        [Event::UpdateStarted, Event::UpdateComplete]
    );

    session.request_desktop_size(20000, 600).unwrap();
    assert_eq!(
        update(&mut session, &mut server),
        [
            Event::UpdateStarted,
            Event::DesktopSizeAnswered(DesktopSizeAnswer::Prohibited),
            Event::UpdateComplete
        ]
    );

    session.request_desktop_size(48, 24).unwrap();
    assert_eq!(
        update(&mut session, &mut server),
        [
            Event::UpdateStarted,
            Event::DesktopSizeAnswered(DesktopSizeAnswer::InvalidLayout),
            Event::UpdateComplete
        ]
    );

    assert_eq!(server.next(), None);
    // The recorder is a client of its own, so its bytes say what each request has to be.
    assert_eq!(
        without_set_encodings(&drain_transmit(&mut session), 14),
        without_set_encodings(TIGERVNC_CLIENT, 14)
    );
}

/// A screen as rfbproto lays it out: id, x and y, width and height, flags.
const SCREEN: [u8; 16] = [
    0x6b, 0x8b, 0x45, 0x67, 0, 0, 0, 0, 0, 48, 0, 24, 0x80, 0, 0, 1,
];
const OTHER_SCREEN: [u8; 16] = [0, 0, 0, 9, 0, 48, 0, 0, 0, 16, 0, 24, 0, 0, 0, 2];

/// An ExtendedDesktopSize rectangle (-308): the reason and the status where a rectangle has its
/// position, the size, the count of screens, 3 bytes of padding and the screens.
fn rectangle(
    [reason, status]: [u16; 2],
    [width, height]: [u16; 2],
    screens: &[[u8; 16]],
) -> Vec<u8> {
    [reason, status, width, height]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .chain([
            0xff,
            0xff,
            0xfe,
            0xcc,
            screens.len() as u8,
            0xaa,
            0xbb,
            0xcc,
        ])
        .chain(screens.concat())
        .collect()
}

fn update(rectangles: &[Vec<u8>]) -> Vec<u8> {
    [&[0, 0, 0, rectangles.len() as u8][..], &rectangles.concat()].concat()
}

fn desktop_size_config() -> ClientConfig {
    ClientConfig {
        desktop_size_requests: true,
        ..ClientConfig::default()
    }
}

/// A session with a 48x24 desktop whose server has described it with `screens`.
fn told_of(screens: &[[u8; 16]]) -> ClientSession {
    let mut session = connected(desktop_size_config());
    session
        .receive(&update(&[rectangle([0, 0], [48, 24], screens)]))
        .unwrap();
    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            Event::ServerTakesDesktopSize,
            Event::UpdateComplete
        ]
    );
    session
}

#[test]
fn takes_a_size_set_for_a_request_it_never_made_as_a_change_by_the_server() {
    let mut session = connected(desktop_size_config());

    session
        .receive(&update(&[rectangle([1, 0], [64, 32], &[SCREEN])]))
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            Event::ServerTakesDesktopSize,
            Event::DesktopResized {
                width: 64,
                height: 32
            },
            Event::UpdateComplete
        ]
    );
    session.request_desktop_size(800, 600).unwrap();
    assert_eq!(
        drain_transmit(&mut session)[8..12],
        SCREEN[..4],
        "the screen's id"
    );
}

#[test]
fn reports_one_answer_for_each_request_it_sent() {
    let mut session = told_of(&[SCREEN]);
    let resized = |width, height| Event::DesktopResized { width, height };

    session.request_desktop_size(64, 32).unwrap();
    session.request_desktop_size(0, 32).unwrap_err();
    session.request_desktop_size(20, 10).unwrap();
    session
        .receive(&update(&[
            rectangle([0, 0], [48, 24], &[SCREEN]),
            rectangle([1, 0], [64, 32], &[SCREEN]),
            rectangle([2, 0], [32, 16], &[SCREEN]),
            rectangle([1, 3], [0, 0], &[]),
            rectangle([1, 0], [48, 24], &[SCREEN]),
            rectangle([1, 1], [0, 0], &[]),
        ]))
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            resized(64, 32),
            Event::DesktopSizeAnswered(DesktopSizeAnswer::Done),
            resized(32, 16),
            Event::DesktopSizeAnswered(DesktopSizeAnswer::InvalidLayout),
            resized(48, 24),
            Event::UpdateComplete
        ]
    );
}

#[test]
fn reports_why_a_size_was_not_set_and_keeps_nothing_from_the_rectangle() {
    let cases = [
        (1, DesktopSizeAnswer::Prohibited),
        (2, DesktopSizeAnswer::OutOfResources),
        (3, DesktopSizeAnswer::InvalidLayout),
        (4, DesktopSizeAnswer::Forwarded),
        (5, DesktopSizeAnswer::Other(5)),
        (0xffff, DesktopSizeAnswer::Other(0xffff)),
    ];
    for (status, answer) in cases {
        let mut session = told_of(&[SCREEN]);
        session.request_desktop_size(800, 600).unwrap();
        drain_transmit(&mut session);

        // rfbproto: all fields but the reason and the status are undefined. This size is over the
        // limits.
        session
            .receive(&update(&[rectangle(
                [1, status],
                [0xffff, 0xffff],
                &[OTHER_SCREEN],
            )]))
            .unwrap();

        assert_eq!(
            drain_events(&mut session),
            [
                Event::UpdateStarted,
                Event::DesktopSizeAnswered(answer),
                Event::UpdateComplete
            ]
        );
        session.request_desktop_size(64, 32).unwrap();
        assert_eq!(
            drain_transmit(&mut session)[8..12],
            SCREEN[..4],
            "the screen's id after status {status}"
        );
        // One Raw pixel just right of the 48x24 desktop.
        assert_eq!(
            session.receive(&[0, 0, 0, 1, 0, 48, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0]),
            Err(Error::Message(MessageError::RectangleOutOfBounds {
                rect: Rect {
                    x: 48,
                    y: 0,
                    width: 1,
                    height: 1
                }
            })),
            "status {status}"
        );
    }
}

#[test]
fn says_that_the_server_takes_a_size_even_where_the_first_rectangle_is_a_refusal() {
    let mut session = connected(desktop_size_config());

    session
        .receive(&update(&[rectangle([1, 1], [0, 0], &[])]))
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            Event::ServerTakesDesktopSize,
            Event::UpdateComplete
        ]
    );
}

#[test]
fn takes_any_reason_but_its_own_request_as_a_change_by_the_server() {
    // 0 and 2 are the server and another client; 3 and up have no meaning yet. The status means
    // nothing with them.
    for reason in [0, 2, 3, 0x0100, 0xffff] {
        for status in [0, 1, 0xffff] {
            let mut session = told_of(&[SCREEN]);

            session
                .receive(&update(&[rectangle([reason, status], [64, 32], &[SCREEN])]))
                .unwrap();

            assert_eq!(
                drain_events(&mut session),
                [
                    Event::UpdateStarted,
                    Event::DesktopResized {
                        width: 64,
                        height: 32
                    },
                    Event::UpdateComplete
                ],
                "reason {reason}, status {status}"
            );
        }
    }
}

#[test]
fn reports_a_size_only_when_it_differs_from_the_current_one() {
    let mut session = told_of(&[SCREEN]);
    let resized = |width, height| Event::DesktopResized { width, height };
    let done = Event::DesktopSizeAnswered(DesktopSizeAnswer::Done);
    // DesktopSize (-223) has no data.
    let desktop_size =
        |width, height| vec![0, 0, 0, 0, 0, width, 0, height, 0xff, 0xff, 0xff, 0x21];

    session.request_desktop_size(48, 24).unwrap();
    session.request_desktop_size(64, 32).unwrap();
    session
        .receive(&update(&[
            rectangle([0, 0], [48, 24], &[SCREEN]),
            rectangle([1, 0], [48, 24], &[SCREEN]),
            rectangle([0, 0], [64, 24], &[SCREEN]),
            rectangle([0, 0], [64, 24], &[SCREEN]),
            rectangle([0, 0], [64, 32], &[SCREEN]),
            rectangle([1, 0], [64, 32], &[SCREEN]),
            desktop_size(16, 8),
            rectangle([0, 0], [16, 8], &[SCREEN]),
            rectangle([0, 0], [48, 24], &[SCREEN]),
        ]))
        .unwrap();

    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            done.clone(),
            resized(64, 24),
            resized(64, 32),
            done,
            resized(16, 8),
            resized(48, 24),
            Event::UpdateComplete
        ]
    );
}

#[test]
fn refuses_a_size_over_the_limits_before_its_screens_arrive() {
    for (size, field, length) in [
        ([8193, 24], "framebuffer-width", 8193),
        ([48, 0xffff], "framebuffer-height", 0xffff),
    ] {
        for reason in [[0, 0], [1, 0], [2, 1]] {
            let mut session = connected(desktop_size_config());

            let header = &update(&[rectangle(reason, size, &[])])[..16];
            let result = session.receive(header);

            let too_large = Error::Message(MessageError::LimitExceeded {
                field,
                length,
                max: 8192,
            });
            assert_eq!(result, Err(too_large.clone()), "{reason:?}");
            assert_eq!(session.poll_event(), Ok(Some(Event::UpdateStarted)));
            assert_eq!(session.poll_event(), Err(too_large));
        }
    }
}

#[test]
fn asks_for_one_screen_that_keeps_the_id_and_flags_of_the_servers_first() {
    let kept = [0x6b, 0x8b, 0x45, 0x67];
    let flags = [0x80, 0, 0, 1];
    let cases = [
        (vec![SCREEN], kept, flags),
        (vec![SCREEN, OTHER_SCREEN], kept, flags),
        (vec![OTHER_SCREEN, SCREEN], [0, 0, 0, 9], [0, 0, 0, 2]),
        (vec![], [0; 4], [0; 4]),
    ];
    for (screens, id, flags) in cases {
        let mut session = told_of(&screens);

        session.request_desktop_size(800, 600).unwrap();

        // SetDesktopSize (251): 800x600 with one screen at (0, 0) of that size.
        let expected = [
            &[251, 0, 0x03, 0x20, 0x02, 0x58, 1, 0][..],
            &id,
            &[0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58],
            &flags,
        ]
        .concat();
        assert_eq!(drain_transmit(&mut session), expected);
    }
}

#[test]
fn forgets_the_screens_a_later_rectangle_does_not_describe() {
    let mut session = told_of(&[SCREEN]);
    session
        .receive(&update(&[rectangle([0, 0], [48, 24], &[])]))
        .unwrap();

    session.request_desktop_size(800, 600).unwrap();

    let sent = drain_transmit(&mut session);
    assert_eq!((&sent[8..12], &sent[20..24]), (&[0; 4][..], &[0; 4][..]));
}

#[test]
fn sends_nothing_for_a_size_it_cannot_ask_for() {
    let too_large = DesktopSizeError::TooLarge {
        max_width: 8192,
        max_height: 8192,
    };
    for (width, height, expected) in [
        (0, 600, Err(DesktopSizeError::Empty)),
        (800, 0, Err(DesktopSizeError::Empty)),
        (8193, 600, Err(too_large)),
        (800, 8193, Err(too_large)),
        (8192, 8192, Ok(())),
        (1, 1, Ok(())),
    ] {
        let mut session = told_of(&[SCREEN]);

        assert_eq!(
            session.request_desktop_size(width, height),
            expected,
            "{width}x{height}"
        );

        assert_eq!(session.poll_transmit().is_some(), expected.is_ok());
        assert_eq!(session.receive(&[]), Ok(()), "the session goes on");
    }
}

#[test]
fn does_not_ask_a_server_that_has_not_said_it_takes_a_size() {
    let mut before_the_handshake = ClientSession::new(desktop_size_config());
    let mut before_the_rectangle = connected(desktop_size_config());
    // Bytes that stop short of the rectangle's last one say nothing yet.
    let mut one_byte_short = connected(desktop_size_config());
    let bytes = update(&[rectangle([0, 0], [48, 24], &[SCREEN])]);
    one_byte_short.receive(&bytes[..bytes.len() - 1]).unwrap();
    let mut switched_off = connected(ClientConfig::default());

    for session in [
        &mut before_the_handshake,
        &mut before_the_rectangle,
        &mut one_byte_short,
        &mut switched_off,
    ] {
        assert_eq!(
            session.request_desktop_size(64, 32),
            Err(DesktopSizeError::Unsupported)
        );
        assert_eq!(session.poll_transmit(), None);
    }
}

#[test]
fn refuses_the_rectangle_when_the_host_did_not_ask_for_it() {
    let mut session = connected(ClientConfig::default());

    let result = session.receive(&update(&[rectangle([0, 0], [48, 24], &[SCREEN])]));

    assert_eq!(
        result,
        Err(Error::Message(MessageError::UnsupportedEncoding {
            encoding: -308
        }))
    );
}

#[test]
fn gives_the_same_events_wherever_the_bytes_are_split() {
    let first = rectangle([0, 0], [64, 32], &[SCREEN, OTHER_SCREEN]);
    let first_end = 4 + first.len();
    let bytes = [
        update(&[first, rectangle([1, 0], [64, 32], &[SCREEN])]),
        update(&[rectangle([1, 3], [0, 0], &[OTHER_SCREEN])]),
        update(&[rectangle([2, 0], [48, 24], &[])]),
    ]
    .concat();
    let (first, rest) = bytes.split_at(first_end);
    let events_split_at = |at: usize| {
        let mut session = connected(desktop_size_config());
        let (a, b) = first.split_at(at.min(first.len()));
        session.receive(a).unwrap();
        session.receive(b).unwrap();
        session.request_desktop_size(64, 32).unwrap();
        session.request_desktop_size(20, 10).unwrap();
        let (a, b) = rest.split_at(at.saturating_sub(first.len()));
        session.receive(a).unwrap();
        session.receive(b).unwrap();
        drain_events(&mut session)
    };
    let expected = events_split_at(0);
    assert_eq!(expected.len(), 11);

    for at in 0..bytes.len() {
        assert_eq!(events_split_at(at), expected, "split at {at}");
    }
}
