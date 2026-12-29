mod common;

use common::{connected, drain_events};
use justvnc_client::{
    ClientConfig, ClientSession, Cursor, Error, Event, Framebuffer, Limits, MessageError,
    PixelFormat,
};

/// TigerVNC 1.13.1 offered Cursor and no Cursor With Alpha: an empty cursor with the first update,
/// its X cursor once the client has sent a PointerEvent, and an empty one again once `xdotool` has
/// moved the pointer.
const TIGERVNC_CURSOR: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none-cursor.server.bin");

/// The same, offered Cursor With Alpha and no Cursor.
const TIGERVNC_CURSOR_WITH_ALPHA: &[u8] =
    include_bytes!("fixtures/tigervnc-3.8-none-cursor-with-alpha.server.bin");

const X_CURSOR: [&str; 16] = [
    "oooo........oooo",
    "o###o......o###o",
    "o####o....o####o",
    "o#####o..o#####o",
    ".o#####oo#####o.",
    "..o##########o..",
    "...o########o...",
    "....o######o....",
    "....o######o....",
    "...o########o...",
    "..o##########o..",
    ".o#####oo#####o.",
    "o#####o..o#####o",
    "o####o....o####o",
    "o###o......o###o",
    "oooo........oooo",
];

const CURSOR: i32 = -239;
const CURSOR_WITH_ALPHA: i32 = -314;

const RGB565: PixelFormat = PixelFormat {
    bits_per_pixel: 16,
    depth: 16,
    big_endian: false,
    true_colour: true,
    red_max: 31,
    green_max: 63,
    blue_max: 31,
    red_shift: 11,
    green_shift: 5,
    blue_shift: 0,
};

fn update([x, y, width, height]: [u16; 4], encoding: i32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 1];
    out.extend([x, y, width, height].iter().flat_map(|v| v.to_be_bytes()));
    out.extend(encoding.to_be_bytes());
    out.extend(data);
    out
}

fn cursors(events: Vec<Event>) -> Vec<Option<Cursor>> {
    events
        .into_iter()
        .filter_map(|e| match e {
            Event::Cursor(cursor) => Some(cursor),
            _ => None,
        })
        .collect()
}

fn x_cursor() -> Cursor {
    let rgba = X_CURSOR
        .iter()
        .flat_map(|row| row.bytes())
        .flat_map(|pixel| match pixel {
            b'#' => [0, 0, 0, 255],
            b'o' => [255; 4],
            _ => [0; 4],
        })
        .collect();
    Cursor {
        width: 16,
        height: 16,
        hotspot_x: 7,
        hotspot_y: 7,
        rgba,
    }
}

#[test]
fn reports_tigervncs_cursor_sent_with_a_mask() {
    let mut session = ClientSession::new(ClientConfig::default());

    session.receive(TIGERVNC_CURSOR).unwrap();

    assert_eq!(
        cursors(drain_events(&mut session)),
        [None, Some(x_cursor()), None]
    );
}

#[test]
fn takes_a_masked_cursor_in_the_sessions_pixel_format() {
    // Orange-ish: red 31 of 31, green 32 of 63, blue 16 of 31, scaled to 255, 129.52 and 131.6.
    // Its RGB565 value is 0xfc10, and in 32 bits the same colour is 0xff8284.
    let big_endian = |format: PixelFormat| PixelFormat {
        big_endian: true,
        ..format
    };
    let xrgb = PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        ..RGB565
    };
    let cases: [(PixelFormat, &[u8]); 4] = [
        (RGB565, &[0x10, 0xfc]),
        (big_endian(RGB565), &[0xfc, 0x10]),
        (xrgb, &[0x84, 0x82, 0xff, 0]),
        (big_endian(xrgb), &[0, 0xff, 0x82, 0x84]),
    ];
    for (format, pixel) in cases {
        let mut session = connected(ClientConfig {
            pixel_format: Some(format),
            ..ClientConfig::default()
        });

        // 10 x 2 pixels, all of the one colour, and a mask of two bytes per row. The six spare
        // bits of each row are set, and mean nothing.
        let mask = [0b1000_0000, 0b0111_1111, 0b0000_0001, 0b1011_1111];
        let data = [pixel.repeat(20), mask.to_vec()].concat();
        session
            .receive(&update([3, 1, 10, 2], CURSOR, &data))
            .unwrap();

        let rgba = ["#........#", ".......##."]
            .concat()
            .bytes()
            .flat_map(|p| {
                if p == b'#' {
                    [255, 130, 132, 255]
                } else {
                    [0; 4]
                }
            })
            .collect();
        assert_eq!(
            drain_events(&mut session),
            [
                Event::UpdateStarted,
                Event::Cursor(Some(Cursor {
                    width: 10,
                    height: 2,
                    hotspot_x: 3,
                    hotspot_y: 1,
                    rgba,
                })),
                Event::UpdateComplete
            ],
            "{format}"
        );
    }
}

#[test]
fn rounds_a_masked_cursors_colours_as_the_server_role_does() {
    let format = |bits_per_pixel, depth, [red_max, green_max, blue_max]: [u16; 3], shifts| {
        let [red_shift, green_shift, blue_shift] = shifts;
        PixelFormat {
            bits_per_pixel,
            depth,
            red_max,
            green_max,
            blue_max,
            red_shift,
            green_shift,
            blue_shift,
            ..RGB565
        }
    };
    let cases: [(PixelFormat, Vec<u8>, [u8; 3]); 5] = [
        // Red 11 and blue 20 of 31: 90.48 and 164.52.
        (
            RGB565,
            (11u16 << 11 | 20).to_le_bytes().to_vec(),
            [91, 0, 165],
        ),
        // Red 1 and green 6 of 7, blue 1 of 3: 36.43, 218.57 and 85.
        (
            format(8, 8, [7, 7, 3], [0, 3, 6]),
            vec![1 << 6 | 6 << 3 | 1],
            [37, 219, 85],
        ),
        (format(8, 3, [1, 1, 1], [2, 1, 0]), vec![0b111], [255; 3]),
        (format(8, 3, [1, 1, 1], [2, 1, 0]), vec![0b000], [0; 3]),
        // No blue at all.
        (
            format(8, 2, [1, 1, 0], [1, 0, 0]),
            vec![0b11],
            [255, 255, 0],
        ),
    ];
    for (format, pixel, [red, green, blue]) in cases {
        let mut session = connected(ClientConfig {
            pixel_format: Some(format),
            ..ClientConfig::default()
        });

        let data = [pixel, vec![0b1000_0000]].concat();
        session
            .receive(&update([0, 0, 1, 1], CURSOR, &data))
            .unwrap();

        let cursors = cursors(drain_events(&mut session));
        let [Some(cursor)] = &cursors[..] else {
            panic!("expected one cursor, got {cursors:?}");
        };
        assert_eq!(cursor.rgba, [red, green, blue, 255], "{format}");
    }
}

#[test]
fn reports_tigervncs_cursor_sent_with_alpha() {
    let mut session = ClientSession::new(ClientConfig::default());

    session.receive(TIGERVNC_CURSOR_WITH_ALPHA).unwrap();

    assert_eq!(
        cursors(drain_events(&mut session)),
        [None, Some(x_cursor()), None]
    );
}

#[test]
fn divides_alpha_out_of_the_colours_of_a_cursor_with_alpha() {
    // The pixels are 32 bits whatever the session's format is.
    let mut session = connected(ClientConfig {
        pixel_format: Some(RGB565),
        ..ClientConfig::default()
    });

    // Raw (0), then red, green, blue and alpha: half and a fifth transparent, opaque, and two that
    // no multiplying gives: a colour with no alpha, and one above its alpha.
    let data = [
        0, 0, 0, 0, 64, 32, 0, 128, 51, 102, 204, 204, 1, 2, 3, 255, 9, 9, 9, 0, 200, 100, 50, 100,
    ];
    session
        .receive(&update([0, 0, 5, 1], CURSOR_WITH_ALPHA, &data))
        .unwrap();

    // 64 / 128 of 255 is 127.5, 32 / 128 is 63.75, and 51 / 204, 102 / 204 are 63.75, 127.5.
    let rgba = vec![
        128, 64, 0, 128, 64, 128, 255, 204, 1, 2, 3, 255, 0, 0, 0, 0, 255, 255, 128, 100,
    ];
    assert_eq!(
        drain_events(&mut session),
        [
            Event::UpdateStarted,
            Event::Cursor(Some(Cursor {
                width: 5,
                height: 1,
                hotspot_x: 0,
                hotspot_y: 0,
                rgba,
            })),
            Event::UpdateComplete
        ]
    );
}

#[test]
fn moves_a_hotspot_outside_the_cursor_to_its_nearest_pixel() {
    // Raw (0), then 4 x 2 transparent pixels.
    let data = [0; 4 + 4 * 2 * 4];
    let cases = [
        ([4, 0], (3, 0)),
        ([1, 2], (1, 1)),
        ([60000, 60000], (3, 1)),
        ([3, 1], (3, 1)),
    ];
    for ([x, y], expected) in cases {
        let mut session = connected(ClientConfig::default());

        session
            .receive(&update([x, y, 4, 2], CURSOR_WITH_ALPHA, &data))
            .unwrap();

        let events = drain_events(&mut session);
        let [Event::UpdateStarted, Event::Cursor(Some(cursor)), ..] = &events[..] else {
            panic!("expected a cursor first, got {events:?}");
        };
        assert_eq!((cursor.hotspot_x, cursor.hotspot_y), expected, "({x}, {y})");
    }
}

#[test]
fn refuses_a_cursor_larger_than_the_limit_before_its_data_arrives() {
    let small = Limits {
        max_cursor_side: 16,
        ..Limits::default()
    };
    let cases = [
        (Limits::default(), [257, 1], "cursor-width", 257, 256),
        (Limits::default(), [1, 257], "cursor-height", 257, 256),
        (Limits::default(), [0, 0xffff], "cursor-height", 0xffff, 256),
        (small, [17, 16], "cursor-width", 17, 16),
    ];
    for encoding in [CURSOR, CURSOR_WITH_ALPHA] {
        for (limits, [width, height], field, length, max) in cases {
            let mut session = connected(ClientConfig {
                limits,
                ..ClientConfig::default()
            });

            let result = session.receive(&update([0, 0, width, height], encoding, &[]));

            assert_eq!(
                result,
                Err(Error::Message(MessageError::LimitExceeded {
                    field,
                    length,
                    max
                })),
                "{encoding}"
            );
        }
        let mut session = connected(ClientConfig::default());
        assert_eq!(
            session.receive(&update([0, 0, 256, 256], encoding, &[])),
            Ok(())
        );
        assert_eq!(drain_events(&mut session), [Event::UpdateStarted]);
    }
}

#[test]
fn refuses_an_encoding_other_than_raw_inside_a_cursor_with_alpha() {
    for size in [[16, 16], [0, 0]] {
        let mut session = connected(ClientConfig::default());

        // ZRLE (16). None of its data is fed.
        let result = session.receive(&update(
            [0, 0, size[0], size[1]],
            CURSOR_WITH_ALPHA,
            &[0, 0, 0, 16],
        ));

        assert_eq!(
            result,
            Err(Error::Message(MessageError::UnsupportedEncoding {
                encoding: 16
            }))
        );
    }
}

#[test]
fn reports_no_cursor_for_one_without_pixels() {
    // Cursor sends nothing for one, and Cursor With Alpha only its encoding, Raw (0).
    for (encoding, data) in [(CURSOR, &[][..]), (CURSOR_WITH_ALPHA, &[0, 0, 0, 0])] {
        for [width, height] in [[0, 0], [0, 5], [9, 0]] {
            let mut session = connected(ClientConfig::default());

            session
                .receive(&update([0, 0, width, height], encoding, data))
                .unwrap();

            assert_eq!(
                drain_events(&mut session),
                [
                    Event::UpdateStarted,
                    Event::Cursor(None),
                    Event::UpdateComplete
                ],
                "{encoding}, {width}x{height}"
            );
        }
    }
}

#[test]
fn gives_the_same_cursors_wherever_the_bytes_are_split() {
    let mask = [0xff, 0x80];
    let bytes = [
        update([0, 0, 9, 1], CURSOR, &[&[7; 9 * 4][..], &mask].concat()),
        update(
            [0, 0, 9, 1],
            CURSOR_WITH_ALPHA,
            &[&[0; 4][..], &[255; 9 * 4]].concat(),
        ),
        update([0, 0, 0, 0], CURSOR, &[]),
        update([0, 0, 0, 0], CURSOR_WITH_ALPHA, &[0; 4]),
    ]
    .concat();
    let mut whole = connected(ClientConfig::default());
    whole.receive(&bytes).unwrap();
    let expected = drain_events(&mut whole);
    assert_eq!(expected.len(), 12);

    for at in 0..bytes.len() {
        let mut session = connected(ClientConfig::default());
        session.receive(&bytes[..at]).unwrap();
        session.receive(&bytes[at..]).unwrap();
        assert_eq!(drain_events(&mut session), expected, "split at {at}");
    }
}

#[test]
fn refuses_a_cursor_the_host_did_not_ask_for() {
    for encoding in [CURSOR, CURSOR_WITH_ALPHA] {
        let mut session = connected(ClientConfig {
            cursor: false,
            ..ClientConfig::default()
        });

        let result = session.receive(&update([0, 0, 0, 0], encoding, &[0, 0, 0, 0]));

        assert_eq!(
            result,
            Err(Error::Message(MessageError::UnsupportedEncoding {
                encoding
            }))
        );
    }
}

#[test]
fn leaves_the_framebuffer_as_it_is() {
    let mut session = ClientSession::new(ClientConfig::default());
    session.receive(TIGERVNC_CURSOR).unwrap();
    let events = drain_events(&mut session);
    let Some(Event::Connected(desktop)) = events.first() else {
        panic!("expected Connected first");
    };
    let screen = |events: &mut dyn Iterator<Item = &Event>| {
        let mut framebuffer = Framebuffer::new(desktop.width, desktop.height, desktop.pixel_format);
        events.for_each(|e| framebuffer.apply(e));
        framebuffer.pixels().to_vec()
    };

    let with = screen(&mut events.iter());
    let without = screen(&mut events.iter().filter(|e| !matches!(e, Event::Cursor(_))));

    assert!(with == without);
}
