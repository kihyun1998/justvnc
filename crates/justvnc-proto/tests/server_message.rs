use justvnc_proto::extended_clipboard::ExtendedCutText;
use justvnc_proto::server_message::{Framed, ServerMessageReader};
use justvnc_proto::{Limits, MessageError, PixelFormat, Rect, Screen};

const XRGB: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    true_colour: true,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 16,
    green_shift: 8,
    blue_shift: 0,
};

/// LastRect (-224) as a rectangle header: position and size are ignored.
const LAST_RECT: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x20];

#[test]
fn reads_0xffff_as_a_count_for_a_client_that_did_not_offer_last_rect() {
    // A Proxy whose Viewer did not offer LastRect frames 0xFFFF as 65535 rectangles.
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    let result = reader.next(&[0, 0, 0xff, 0xff]);

    assert_eq!(
        result,
        Err(MessageError::LimitExceeded {
            field: "number-of-rectangles",
            length: 65535,
            max: 16384
        })
    );
}

#[test]
fn refuses_a_tight_fill_wider_than_2048_and_past_the_size_limits() {
    let next = |width: u16, height: u16| {
        let mut reader = ServerMessageReader::new(&XRGB, 65535, 65535, Limits::default());
        let ([w0, w1], [h0, h1]) = (width.to_be_bytes(), height.to_be_bytes());
        reader.next(&[
            0, 0, 0, 1, 0, 0, 0, 0, w0, w1, h0, h1, 0, 0, 0, 7, 0x80, 1, 2, 3,
        ])
    };
    let past = |field| {
        Err(MessageError::LimitExceeded {
            field,
            length: 8193,
            max: 8192,
        })
    };

    assert_eq!(next(8193, 1), past("framebuffer-width"));
    assert_eq!(next(2049, 8193), past("framebuffer-height"));
    assert!(matches!(next(8192, 8192), Ok(Some(_))));
    assert!(matches!(next(2048, 8193), Ok(Some(_))));
}

#[test]
fn ends_an_update_at_last_rect_only_when_it_was_offered() {
    let update = [&[0, 0, 0, 3][..], &LAST_RECT].concat();
    let mut with = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_last_rect();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    // rfbproto: a client that offered LastRect stops at it, whatever the count said.
    assert_eq!(with.next(&update), Ok(Some((Framed::UpdateEnd, 16))));
    assert_eq!(
        without.next(&update),
        Err(MessageError::UnsupportedEncoding { encoding: -224 })
    );
}

#[test]
fn frames_the_header_of_an_update_by_itself_only_for_a_caller_that_asked() {
    let update = [&[0, 0, 0, 1][..], &RAW_1X1, &[1, 2, 3, 0]].concat();
    let mut with = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_update_start();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());
    let rectangle = Framed::Rectangle {
        rect: Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
        encoding: 0,
        data: vec![1, 2, 3, 0],
    };

    for end in 0..4 {
        assert_eq!(with.next(&update[..end]), Ok(None), "cut at {end}");
    }
    assert_eq!(with.next(&update[..4]), Ok(Some((Framed::UpdateStart, 4))));
    for end in 4..update.len() {
        assert_eq!(with.next(&update[4..end]), Ok(None), "cut at {end}");
    }
    assert_eq!(
        with.next(&update[4..]),
        Ok(Some((rectangle.clone(), update.len() - 4)))
    );
    assert_eq!(with.next(&[]), Ok(Some((Framed::UpdateEnd, 0))));

    assert_eq!(without.next(&update[..4]), Ok(None));
    assert_eq!(without.next(&update), Ok(Some((rectangle, update.len()))));
}

#[test]
fn frames_the_header_by_itself_whatever_the_update_holds_and_none_it_refuses() {
    let reader = || ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_update_start();
    let started = Ok(Some((Framed::UpdateStart, 4)));

    let mut empty = reader();
    assert_eq!(empty.next(&[0, 0, 0, 0]), started);
    assert_eq!(empty.next(&[]), Ok(Some((Framed::UpdateEnd, 0))));

    let mut until_last_rect = reader().with_last_rect();
    assert_eq!(until_last_rect.next(&[0, 0, 0xff, 0xff]), started);
    assert_eq!(
        until_last_rect.next(&LAST_RECT),
        Ok(Some((Framed::UpdateEnd, 12)))
    );

    // 16385 rectangles, one more than the limit.
    assert_eq!(
        reader().next(&[0, 0, 0x40, 1]),
        Err(MessageError::LimitExceeded {
            field: "number-of-rectangles",
            length: 16385,
            max: 16384
        })
    );
}

const BGR233: PixelFormat = PixelFormat {
    bits_per_pixel: 8,
    depth: 8,
    red_max: 7,
    green_max: 7,
    blue_max: 3,
    red_shift: 0,
    green_shift: 3,
    blue_shift: 6,
    ..XRGB
};

/// A one-pixel Raw rectangle header at (0, 0).
const RAW_1X1: [u8; 12] = [0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0];

fn frame_all(reader: &mut ServerMessageReader, mut buf: &[u8]) -> Vec<(Framed, usize)> {
    let mut out = Vec::new();
    while let Some((framed, used)) = reader.next(buf).unwrap() {
        buf = &buf[used..];
        out.push((framed, used));
        if buf.is_empty() && out.last().map(|(f, _)| f) == Some(&Framed::UpdateEnd) {
            break;
        }
    }
    out
}

#[test]
fn takes_a_new_pixel_format_from_the_next_message_on() {
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());
    // An update of two rectangles is under way in 32-bit pixels when the format changes.
    let first = [&[0, 0, 0, 2][..], &RAW_1X1, &[1, 2, 3, 0]].concat();
    assert_eq!(frame_all(&mut reader, &first).len(), 1);

    reader.set_pixel_format(&BGR233);
    let rest = [&RAW_1X1[..], &[4, 5, 6, 0]].concat();
    let next_update = [&[0, 0, 0, 1][..], &RAW_1X1, &[7]].concat();

    let framed = frame_all(&mut reader, &[rest, next_update].concat());
    let pixels: Vec<Vec<u8>> = framed
        .into_iter()
        .filter_map(|(f, _)| match f {
            Framed::Rectangle { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(pixels, [vec![4, 5, 6, 0], vec![7]]);
}

#[test]
fn takes_last_rect_from_the_next_message_on() {
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());
    reader.set_last_rect(true);
    let update = [&[0, 0, 0xff, 0xff][..], &LAST_RECT].concat();

    assert_eq!(reader.next(&update), Ok(Some((Framed::UpdateEnd, 16))));

    reader.set_last_rect(false);
    assert_eq!(
        reader.next(&update),
        Err(MessageError::LimitExceeded {
            field: "number-of-rectangles",
            length: 65535,
            max: 16384
        })
    );
}

#[test]
fn takes_no_change_between_a_header_framed_by_itself_and_its_rectangles() {
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_update_start();
    let started = Ok(Some((Framed::UpdateStart, 4)));
    assert_eq!(reader.next(&[0, 0, 0, 2]), started);

    reader.set_pixel_format(&BGR233);
    reader.set_last_rect(true);

    let pixel = [&RAW_1X1[..], &[4, 5, 6, 0]].concat();
    assert!(matches!(reader.next(&pixel), Ok(Some((_, 16)))));
    assert_eq!(
        reader.next(&LAST_RECT),
        Err(MessageError::UnsupportedEncoding { encoding: -224 })
    );
    assert!(matches!(reader.next(&pixel), Ok(Some((_, 16)))));
    assert_eq!(reader.next(&[]), Ok(Some((Framed::UpdateEnd, 0))));

    assert_eq!(reader.next(&[0, 0, 0xff, 0xff]), started);
    let pixel = [&RAW_1X1[..], &[7]].concat();
    assert!(matches!(reader.next(&pixel), Ok(Some((_, 13)))));
}

#[test]
fn frames_a_negative_cut_text_length_only_when_extended_clipboard_was_offered() {
    // A notify that lists text: length -4, then the flags.
    let notify = [3, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 0x08, 0, 0, 1];
    let mut with =
        ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_extended_clipboard();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    assert_eq!(
        with.next(&notify),
        Ok(Some((
            Framed::ExtendedCutText(ExtendedCutText::Notify { formats: 1 }),
            12
        )))
    );
    assert_eq!(
        without.next(&notify),
        Err(MessageError::LimitExceeded {
            field: "cut-text-length",
            length: 0xffff_fffc,
            max: 1024 * 1024
        })
    );
}

#[test]
fn frames_cut_text_over_the_limit_only_for_a_caller_that_drops_it() {
    let limits = Limits {
        max_cut_text_length: 4,
        ..Limits::default()
    };
    let mut with = ServerMessageReader::new(&XRGB, 64, 64, limits).with_oversized_cut_text();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, limits);
    let exceeded = |length| {
        Err(MessageError::LimitExceeded {
            field: "cut-text-length",
            length,
            max: 4,
        })
    };

    let one_over = [3, 0, 0, 0, 0, 0, 0, 5];
    assert_eq!(
        with.next(&one_over),
        Ok(Some((Framed::OversizedCutText { left: 5 }, 8)))
    );
    assert_eq!(without.next(&one_over), exceeded(5));

    let longest = [3, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
    assert_eq!(
        with.next(&longest),
        Ok(Some((Framed::OversizedCutText { left: 0x7fff_ffff }, 8)))
    );
    let lowest_negative = [3, 0, 0, 0, 0x80, 0, 0, 0];
    assert_eq!(with.next(&lowest_negative), exceeded(0x8000_0000));
}

#[test]
fn frames_extended_desktop_size_only_when_it_was_offered() {
    // One rectangle: another client's change (reason 2, status 0) to 800x600, encoding -308. Then
    // one screen and its padding: id 0x6b8b4567, at (1, 2), 799x598, flags 0x80000001.
    let update = [
        0, 0, 0, 1, 0, 2, 0, 0, 0x03, 0x20, 0x02, 0x58, 0xff, 0xff, 0xfe, 0xcc, 1, 0, 0, 0, 0x6b,
        0x8b, 0x45, 0x67, 0, 1, 0, 2, 0x03, 0x1f, 0x02, 0x56, 0x80, 0, 0, 1,
    ];
    let mut with =
        ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_extended_desktop_size();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    let framed = |resized| {
        Ok(Some((
            Framed::ExtendedDesktopSize {
                width: 800,
                height: 600,
                resized,
                screens: vec![Screen {
                    id: 0x6b8b_4567,
                    rect: Rect {
                        x: 1,
                        y: 2,
                        width: 799,
                        height: 598,
                    },
                    flags: 0x8000_0001,
                }],
                requested: false,
            },
            36,
        )))
    };
    assert_eq!(with.next(&update), framed(true));
    assert_eq!(with.next(&[]), Ok(Some((Framed::UpdateEnd, 0))));
    assert_eq!(with.next(&update), framed(false), "the same size again");
    assert_eq!(
        without.next(&update),
        Err(MessageError::UnsupportedEncoding { encoding: -308 })
    );
}

#[test]
fn frames_a_qemu_extended_key_event_rectangle_only_when_it_was_offered() {
    // One rectangle of encoding -258, which has no data. Its position and its 720x400, larger than
    // this framebuffer, mean nothing.
    let update = [
        0, 0, 0, 1, 0, 3, 0, 4, 0x02, 0xd0, 0x01, 0x90, 0xff, 0xff, 0xfe, 0xfe,
    ];
    let mut with =
        ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_qemu_extended_key_event();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    assert_eq!(
        with.next(&update),
        Ok(Some((Framed::QemuExtendedKeyEvent, 16)))
    );
    assert_eq!(with.next(&[]), Ok(Some((Framed::UpdateEnd, 0))));
    assert_eq!(
        without.next(&update),
        Err(MessageError::UnsupportedEncoding { encoding: -258 })
    );
}

#[test]
fn frames_the_end_of_continuous_updates_only_when_it_was_offered() {
    let bytes = [150, 2];
    let mut with =
        ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_continuous_updates();
    let mut without = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_fence();

    assert_eq!(
        with.next(&bytes),
        Ok(Some((Framed::EndOfContinuousUpdates, 1)))
    );
    assert_eq!(
        without.next(&bytes),
        Err(MessageError::UnsupportedMessage { message_type: 150 })
    );
}

/// ServerFence as rfbproto lays it out: type 248, 3 bytes of padding, the flags, the payload's
/// length and the payload.
fn fence(flags: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u8;
    [
        &[248, 0xaa, 0xbb, 0xcc][..],
        &flags.to_be_bytes(),
        &[length],
        payload,
    ]
    .concat()
}

#[test]
fn frames_a_fence_only_when_it_was_offered() {
    let bytes = fence(0x8000_0005, &[0x11, 0x22]);
    let mut with = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_fence();
    let mut without =
        ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_continuous_updates();

    for end in 0..bytes.len() {
        assert_eq!(with.next(&bytes[..end]), Ok(None), "cut at {end}");
    }
    let framed = Framed::Fence {
        flags: 0x8000_0005,
        payload: vec![0x11, 0x22],
    };
    assert_eq!(
        with.next(&[&bytes[..], &[2]].concat()),
        Ok(Some((framed, 11)))
    );
    assert_eq!(
        without.next(&bytes),
        Err(MessageError::UnsupportedMessage { message_type: 248 })
    );
}

#[test]
fn refuses_a_fence_payload_over_64_bytes_before_it_arrives() {
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default()).with_fence();

    let longest = Framed::Fence {
        flags: 0,
        payload: vec![7; 64],
    };
    assert_eq!(reader.next(&fence(0, &[7; 64])), Ok(Some((longest, 73))));
    assert_eq!(
        reader.next(&fence(0, &[7; 65])[..9]),
        Err(MessageError::LimitExceeded {
            field: "fence-length",
            length: 65,
            max: 64
        })
    );
}

#[test]
fn encodes_bell_and_server_cut_text_as_they_are_framed() {
    let text = justvnc_proto::CutText::from_latin1(b"caf\xe9".to_vec());
    let mut bytes = justvnc_proto::server_message::bell().to_vec();
    bytes.extend(justvnc_proto::server_message::server_cut_text(&text));
    let mut reader = ServerMessageReader::new(&XRGB, 64, 64, Limits::default());

    assert_eq!(reader.next(&bytes), Ok(Some((Framed::Bell, 1))));
    assert_eq!(
        reader.next(&bytes[1..]),
        Ok(Some((Framed::CutText(text), 12)))
    );
}
