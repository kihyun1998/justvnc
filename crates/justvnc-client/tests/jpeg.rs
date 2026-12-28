//! Tight JPEG, with the `jpeg` feature on.
#![cfg(feature = "jpeg")]

mod common;

use common::connected;
use justvnc_client::{ClientConfig, ClientSession, Encoding, Event, Rect, Rectangle};

/// TigerVNC (256x128) answering two full updates of `make_zrle_image.py`'s image in Tight, with
/// JPEG quality level 8 (-24) offered: each update holds two JPEG rectangles and a fill.
const SERVER: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none-tight-jpeg.server.bin");
const CLIENT: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none-tight-jpeg.client.bin");
/// The same JPEG rectangles decoded by Pillow's libjpeg (`interop/tight_jpeg_reference.py`):
/// x, y, width, height as U16, then red, green, blue bytes.
const LIBJPEG: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none-tight-jpeg.libjpeg.bin");

struct Reference {
    rect: Rect,
    rgb: Vec<u8>,
}

fn libjpeg_rectangles() -> Vec<Reference> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < LIBJPEG.len() {
        let field = |i: usize| u16::from_be_bytes([LIBJPEG[at + i], LIBJPEG[at + i + 1]]);
        let rect = Rect {
            x: field(0),
            y: field(2),
            width: field(4),
            height: field(6),
        };
        let len = usize::from(rect.width) * usize::from(rect.height) * 3;
        out.push(Reference {
            rect,
            rgb: LIBJPEG[at + 8..at + 8 + len].to_vec(),
        });
        at += 8 + len;
    }
    out
}

/// Red, green and blue of each pixel in TigerVNC's format: 32 bpp little-endian 0x00RRGGBB.
fn rgb(pixels: &[u8]) -> Vec<u8> {
    pixels
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|p| [p[2], p[1], p[0]])
        .collect()
}

#[test]
fn decodes_tigervncs_jpeg_as_libjpeg_does() {
    let mut session = ClientSession::new(ClientConfig::default());

    session.receive(SERVER).unwrap();
    let whole = Rect {
        x: 0,
        y: 0,
        width: 256,
        height: 128,
    };
    session.request_update(false, whole);
    session.request_update(false, whole);

    let transmit = common::drain_transmit(&mut session);
    assert_eq!(
        common::without_set_encodings(&transmit, 14),
        common::without_set_encodings(CLIENT, 14)
    );
    let references = libjpeg_rectangles();
    let decoded: Vec<Rectangle> = std::iter::from_fn(|| session.poll_event())
        .filter_map(|e| match e {
            Event::Rectangle(r) if references.iter().any(|j| j.rect == r.rect) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(decoded.len(), references.len());
    for (ours, theirs) in decoded.iter().zip(&references) {
        assert_eq!(ours.rect, theirs.rect);
        let ours = rgb(&ours.pixels);
        let diffs: Vec<u8> = ours
            .iter()
            .zip(&theirs.rgb)
            .map(|(a, b)| a.abs_diff(*b))
            .collect();
        let max = *diffs.iter().max().unwrap();
        let mean = diffs.iter().map(|&d| f64::from(d)).sum::<f64>() / diffs.len() as f64;
        // Measured against libjpeg: max 2, mean 0.02 (IDCT and upsampling rounding). The JPEG
        // loss itself, against the Raw picture, is mean 1.5 to 2.6 and max 28.
        assert!(
            max <= 3 && mean <= 0.1,
            "{:?}: max {max}, mean {mean:.3} from libjpeg",
            theirs.rect
        );
    }
}

fn set_encodings(config: ClientConfig) -> Vec<i32> {
    let mut session = ClientSession::new(config);
    first_set_encodings(&mut session)
}

fn first_set_encodings(session: &mut ClientSession) -> Vec<i32> {
    // Up to the end of ServerInit; SetEncodings follows the 14 handshake bytes it sends.
    let start = 12 + 1 + usize::from(SERVER[12]) + 4;
    let name = u32::from_be_bytes(SERVER[start + 20..start + 24].try_into().unwrap()) as usize;
    session.receive(&SERVER[..start + 24 + name]).unwrap();
    encodings_in(&common::drain_transmit(session)[14..])
}

/// The list in `message`, one SetEncodings (RFC 6143 7.5.2) and nothing else.
fn encodings_in(message: &[u8]) -> Vec<i32> {
    let (header, list) = message.split_at(4);
    assert_eq!(header, [2, 0, 0, (list.len() / 4) as u8]);
    list.as_chunks::<4>()
        .0
        .iter()
        .map(|e| i32::from_be_bytes(*e))
        .collect()
}

#[test]
fn asks_for_jpeg_quality_8_by_default_and_none_when_unset() {
    let default = set_encodings(ClientConfig::default());
    let unset = set_encodings(ClientConfig {
        jpeg_quality: None,
        ..ClientConfig::default()
    });

    // rfbproto: quality levels run from -32 (0) to -23 (9).
    assert_eq!(default.last(), Some(&-24));
    assert!(!unset.iter().any(|e| (-32..=-23).contains(e)), "{unset:?}");
}

#[test]
fn asks_for_a_jpeg_quality_only_with_tight() {
    let choosing = |encodings| {
        set_encodings(ClientConfig {
            encodings,
            jpeg_quality: Some(5),
            ..ClientConfig::default()
        })
    };

    let without = choosing(vec![Encoding::Zrle, Encoding::Raw]);
    let with = choosing(vec![Encoding::Raw, Encoding::Tight]);

    // rfbproto: quality levels run from -32 (0) to -23 (9).
    assert!(
        !without.iter().any(|e| (-32..=-23).contains(e)),
        "{without:?}"
    );
    assert_eq!(with.last(), Some(&-27));
}

#[test]
fn asks_for_another_jpeg_quality_during_the_session() {
    let mut session = connected(ClientConfig::default());
    let first = set_encodings(ClientConfig::default());
    let but_quality = &first[..first.len() - 1];

    // rfbproto: quality levels run from -32 (0) to -23 (9).
    for (level, number) in [(0, -32), (9, -23), (3, -29)] {
        session.set_jpeg_quality(Some(level));

        assert_eq!(
            encodings_in(&common::drain_transmit(&mut session)),
            [but_quality, &[number]].concat()
        );
    }
    session.set_jpeg_quality(None);
    assert_eq!(
        encodings_in(&common::drain_transmit(&mut session)),
        but_quality
    );
}

#[test]
fn sends_no_list_where_the_jpeg_quality_changes_nothing() {
    let mut session = connected(ClientConfig {
        jpeg_quality: Some(9),
        ..ClientConfig::default()
    });
    let mut without_tight = connected(ClientConfig {
        encodings: vec![Encoding::Zrle],
        ..ClientConfig::default()
    });

    session.set_jpeg_quality(Some(9));
    session.set_jpeg_quality(Some(200));
    without_tight.set_jpeg_quality(Some(1));

    assert_eq!(common::drain_transmit(&mut session), []);
    assert_eq!(common::drain_transmit(&mut without_tight), []);
}

#[test]
fn asks_for_the_jpeg_quality_set_during_the_login_in_the_first_list() {
    let mut session = ClientSession::new(ClientConfig::default());

    session.set_jpeg_quality(Some(2));

    assert_eq!(
        first_set_encodings(&mut session),
        set_encodings(ClientConfig {
            jpeg_quality: Some(2),
            ..ClientConfig::default()
        })
    );
}

const EXTENDED_CLIPBOARD: i32 = 0xc0a1_e5ce_u32 as i32;

#[test]
fn goes_on_listing_extended_clipboard_once_it_was_listed() {
    let mut session = connected(ClientConfig::default());
    session.set_clipboard(false);

    session.set_jpeg_quality(Some(1));

    let encodings = encodings_in(&common::drain_transmit(&mut session));
    assert!(encodings.contains(&EXTENDED_CLIPBOARD), "{encodings:?}");
}

#[test]
fn does_not_list_extended_clipboard_with_a_new_quality_while_the_clipboard_was_never_on() {
    let mut session = connected(ClientConfig {
        clipboard: false,
        ..ClientConfig::default()
    });

    session.set_jpeg_quality(Some(1));

    let encodings = encodings_in(&common::drain_transmit(&mut session));
    assert!(!encodings.contains(&EXTENDED_CLIPBOARD), "{encodings:?}");
}
