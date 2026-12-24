use justvnc_decode::{DecodeError, cursor};
use justvnc_proto::{PixelFormat, Rect, encoding};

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

const RECT: Rect = Rect {
    x: 0,
    y: 0,
    width: 9,
    height: 2,
};

#[test]
fn refuses_data_of_the_wrong_length() {
    // 9 x 2 pixels of 4 bytes, and for Cursor two mask bytes per row.
    for (encoding, expected) in [(encoding::CURSOR, 76), (encoding::CURSOR_WITH_ALPHA, 72)] {
        for actual in [expected - 1, expected + 1] {
            assert_eq!(
                cursor::decode(RECT, encoding, &vec![0; actual], &XRGB),
                Err(DecodeError::WrongLength { expected, actual })
            );
        }
        assert!(cursor::decode(RECT, encoding, &vec![0; expected], &XRGB).is_ok());
    }
}

#[test]
fn refuses_a_pixel_format_it_cannot_read_colours_from() {
    let colour_mapped = PixelFormat {
        true_colour: false,
        ..XRGB
    };
    let not_valid = PixelFormat {
        blue_shift: 38,
        ..XRGB
    };
    for format in [colour_mapped, not_valid] {
        let result = cursor::decode(RECT, encoding::CURSOR, &[0; 76], &format);

        assert!(
            matches!(result, Err(DecodeError::Unsupported(_))),
            "{result:?}"
        );
    }
}
