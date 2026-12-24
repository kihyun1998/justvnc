//! Cursor shapes, decoded to RGBA with straight alpha.

use justvnc_proto::{PixelFormat, Rect, encoding};

use crate::{DecodeError, check_length, pixel_value};

/// Decodes the framed data of a Cursor rectangle into red, green, blue and alpha, one byte each,
/// for each of its `rect.width * rect.height` pixels, row by row from the top left. The colours
/// are not multiplied by alpha.
pub fn decode(
    rect: Rect,
    encoding: i32,
    data: &[u8],
    format: &PixelFormat,
) -> Result<Vec<u8>, DecodeError> {
    let (width, height) = (usize::from(rect.width), usize::from(rect.height));
    match encoding {
        encoding::CURSOR => {
            if !format.is_valid() || !format.true_colour {
                return Err(DecodeError::Unsupported(
                    "cursor in a pixel format that is colour-mapped or not valid",
                ));
            }
            let pixels = width * height * format.bytes_per_pixel();
            check_length(data, pixels + width.div_ceil(8) * height)?;
            let (pixels, mask) = data.split_at(pixels);
            Ok(masked(width, pixels, mask, format))
        }
        encoding::CURSOR_WITH_ALPHA => {
            check_length(data, width * height * 4)?;
            Ok(with_alpha(data))
        }
        _ => Err(DecodeError::UnsupportedEncoding { encoding }),
    }
}

fn masked(width: usize, pixels: &[u8], mask: &[u8], format: &PixelFormat) -> Vec<u8> {
    let mask_row = width.div_ceil(8);
    let components = [
        (format.red_max, format.red_shift),
        (format.green_max, format.green_shift),
        (format.blue_max, format.blue_shift),
    ];
    pixels
        .chunks_exact(format.bytes_per_pixel())
        .enumerate()
        .flat_map(|(i, pixel)| {
            let (x, y) = (i % width, i / width);
            if mask[y * mask_row + x / 8] & (0x80 >> (x % 8)) == 0 {
                return [0; 4];
            }
            let value = pixel_value(pixel, format);
            let [red, green, blue] = components.map(|(max, shift)| to_8_bits(value >> shift, max));
            [red, green, blue, 255]
        })
        .collect()
}

fn with_alpha(data: &[u8]) -> Vec<u8> {
    let (pixels, _) = data.as_chunks::<4>();
    pixels
        .iter()
        .flat_map(|&[red, green, blue, alpha]| {
            if alpha == 0 {
                return [0; 4];
            }
            let [red, green, blue] = [red, green, blue].map(|colour| {
                let (colour, alpha) = (u32::from(colour), u32::from(alpha));
                ((colour * 255 + alpha / 2) / alpha).min(255) as u8
            });
            [red, green, blue, alpha]
        })
        .collect()
}

fn to_8_bits(value: u32, max: u16) -> u8 {
    let max = u32::from(max);
    let value = value & max;
    ((value * 255 + max / 2) / max.max(1)) as u8
}
