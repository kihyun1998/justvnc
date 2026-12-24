//! Pixel decoding for RFB encodings and cursor shapes, and the zlib streams of Extended Clipboard.

pub mod clipboard;
pub mod cursor;
mod tight;
mod zrle;

use justvnc_proto::{PixelFormat, Rect, encoding};

use crate::tight::TightDecoder;
use crate::zrle::ZrleDecoder;

/// Why a framed rectangle or clipboard text could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// No decoder exists for this encoding.
    UnsupportedEncoding { encoding: i32 },
    /// The framed data does not have the size the encoding requires.
    WrongLength { expected: usize, actual: usize },
    /// The data breaks the encoding's rules, as described.
    Corrupt(&'static str),
    /// The data uses a part of the encoding not supported yet, as named.
    Unsupported(&'static str),
    /// Extended Clipboard data that is not what its message says, as described.
    CorruptClipboard(&'static str),
}

/// Turns framed rectangles into pixels. Holds the state some encodings keep across a connection.
#[derive(Debug)]
pub struct Decoder {
    zrle: ZrleDecoder,
    tight: TightDecoder,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Self {
        Self {
            zrle: ZrleDecoder::new(),
            tight: TightDecoder::new(),
        }
    }

    /// Decodes one framed rectangle into `rect.width * rect.height` pixels in `format`, row by
    /// row from the top left. Rectangles must arrive in the order the server sent them.
    pub fn decode(
        &mut self,
        rect: Rect,
        encoding: i32,
        data: &[u8],
        format: &PixelFormat,
    ) -> Result<Vec<u8>, DecodeError> {
        if !format.is_valid() {
            return Err(DecodeError::Unsupported("pixel format is not valid"));
        }
        match encoding {
            encoding::RAW => {
                let expected =
                    usize::from(rect.width) * usize::from(rect.height) * format.bytes_per_pixel();
                check_length(data, expected)?;
                Ok(data.to_vec())
            }
            encoding::ZRLE => self.zrle.decode(rect, data, format),
            encoding::TIGHT => self.tight.decode(rect, data, format),
            _ => Err(DecodeError::UnsupportedEncoding { encoding }),
        }
    }
}

fn check_length(data: &[u8], expected: usize) -> Result<(), DecodeError> {
    if data.len() != expected {
        return Err(DecodeError::WrongLength {
            expected,
            actual: data.len(),
        });
    }
    Ok(())
}

/// The pixel value in the wire bytes `unit` of `format`.
fn pixel_value(unit: &[u8], format: &PixelFormat) -> u32 {
    let bytes = format.bytes_per_pixel();
    unit[..bytes].iter().enumerate().fold(0, |acc, (i, &b)| {
        let shift = if format.big_endian {
            8 * (bytes - 1 - i)
        } else {
            8 * i
        };
        acc | u32::from(b) << shift
    })
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedEncoding { encoding } => {
                write!(f, "no decoder for encoding {encoding}")
            }
            Self::WrongLength { expected, actual } => {
                write!(f, "rectangle data is {actual} bytes, expected {expected}")
            }
            Self::Corrupt(what) => write!(f, "corrupt rectangle data: {what}"),
            Self::Unsupported(what) => write!(f, "not supported: {what}"),
            Self::CorruptClipboard(what) => write!(f, "corrupt clipboard data: {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}
