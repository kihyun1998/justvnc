//! The zlib streams of Extended Clipboard: each *provide* is one of its own.

use std::io::{ErrorKind, Read, Write};

use flate2::Compression;
use flate2::bufread::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::DecodeError;

/// Inflates the first format of a *provide*: a U32 size, then that many bytes. `None` where the
/// size is over `max`. The rest of the stream is not read, so it may be finished or not.
pub fn inflate_first(zlib: &[u8], max: u32) -> Result<Option<Vec<u8>>, DecodeError> {
    let mut stream = ZlibDecoder::new(zlib);
    let mut size = [0; 4];
    read(&mut stream, &mut size)?;
    let size = u32::from_be_bytes(size);
    if size > max {
        return Ok(None);
    }
    let mut content = vec![0; size as usize];
    read(&mut stream, &mut content)?;
    Ok(Some(content))
}

fn read(stream: &mut ZlibDecoder<&[u8]>, out: &mut [u8]) -> Result<(), DecodeError> {
    stream.read_exact(out).map_err(|error| {
        DecodeError::CorruptClipboard(match error.kind() {
            ErrorKind::UnexpectedEof => "zlib stream ends early",
            _ => "zlib stream is invalid",
        })
    })
}

/// Deflates a *provide* of one format holding `content`: its size as a U32, then its bytes. The
/// stream ends with a sync flush and is not finished.
///
/// # Panics
///
/// If `content` is longer than `u32::MAX` bytes.
pub fn deflate_one(content: &[u8]) -> Vec<u8> {
    let size = u32::try_from(content.len()).expect("the content fits a U32 size");
    let mut stream = ZlibEncoder::new(Vec::new(), Compression::default());
    stream
        .write_all(&size.to_be_bytes())
        .and_then(|()| stream.write_all(content))
        .and_then(|()| stream.flush())
        .expect("writing to a Vec does not fail");
    std::mem::take(stream.get_mut())
}
