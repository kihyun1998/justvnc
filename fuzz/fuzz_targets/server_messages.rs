//! Frames arbitrary bytes as the server's messages after ServerInit.
//!
//! Input: PIXEL_FORMAT (16 bytes), framebuffer width and height (U16 each), two flags bytes, then
//! the message stream. The first byte's bits: bit 0, LastRect offered; bit 1, Extended Clipboard
//! offered; bit 2, Cursor and Cursor With Alpha offered; bit 3, ExtendedDesktopSize offered; bit 4,
//! Fence offered; bit 5, ContinuousUpdates offered; bit 6, ServerCutText over the limit accepted;
//! bit 7, QEMU Extended Key Event offered. The second's: bit 0, an update's header framed by itself.
#![no_main]

use justvnc_proto::server_message::{Framed, ServerMessageReader};
use justvnc_proto::{Limits, PixelFormat};
use libfuzzer_sys::fuzz_target;

const HEAD: usize = PixelFormat::LEN + 2 + 2 + 2;

fn reader(head: &[u8; HEAD]) -> ServerMessageReader {
    let format = PixelFormat::from_bytes(head[..PixelFormat::LEN].try_into().unwrap());
    let width = u16::from_be_bytes([head[16], head[17]]);
    let height = u16::from_be_bytes([head[18], head[19]]);
    let mut reader = ServerMessageReader::new(&format, width, height, Limits::default());
    if head[20] & 1 != 0 {
        reader = reader.with_last_rect();
    }
    if head[20] & 2 != 0 {
        reader = reader.with_extended_clipboard();
    }
    if head[20] & 4 != 0 {
        reader = reader.with_cursor();
    }
    if head[20] & 8 != 0 {
        reader = reader.with_extended_desktop_size();
    }
    if head[20] & 16 != 0 {
        reader = reader.with_fence();
    }
    if head[20] & 32 != 0 {
        reader = reader.with_continuous_updates();
    }
    if head[20] & 64 != 0 {
        reader = reader.with_oversized_cut_text();
    }
    if head[20] & 128 != 0 {
        reader = reader.with_qemu_extended_key_event();
    }
    if head[21] & 1 != 0 {
        reader = reader.with_update_start();
    }
    reader
}

fuzz_target!(|data: &[u8]| {
    let Some((head, stream)) = data.split_first_chunk::<HEAD>() else {
        return;
    };
    // `whole` always sees the rest of the stream; `split` first sees half of it, which must
    // either frame the same piece or leave the reader as if it had not been called.
    let mut whole = reader(head);
    let mut split = reader(head);
    let mut at = 0;
    loop {
        let rest = &stream[at..];
        let expected = whole.next(rest);
        let early = split.next(&rest[..rest.len() / 2]);
        if early != Ok(None) {
            assert_eq!(early, expected, "half of the bytes framed differently");
        } else {
            assert_eq!(
                split.next(rest),
                expected,
                "waiting for bytes changed the reader"
            );
        }
        let Ok(Some((framed, used))) = expected else {
            break;
        };
        assert!(used <= rest.len());
        assert!(
            used > 0 || framed == Framed::UpdateEnd,
            "{framed:?} used no bytes"
        );
        at += used;
        if let Framed::OversizedCutText { left } | Framed::OversizedExtendedCutText { left, .. } =
            framed
        {
            at = stream.len().min(at + left as usize);
        }
    }
});
