//! Runs a whole client session, decoding included, on arbitrary server bytes.
//!
//! Input: a flags byte, a chunk size (0: all at once), then the server's bytes. Flags: bit 0, a
//! password is set; bit 1, no JPEG quality is asked for; bits 2 and 3, the pixel format asked for
//! (the server's own, 16-bit, 8-bit, or 32-bit big-endian); bit 4, the host sends clipboard text
//! after each chunk; bit 5, the host turns desktop size requests and key positions on, and after
//! each chunk makes a request and presses or releases a key; bit 6, the host turns continuous
//! updates on after each chunk; bit 7, the host turns the clipboard off or on, in turn, and asks for
//! another JPEG quality after each chunk.
//!
//! None of the host's text may be sent before the session reports that it is connected, and no
//! clipboard event reported while the clipboard is off. An update's start is reported before anything
//! the update holds and before its end, and once. An error, from `receive` or from
//! `poll_event`, is what both return from then on.
#![no_main]

use justvnc_client::{ClientConfig, ClientSession, Event};
use justvnc_proto::{Password, PixelFormat, Rect};
use libfuzzer_sys::fuzz_target;

fn true_colour(bits_per_pixel: u8, big_endian: bool, max: [u16; 3], shift: [u8; 3]) -> PixelFormat {
    PixelFormat {
        bits_per_pixel,
        depth: bits_per_pixel.min(24),
        big_endian,
        true_colour: true,
        red_max: max[0],
        green_max: max[1],
        blue_max: max[2],
        red_shift: shift[0],
        green_shift: shift[1],
        blue_shift: shift[2],
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, chunk], server)) = data.split_first_chunk::<2>() else {
        return;
    };
    let pixel_format = match (flags >> 2) & 3 {
        0 => None,
        1 => Some(true_colour(16, false, [31, 63, 31], [11, 5, 0])),
        2 => Some(true_colour(8, false, [7, 7, 3], [0, 3, 6])),
        _ => Some(true_colour(32, true, [255, 255, 255], [16, 8, 0])),
    };
    let mut session = ClientSession::new(ClientConfig {
        password: (flags & 1 != 0).then(|| Password::new("justvnc-secret")),
        jpeg_quality: (flags & 2 == 0).then_some(8),
        pixel_format,
        desktop_size_requests: flags & 32 != 0,
        key_positions: flags & 32 != 0,
        ..ClientConfig::default()
    });
    let size = if chunk == 0 {
        server.len().max(1)
    } else {
        usize::from(chunk)
    };
    let mut connected = false;
    let mut clipboard = true;
    let mut updating = false;
    for (count, piece) in server.chunks(size).enumerate() {
        let received = session.receive(piece);
        let failed = loop {
            let event = match session.poll_event() {
                Ok(Some(event)) => event,
                Ok(None) => break None,
                Err(error) => break Some(error),
            };
            connected |= matches!(event, Event::Connected(_));
            let about_clipboard = matches!(
                event,
                Event::CutText(_) | Event::CutTextTooLong | Event::ServerTakesUtf8
            );
            assert!(
                clipboard || !about_clipboard,
                "reported {event:?} while the clipboard is off"
            );
            match event {
                Event::UpdateStarted => {
                    assert!(!updating, "an update started inside another");
                    updating = true;
                }
                Event::Rectangle(_)
                | Event::Copy { .. }
                | Event::DesktopResized { .. }
                | Event::ServerTakesDesktopSize
                | Event::DesktopSizeAnswered(_)
                | Event::Cursor(_)
                | Event::UpdateComplete => {
                    assert!(updating, "reported {event:?} before its update's start");
                    updating = event != Event::UpdateComplete;
                }
                _ => {}
            }
        };
        if received.is_err() {
            assert_eq!(received.err(), failed, "the errors differ");
        }
        if flags & 16 != 0 {
            let _ = session.send_cut_text("caf\u{e9}\nline2");
            let _ = session.send_cut_text("\u{c548}\u{b155}\r\nline2");
        }
        if flags & 32 != 0 {
            let _ = session.request_desktop_size(640, 480);
            let keysym = [0x79, 0x59, 0][count % 5 % 3];
            session.key_event_with_position(count % 3 != 2, keysym, (count % 4) as u8);
        }
        if flags & 64 != 0 {
            let _ = session.enable_continuous_updates(Rect {
                x: 0,
                y: 0,
                width: 640,
                height: 480,
            });
        }
        if flags & 128 != 0 {
            clipboard = !clipboard;
            session.set_clipboard(clipboard);
            session.set_jpeg_quality(Some((count % 11) as u8));
        }
        while let Some(sent) = session.poll_transmit() {
            assert!(
                connected || !sent.windows(10).any(|bytes| bytes == b"caf\xe9\nline2"),
                "sent the host's text during the login"
            );
        }
        if let Some(error) = failed {
            let error = Err(error);
            assert_eq!(session.receive(&[]), error, "the error did not stick");
            assert_eq!(session.poll_event().map(|_| ()), error, "nor in poll_event");
            break;
        }
    }
});
