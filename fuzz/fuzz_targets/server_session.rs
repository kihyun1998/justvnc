//! Runs a whole server session on arbitrary Viewer bytes, against a small test pattern.
//!
//! Input: a flags byte, a chunk size (0: all at once), then the Viewer's bytes. Flags: bits 0
//! and 1, the version offered (3.3, 3.7, 3.8); bit 2, VNC authentication instead of None;
//! bit 3, authentication accepted; bit 4, a change reported after each chunk; bit 5, a move;
//! bit 6, the framebuffer switching between two sizes; bit 7, the encrypted logins offered, with
//! VNC authentication after them if bit 2 is set.
//!
//! With bit 7 two more bytes come before the Viewer's: how many of its bytes come before TLS is up
//! or the host's RSA key has arrived, and another flags byte. Its bit 0: once the key has arrived the
//! target plays the RSA-AES Viewer, and each later chunk is the content of one of its messages;
//! bit 1, RSA-AES asks for a user name.
#![no_main]

#[path = "../../crates/justvnc-client/tests/common/rsa_aes/crypto.rs"]
#[allow(dead_code)]
mod crypto;
mod rsa_aes_viewer;

use justvnc_proto::server::SecurityType;
use justvnc_proto::{PixelFormat, ProtocolVersion, Rect};
use justvnc_server::{Event, Framebuffer, ServerConfig, ServerSession};
use libfuzzer_sys::fuzz_target;
use rsa_aes_viewer::Viewer;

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

struct Pattern {
    big: bool,
}

impl Framebuffer for Pattern {
    fn size(&self) -> (u16, u16) {
        if self.big { (80, 48) } else { (64, 32) }
    }

    fn pixel_format(&self) -> PixelFormat {
        XRGB
    }

    fn read(&self, rect: Rect) -> Vec<u8> {
        let (width, height) = self.size();
        assert!(
            u32::from(rect.x) + u32::from(rect.width) <= u32::from(width),
            "{rect:?}"
        );
        assert!(
            u32::from(rect.y) + u32::from(rect.height) <= u32::from(height),
            "{rect:?}"
        );
        vec![0x80; usize::from(rect.width) * usize::from(rect.height) * 4]
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, chunk], viewer)) = data.split_first_chunk::<2>() else {
        return;
    };
    let version = match flags & 3 {
        0 => ProtocolVersion::V3_3,
        1 => ProtocolVersion::V3_7,
        _ => ProtocolVersion::V3_8,
    };
    let (before, login, viewer) = match viewer.split_first_chunk::<2>() {
        Some((&[before, login], viewer)) if flags & 128 != 0 => {
            (usize::from(before).min(viewer.len()), login, viewer)
        }
        _ => (0, 0, viewer),
    };
    let encrypted_only = flags & 128 != 0 && flags & 4 == 0;
    let mut security = Vec::new();
    if flags & 128 != 0 {
        security.extend(rsa_aes_viewer::ENCRYPTED_LOGINS);
    }
    if flags & 4 != 0 {
        security.push(SecurityType::VncAuth);
    } else if !encrypted_only {
        security.push(SecurityType::None);
    }
    let mut session = ServerSession::with_challenge_and_random(
        ServerConfig {
            version,
            security,
            rsa_aes: Some(rsa_aes_viewer::host(login & 2 != 0)),
            ..ServerConfig::default()
        },
        [0x11; 16],
        rsa_aes_viewer::random,
    );
    let mut playing: Option<Viewer> = None;
    let (mut sent, mut received) = (Vec::new(), Vec::new());
    let mut pattern = Pattern { big: false };
    let size = if chunk == 0 {
        // An encrypted message holds at most 65535 bytes.
        viewer.len().clamp(1, 65535)
    } else {
        usize::from(chunk)
    };
    let (before, after) = viewer.split_at(before);
    let pieces = before.chunks(size).chain(after.chunks(size));
    for (i, piece) in pieces.enumerate() {
        let mut result = match &mut playing {
            Some(viewer) => session.receive(&viewer.message(piece), &mut pattern),
            None => session.receive(piece, &mut pattern),
        };
        if sent.len() < 13 {
            sent.extend(piece);
        }
        while let Some(event) = session.poll_event() {
            match event {
                Event::Authenticate(_) if flags & 8 != 0 => {
                    result = result.and(session.accept(&mut pattern));
                }
                Event::Authenticate(_) => session.reject("no"),
                Event::StartTls => {
                    while session.poll_transmit().is_some() {}
                    result = result.and(session.tls_started(&mut pattern));
                }
                Event::Connected { .. } => {
                    let encrypted = !sent.starts_with(b"RFB 003.003\n")
                        && version != ProtocolVersion::V3_3
                        && sent.get(12).is_some_and(|t| rsa_aes_viewer::encrypts(*t));
                    assert_eq!(session.is_encrypted(), encrypted);
                }
            }
        }
        if login & 1 != 0 && playing.is_none() && result.is_ok() {
            received.extend(std::iter::from_fn(|| session.poll_transmit()).flatten());
            if let Some((viewer, reply)) = Viewer::answering(&sent, &received) {
                playing = Some(viewer);
                result = session.receive(&reply, &mut pattern);
                assert_eq!(result, Ok(()), "refused what a Viewer sends");
            }
        }
        if flags & 16 != 0 {
            let at = i as u16;
            let rect = Rect {
                x: at % 70,
                y: at % 40,
                width: at % 13 + 1,
                height: at % 7 + 1,
            };
            session.damage(rect, &pattern);
        }
        if flags & 32 != 0 {
            let at = i as u16;
            let rect = Rect {
                x: at % 50,
                y: at % 20,
                width: at % 9 + 1,
                height: at % 5 + 1,
            };
            session.copy(rect, at % 61, at % 29, &pattern);
        }
        if flags & 64 != 0 && i % 3 == 2 {
            pattern.big = !pattern.big;
            result = result.and(session.resize(&pattern));
        }
        while session.poll_transmit().is_some() {}
        if result.is_err() {
            assert_eq!(
                session.receive(&[], &mut pattern),
                result,
                "the error did not stick"
            );
            break;
        }
    }
});
