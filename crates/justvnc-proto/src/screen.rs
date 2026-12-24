use crate::Rect;

/// One screen of a desktop's layout, as ExtendedDesktopSize and SetDesktopSize carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Screen {
    /// Tells a screen that changed from a new one, so a client that changes a screen keeps its id.
    pub id: u32,
    /// The part of the framebuffer the screen shows.
    pub rect: Rect,
    /// rfbproto defines no bits, and asks a client to keep those it does not know.
    pub flags: u32,
}

impl Screen {
    /// Length on the wire, in bytes.
    pub const LEN: usize = 16;

    pub fn from_bytes(b: &[u8; Self::LEN]) -> Self {
        let u32_at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Self {
            id: u32_at(0),
            rect: Rect::from_bytes(b[4..12].try_into().unwrap()),
            flags: u32_at(12),
        }
    }

    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let Self { id, rect, flags } = self;
        let mut out = [0; Self::LEN];
        out[0..4].copy_from_slice(&id.to_be_bytes());
        out[4..12].copy_from_slice(&rect.to_bytes());
        out[12..16].copy_from_slice(&flags.to_be_bytes());
        out
    }
}
