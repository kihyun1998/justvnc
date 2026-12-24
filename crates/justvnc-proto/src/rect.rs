/// A rectangle of the framebuffer, in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Rect {
    pub(crate) fn from_bytes(b: &[u8; 8]) -> Self {
        Self {
            x: u16::from_be_bytes([b[0], b[1]]),
            y: u16::from_be_bytes([b[2], b[3]]),
            width: u16::from_be_bytes([b[4], b[5]]),
            height: u16::from_be_bytes([b[6], b[7]]),
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; 8] {
        let [a, b] = self.x.to_be_bytes();
        let [c, d] = self.y.to_be_bytes();
        let [e, f] = self.width.to_be_bytes();
        let [g, h] = self.height.to_be_bytes();
        [a, b, c, d, e, f, g, h]
    }

    /// Whether the rectangle lies entirely inside a `width` x `height` framebuffer.
    pub fn fits_in(&self, width: u16, height: u16) -> bool {
        u32::from(self.x) + u32::from(self.width) <= u32::from(width)
            && u32::from(self.y) + u32::from(self.height) <= u32::from(height)
    }
}
