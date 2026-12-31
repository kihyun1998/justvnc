use crate::{HandshakeError, MessageError};

/// Upper bounds on lengths a peer announces, checked before anything is allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Longest desktop name accepted in ServerInit, in bytes.
    pub max_name_length: u32,
    /// Longest failure reason accepted from a server, in bytes.
    pub max_reason_length: u32,
    /// Widest framebuffer accepted from ServerInit, DesktopSize or ExtendedDesktopSize, in pixels.
    /// A Tight fill wider than 2048 pixels is held to it too.
    pub max_framebuffer_width: u32,
    /// Tallest framebuffer accepted from ServerInit, DesktopSize or ExtendedDesktopSize, in pixels.
    /// A Tight fill wider than 2048 pixels is held to it too.
    pub max_framebuffer_height: u32,
    /// Most rectangles accepted in one FramebufferUpdate.
    pub max_rectangles_per_update: u32,
    /// Longest clipboard text accepted, in bytes: of Latin-1 in ServerCutText, and of UTF-8 as
    /// Extended Clipboard carries it (CRLF line ends and a terminating NUL included).
    pub max_cut_text_length: u32,
    /// Longest compressed data accepted for one rectangle (ZRLE), in bytes.
    pub max_compressed_length: u32,
    /// Longest side accepted for a cursor's shape, in pixels.
    pub max_cursor_side: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_name_length: 4096,
            max_reason_length: 4096,
            max_framebuffer_width: 8192,
            max_framebuffer_height: 8192,
            max_rectangles_per_update: 16384,
            max_cut_text_length: 1024 * 1024,
            max_compressed_length: 64 * 1024 * 1024,
            max_cursor_side: 256,
        }
    }
}

impl Limits {
    /// Checks a framebuffer size a server announced against the size limits.
    pub fn check_framebuffer(&self, width: u16, height: u16) -> Result<(), MessageError> {
        check("framebuffer-width", width, self.max_framebuffer_width)?;
        check("framebuffer-height", height, self.max_framebuffer_height)
    }

    /// Checks the size of a cursor's shape a server announced against the limit on its sides.
    pub fn check_cursor(&self, width: u16, height: u16) -> Result<(), MessageError> {
        check("cursor-width", width, self.max_cursor_side)?;
        check("cursor-height", height, self.max_cursor_side)
    }
}

fn check(field: &'static str, length: u16, max: u32) -> Result<(), MessageError> {
    let length = u32::from(length);
    if length > max {
        return Err(MessageError::LimitExceeded { field, length, max });
    }
    Ok(())
}

pub(crate) fn check_limit(
    field: &'static str,
    length: u32,
    max: u32,
) -> Result<(), HandshakeError> {
    if length > max {
        return Err(HandshakeError::LimitExceeded { field, length, max });
    }
    Ok(())
}
