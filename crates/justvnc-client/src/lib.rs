//! RFB client role.

mod clipboard;
mod framebuffer;
mod session;

pub use framebuffer::Framebuffer;
pub use justvnc_decode::DecodeError;
pub use justvnc_proto::{
    DesktopName, HandshakeError, Limits, MessageError, NotLatin1, Password, PixelFormat,
    ProtocolVersion, Rect, ServerInit,
};
pub use session::{
    ClientConfig, ClientSession, Cursor, CutTextError, Encoding, Error, Event, Rectangle,
};

#[cfg(feature = "tokio")]
pub mod tokio;
