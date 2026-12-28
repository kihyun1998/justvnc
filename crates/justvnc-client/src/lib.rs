//! RFB client role.

mod clipboard;
mod continuous_updates;
mod desktop_size;
mod encoding_list;
mod event_queue;
mod fence;
mod framebuffer;
mod key_positions;
mod outbox;
mod session;

pub use continuous_updates::ContinuousUpdatesError;
pub use desktop_size::{DesktopSizeAnswer, DesktopSizeError};
pub use framebuffer::Framebuffer;
pub use justvnc_decode::DecodeError;
#[cfg(feature = "rsa-aes")]
pub use justvnc_proto::client::{ClientKey, rand_core};
pub use justvnc_proto::{
    DesktopName, HandshakeError, Limits, MessageError, NotLatin1, Password, PixelFormat,
    ProtocolVersion, Rect, ServerInit, ServerKey,
};
pub use session::{
    ClientConfig, ClientSession, Cursor, CutTextError, Encoding, Encryption, Error, Event, Host,
    Rectangle,
};

#[cfg(feature = "tokio")]
pub mod tokio;
