//! RFB server role.

mod convert;
mod framebuffer;
mod region;
mod session;

pub use framebuffer::Framebuffer;
pub use justvnc_proto::server::{Credentials, SecurityType};
pub use justvnc_proto::vnc_auth::{CHALLENGE_LEN, verify};
pub use justvnc_proto::{
    CutText, DesktopName, HandshakeError, InvalidRsaKey, Limits, MessageError, Password,
    PixelFormat, ProtocolVersion, Rect, RsaAes, RsaKey, ServerKey,
};
pub use session::{Error, Event, ServerConfig, ServerSession};

#[cfg(feature = "tokio")]
pub mod tokio;
