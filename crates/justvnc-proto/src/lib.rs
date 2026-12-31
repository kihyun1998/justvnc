//! RFB protocol core: handshake state machines, messages and framing, without I/O.

mod channel;
pub mod client;
pub mod client_message;
mod cut_text;
pub mod encoding;
mod error;
pub mod extended_clipboard;
pub mod fence;
mod limits;
mod password;
mod pixel_format;
mod rect;
#[cfg(feature = "rsa-aes")]
mod rsa_aes;
mod rsa_key;
mod screen;
pub mod server;
mod server_init;
mod server_key;
pub mod server_message;
pub mod tight;
mod vencrypt;
mod version;
pub mod vnc_auth;

pub use channel::{AlteredMessage, Channel};
pub use cut_text::{CutText, NotLatin1};
pub use error::{HandshakeError, MessageError};
pub use limits::Limits;
pub use password::Password;
pub use pixel_format::{PixelFormat, scale_colour};
pub use rect::Rect;
pub use rsa_key::{InvalidRsaKey, RsaAes, RsaKey};
pub use screen::Screen;
pub use server_init::{DesktopName, ServerInit};
pub use server_key::ServerKey;
pub use version::ProtocolVersion;
