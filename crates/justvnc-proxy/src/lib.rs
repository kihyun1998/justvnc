//! RFB Proxy between a Viewer and a Target.

mod session;
mod tap;

pub use justvnc_proto::CutText;
#[cfg(feature = "rsa-aes")]
pub use justvnc_proto::client::{ClientKey, rand_core};
pub use justvnc_proto::client_message::ClientMessage;
pub use justvnc_proto::server::{Credentials, SecurityType};
pub use justvnc_proto::server_message::Framed;
pub use justvnc_proto::vnc_auth::{CHALLENGE_LEN, verify};
pub use justvnc_proto::{
    HandshakeError, InvalidRsaKey, Limits, MessageError, Password, PixelFormat, ProtocolVersion,
    RsaAes, RsaKey, ServerInit, ServerKey,
};
pub use session::{
    CloseReason, Error, Event, ProxyConfig, ProxySession, TargetFailure, TargetLogin,
    narrow_encodings,
};
pub use tap::{ForwardAll, Tap, TargetMessage, UpdateVerdict, Verdict};

#[cfg(feature = "tokio")]
pub mod tokio;
