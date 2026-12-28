//! The flags and the size of ServerFence and ClientFence (rfbproto).

/// What came before the fence has taken effect before it is answered.
pub const BLOCK_BEFORE: u32 = 1;
/// What comes after the fence waits until it is answered.
pub const BLOCK_AFTER: u32 = 1 << 1;
/// The fence asks for an answer. Without it, the fence is one.
pub const REQUEST: u32 = 1 << 31;

/// The longest payload a fence may have, in bytes.
pub const MAX_PAYLOAD: usize = 64;
