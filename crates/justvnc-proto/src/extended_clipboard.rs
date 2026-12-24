//! The Extended Clipboard form of ServerCutText and ClientCutText (rfbproto): a negative length,
//! then flags naming one action and the clipboard formats it is about.

use crate::MessageError;

/// Plain text in UTF-8, with CRLF line ends and a terminating NUL.
pub const TEXT: u32 = 1;
/// The bits of the flags that name formats.
pub const FORMATS: u32 = 0x0000_ffff;

pub const CAPS: u32 = 1 << 24;
pub const REQUEST: u32 = 1 << 25;
pub const PEEK: u32 = 1 << 26;
pub const NOTIFY: u32 = 1 << 27;
pub const PROVIDE: u32 = 1 << 28;
/// The bits of the flags that name actions.
pub const ACTIONS: u32 = 0xff00_0000;

/// One Extended Clipboard message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedCutText {
    /// What the sender takes.
    Caps {
        /// The formats and actions, as flag bits.
        accepts: u32,
        /// The most bytes to send unasked of each format in `accepts`, lowest bit first.
        sizes: Vec<u32>,
    },
    /// Asks for a Provide with these formats.
    Request { formats: u32 },
    /// Asks for a Notify.
    Peek,
    /// The formats the sender's clipboard holds now.
    Notify { formats: u32 },
    /// The sender's clipboard.
    Provide {
        formats: u32,
        /// A zlib stream of its own holding a U32 size and that many bytes for each format, lowest
        /// bit first.
        zlib: Vec<u8>,
    },
}

impl ExtendedCutText {
    pub(crate) fn from_parts(flags: u32, data: &[u8]) -> Result<Self, MessageError> {
        let formats = flags & FORMATS;
        if flags & CAPS != 0 {
            let count = formats.count_ones() as usize;
            let Some(sizes) = data.as_chunks::<4>().0.get(..count) else {
                return Err(MessageError::Malformed(
                    "Extended Clipboard caps shorter than its sizes",
                ));
            };
            return Ok(Self::Caps {
                accepts: flags & !CAPS,
                sizes: sizes.iter().map(|s| u32::from_be_bytes(*s)).collect(),
            });
        }
        match flags & ACTIONS {
            REQUEST => Ok(Self::Request { formats }),
            PEEK => Ok(Self::Peek),
            NOTIFY => Ok(Self::Notify { formats }),
            PROVIDE => Ok(Self::Provide {
                formats,
                zlib: data.to_vec(),
            }),
            _ => Err(MessageError::Malformed(
                "Extended Clipboard message without exactly one known action",
            )),
        }
    }

    pub(crate) fn to_body(&self) -> Vec<u8> {
        let (flags, data) = match self {
            Self::Caps { accepts, sizes } => (
                CAPS | accepts,
                sizes.iter().flat_map(|s| s.to_be_bytes()).collect(),
            ),
            Self::Request { formats } => (REQUEST | formats, vec![]),
            Self::Peek => (PEEK, vec![]),
            Self::Notify { formats } => (NOTIFY | formats, vec![]),
            Self::Provide { formats, zlib } => (PROVIDE | formats, zlib.clone()),
        };
        [&flags.to_be_bytes()[..], &data].concat()
    }
}
