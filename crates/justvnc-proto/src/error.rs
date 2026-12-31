use crate::{AlteredMessage, ProtocolVersion, Rect};

/// Why a handshake could not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The peer's ProtocolVersion message is not "RFB xxx.yyy\n".
    MalformedVersion,
    /// The client asked for a version other than RFB 3.x (server role).
    UnsupportedClientVersion { client: ProtocolVersion },
    /// The server refused the connection before authentication, with its reason.
    ConnectionRefused { reason: String },
    /// The server requires a password (VNC authentication, or RSA-AES that asks for no user name),
    /// and none was configured.
    PasswordRequired,
    /// A 3.3 server chose a security type other than 0, 1 or 2, or a client chose one the
    /// server did not offer.
    UnexpectedSecurityType { value: u32 },
    /// The session speaks a version that has none of the logins the host offers (server role): 3.3
    /// has None and VNC authentication alone. The client was told, before it sent a credential.
    NoSecurityTypeForVersion { version: ProtocolVersion },
    /// None of the security types the server offered is one this session accepts.
    NoSupportedSecurityType { offered: Vec<u8> },
    /// The server requires a user name and a password (VeNCrypt's X509Plain, RSA-AES that asks for
    /// both, or MS-Logon). The fields say which of them no value was configured for.
    CredentialsRequired { username: bool, password: bool },
    /// The login takes at most 255 bytes of a user name, and of a password 255 in RSA-AES and 63 in
    /// MS-Logon. The fields say which of them is longer. No credential was sent. Only the features
    /// `rsa-aes` and `ms-logon` give this.
    CredentialsTooLong { username: bool, password: bool },
    /// The only login left is MS-Logon II, which this session was not allowed to use: anyone who can
    /// read the network traffic can work out the Windows password from it. No security type and no
    /// credential was sent. A caller whose user agrees to that connects again with it allowed. Only
    /// the feature `ms-logon` gives this.
    MsLogonIINotAllowed,
    /// The server's numbers in an MS-Logon login give no key to encrypt with: a public key whose
    /// shared secret is zero whatever the client's is (III and IV), or a modulus of 0 (II). No
    /// credential was sent. Only the feature `ms-logon` gives this.
    InvalidMsLogonKey,
    /// Encryption is required, and the server offered no encrypted login this session can do.
    /// `offered` holds the server's security types, or its VeNCrypt subtypes where it was asked for
    /// them. No credential was sent.
    EncryptionUnavailable { offered: Vec<u32> },
    /// The peer speaks a VeNCrypt version other than 0.2.
    UnsupportedVeNCryptVersion { major: u8, minor: u8 },
    /// The server refused VeNCrypt version 0.2.
    VeNCryptVersionRefused,
    /// The server chose VeNCrypt and listed no subtype.
    NoVeNCryptSubtypes,
    /// None of the VeNCrypt subtypes the server offered is one this session accepts. The security
    /// type is chosen by then: a caller that wants to try the server's other security types
    /// connects again without TLS.
    NoSupportedVeNCryptSubtype { offered: Vec<u32> },
    /// The server refused the VeNCrypt subtype it had offered.
    VeNCryptSubtypeRefused { subtype: u32 },
    /// The client chose a VeNCrypt subtype the server did not offer (server role).
    UnexpectedVeNCryptSubtype { value: u32 },
    /// Bytes arrived outside TLS where TLS had to start. An honest peer sends none there, so somebody
    /// on the network may have put them in.
    DataBeforeTls,
    /// The server's RSA key has fewer than 1024 bits or more than 8192. Only the feature `rsa-aes`
    /// gives this.
    UnsupportedServerKeySize { bits: u32 },
    /// The server's RSA key is not one that can be encrypted to. Only the feature `rsa-aes` gives
    /// this.
    InvalidServerKey,
    /// The client's RSA key has fewer than 1024 bits or more than 8192 (server role). Only the
    /// feature `rsa-aes` gives this.
    UnsupportedClientKeySize { bits: u32 },
    /// The client's RSA key is not one that can be encrypted to (server role). Only the feature
    /// `rsa-aes` gives this.
    InvalidClientKey,
    /// Bytes arrived after the server's RSA key and before this client answered with its own. An
    /// honest server waits for the client there. Only the feature `rsa-aes` gives this.
    DataBeforeClientKey,
    /// An encrypted message from the peer does not decrypt: it was changed on its way. Only the
    /// feature `rsa-aes` gives this.
    AlteredMessage,
    /// The client saw other RSA keys than this server did, so somebody may be sitting between the
    /// two (server role). It was not asked for credentials. Only the feature `rsa-aes` gives this.
    ClientHashMismatch,
    /// The server saw other RSA keys than this client did, so somebody may be sitting between the
    /// two. No credential was sent. Only the feature `rsa-aes` gives this.
    ServerHashMismatch,
    /// In an RSA-AES login the server asked for something other than a user name and a password (1)
    /// or a password (2). No credential was sent. Only the feature `rsa-aes` gives this.
    UnexpectedCredentialsAsked { value: u8 },
    /// Authentication failed: the server reported it, or (server role) the host rejected the
    /// credentials. Only 3.8 carries a reason.
    SecurityFailed { reason: Option<String> },
    /// The peer announced a length above the configured limit.
    LimitExceeded {
        field: &'static str,
        length: u32,
        max: u32,
    },
}

/// Why a message after ServerInit could not be framed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageError {
    /// A server message type this session does not handle yet.
    UnsupportedMessage { message_type: u8 },
    /// A rectangle in an encoding that cannot be framed, or an encoding other than Raw inside a
    /// Cursor With Alpha rectangle.
    UnsupportedEncoding { encoding: i32 },
    /// A rectangle reaching outside the framebuffer.
    RectangleOutOfBounds { rect: Rect },
    /// A message or rectangle that breaks its encoding's rules, as described.
    Malformed(&'static str),
    /// An encrypted message from the peer does not decrypt: it was changed on its way. Only the
    /// feature `rsa-aes` gives this.
    AlteredMessage,
    /// The peer announced a value above the configured limit.
    LimitExceeded {
        field: &'static str,
        length: u32,
        max: u32,
    },
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedVersion => {
                f.write_str("the peer's ProtocolVersion message is malformed")
            }
            Self::UnsupportedClientVersion { client } => write!(
                f,
                "the client asked for RFB {}.{}, which is not supported",
                client.major, client.minor
            ),
            Self::ConnectionRefused { reason } => {
                write!(f, "the server refused the connection: {reason:?}")
            }
            Self::PasswordRequired => f.write_str("the server requires a password and none is set"),
            Self::UnexpectedSecurityType { value } => {
                write!(f, "unexpected security type {value}")
            }
            Self::NoSecurityTypeForVersion { version } => write!(
                f,
                "RFB {}.{} has none of the logins this server offers",
                version.major, version.minor
            ),
            Self::NoSupportedSecurityType { offered } => write!(
                f,
                "none of the security types the server offered ({offered:?}) is supported"
            ),
            Self::CredentialsRequired { username, password } => {
                let missing = match (username, password) {
                    (true, true) => "neither is",
                    (true, false) => "no user name is",
                    _ => "no password is",
                };
                write!(
                    f,
                    "the server requires a user name and a password, and {missing} set"
                )
            }
            Self::CredentialsTooLong { username, password } => f.write_str(match (username, password) {
                (true, true) => {
                    "the user name and the password are longer than the login takes: 255 bytes of a \
                     user name, and of a password 255 in RSA-AES and 63 in MS-Logon"
                }
                (true, false) => "the user name is longer than the 255 bytes the login takes",
                _ => {
                    "the password is longer than the login takes: 255 bytes in RSA-AES, 63 in \
                     MS-Logon"
                }
            }),
            Self::MsLogonIINotAllowed => f.write_str(
                "the only login the server offers that is supported is MS-Logon II, from which \
                 anyone who can read the network traffic can work out the password, and it is not \
                 allowed",
            ),
            Self::InvalidMsLogonKey => {
                f.write_str("the server's numbers for MS-Logon give no key to encrypt with")
            }
            Self::EncryptionUnavailable { offered } => write!(
                f,
                "encryption is required, and no login the server offered ({offered:?}) is encrypted \
                 in a way that is supported"
            ),
            Self::UnsupportedVeNCryptVersion { major, minor } => write!(
                f,
                "the peer speaks VeNCrypt {major}.{minor}, which is not supported"
            ),
            Self::VeNCryptVersionRefused => f.write_str("the server refused VeNCrypt 0.2"),
            Self::NoVeNCryptSubtypes => f.write_str("the server offered no VeNCrypt subtype"),
            Self::NoSupportedVeNCryptSubtype { offered } => write!(
                f,
                "none of the VeNCrypt subtypes the server offered ({offered:?}) is supported"
            ),
            Self::VeNCryptSubtypeRefused { subtype } => {
                write!(f, "the server refused its VeNCrypt subtype {subtype}")
            }
            Self::UnexpectedVeNCryptSubtype { value } => {
                write!(f, "the client chose VeNCrypt subtype {value}, which was not offered")
            }
            Self::DataBeforeTls => f.write_str("the peer sent data before TLS was started"),
            Self::UnsupportedServerKeySize { bits } => write!(
                f,
                "the server's RSA key has {bits} bits, and only 1024 to 8192 are supported"
            ),
            Self::InvalidServerKey => f.write_str("the server's RSA key is not valid"),
            Self::UnsupportedClientKeySize { bits } => write!(
                f,
                "the client's RSA key has {bits} bits, and only 1024 to 8192 are supported"
            ),
            Self::InvalidClientKey => f.write_str("the client's RSA key is not valid"),
            Self::DataBeforeClientKey => {
                f.write_str("the server sent data before it had the client's RSA key")
            }
            Self::AlteredMessage => AlteredMessage.fmt(f),
            Self::ClientHashMismatch => {
                f.write_str("the client saw other RSA keys than the ones exchanged here")
            }
            Self::ServerHashMismatch => {
                f.write_str("the server saw other RSA keys than the ones exchanged here")
            }
            Self::UnexpectedCredentialsAsked { value } => {
                write!(f, "the server asked for unknown credentials ({value})")
            }
            Self::SecurityFailed { reason: None } => f.write_str("authentication failed"),
            Self::SecurityFailed {
                reason: Some(reason),
            } => write!(f, "authentication failed: {reason:?}"),
            Self::LimitExceeded { field, length, max } => {
                write!(f, "{field} {length} is above the limit of {max}")
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedMessage { message_type } => {
                write!(f, "message type {message_type} is not supported")
            }
            Self::UnsupportedEncoding { encoding } => {
                write!(f, "encoding {encoding} cannot be framed")
            }
            Self::RectangleOutOfBounds { rect } => write!(
                f,
                "rectangle {}x{} at ({}, {}) reaches outside the framebuffer",
                rect.width, rect.height, rect.x, rect.y
            ),
            Self::Malformed(what) => write!(f, "malformed message: {what}"),
            Self::AlteredMessage => AlteredMessage.fmt(f),
            Self::LimitExceeded { field, length, max } => {
                write!(f, "{field} {length} is above the limit of {max}")
            }
        }
    }
}

impl std::error::Error for MessageError {}
