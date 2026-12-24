//! VeNCrypt (security type 19), its version 0.2: the subtypes that use TLS with a certificate.

use crate::HandshakeError;

pub(crate) const VERSION: [u8; 2] = [0, 2];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum X509 {
    None,
    VncAuth,
    Plain,
}

impl X509 {
    fn from_number(number: u32) -> Option<Self> {
        match number {
            260 => Some(Self::None),
            261 => Some(Self::VncAuth),
            262 => Some(Self::Plain),
            _ => None,
        }
    }

    pub(crate) fn number(self) -> u32 {
        match self {
            Self::None => 260,
            Self::VncAuth => 261,
            Self::Plain => 262,
        }
    }

    fn missing(self, username: bool, password: bool) -> Option<HandshakeError> {
        match self {
            Self::VncAuth if !password => Some(HandshakeError::PasswordRequired),
            Self::Plain if !(username && password) => Some(HandshakeError::CredentialsRequired {
                username: !username,
                password: !password,
            }),
            _ => None,
        }
    }
}

pub(crate) fn choose_x509(
    offered: &[u32],
    username: bool,
    password: bool,
) -> Result<Option<X509>, HandshakeError> {
    let x509 = offered
        .iter()
        .filter_map(|&number| X509::from_number(number));
    let mut first_missing = None;
    for subtype in x509 {
        match subtype.missing(username, password) {
            None => return Ok(Some(subtype)),
            Some(error) => first_missing = first_missing.or(Some(error)),
        }
    }
    first_missing.map_or(Ok(None), Err)
}

pub(crate) fn plain(username: &[u8], password: &[u8]) -> Vec<u8> {
    let length = |field: &[u8]| {
        u32::try_from(field.len())
            .expect("a credential fits a U32 length")
            .to_be_bytes()
    };
    [&length(username)[..], &length(password), username, password].concat()
}
