//! The client role's side of the handshake.

use crate::vencrypt::{self, X509};
use crate::vnc_auth::{self, CHALLENGE_LEN};
use crate::{
    DesktopName, HandshakeError, Limits, Password, PixelFormat, ProtocolVersion, ServerInit,
};

const SECURITY_INVALID: u8 = 0;
const SECURITY_NONE: u8 = 1;
const SECURITY_VNC_AUTH: u8 = 2;
const SECURITY_VENCRYPT: u8 = 19;

/// Drives the client side of the RFB handshake from received bytes. Its `Debug` output leaves out
/// the bytes waiting to be sent, which can hold a password.
pub struct ClientHandshake {
    shared: bool,
    password: Option<Password>,
    username: Option<String>,
    tls: bool,
    encryption_required: bool,
    encrypted: bool,
    limits: Limits,
    version: ProtocolVersion,
    state: State,
    received: Vec<u8>,
    transmit: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Version,
    SecurityTypes,
    VeNCryptVersion,
    VeNCryptVersionAnswer,
    VeNCryptSubtypes,
    VeNCryptSubtypeAnswer(X509),
    StartTls(X509),
    VncAuthChallenge,
    SecurityResult,
    ServerInit,
    Done,
}

impl ClientHandshake {
    pub fn new(shared: bool, password: Option<Password>, limits: Limits) -> Self {
        Self {
            shared,
            password,
            username: None,
            tls: false,
            encryption_required: false,
            encrypted: false,
            limits,
            version: ProtocolVersion::V3_8,
            state: State::Version,
            received: Vec::new(),
            transmit: Vec::new(),
        }
    }

    /// Lets the handshake choose VeNCrypt with a certificate, for a host that can do TLS: one that
    /// watches [`ClientHandshake::wants_tls`] and answers with [`ClientHandshake::tls_started`].
    pub fn with_tls(mut self) -> Self {
        self.tls = true;
        self
    }

    /// The user name for the logins that take one (VeNCrypt's X509Plain).
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Fails with [`HandshakeError::EncryptionUnavailable`], before any credential is sent, where
    /// the login would not be encrypted.
    pub fn requiring_encryption(mut self) -> Self {
        self.encryption_required = true;
        self
    }

    /// Feeds bytes from the server. Returns the ServerInit once the handshake completes.
    pub fn receive(&mut self, data: &[u8]) -> Result<Option<ServerInit>, HandshakeError> {
        self.received.extend_from_slice(data);
        loop {
            let step = match self.state {
                State::Version => self.read_version()?,
                State::SecurityTypes => self.read_security_types()?,
                State::VeNCryptVersion => self.read_vencrypt_version()?,
                State::VeNCryptVersionAnswer => self.read_vencrypt_version_answer()?,
                State::VeNCryptSubtypes => self.read_vencrypt_subtypes()?,
                State::VeNCryptSubtypeAnswer(subtype) => {
                    self.read_vencrypt_subtype_answer(subtype)?
                }
                State::StartTls(_) if self.received.is_empty() => return Ok(None),
                State::StartTls(_) => return Err(HandshakeError::DataBeforeTls),
                State::VncAuthChallenge => self.read_vnc_auth_challenge(),
                State::SecurityResult => self.read_security_result()?,
                State::ServerInit => match self.read_server_init()? {
                    Some(init) => return Ok(Some(init)),
                    None => None,
                },
                State::Done => return Ok(None),
            };
            match step {
                Some(consumed) => {
                    self.received.drain(..consumed);
                }
                None => return Ok(None),
            }
        }
    }

    /// Whether the server waits for TLS. The host then sends what [`ClientHandshake::take_transmit`]
    /// gives, does the TLS handshake, judges the server's certificate, and calls
    /// [`ClientHandshake::tls_started`]. Bytes received before that call are an error
    /// ([`HandshakeError::DataBeforeTls`]).
    pub fn wants_tls(&self) -> bool {
        matches!(self.state, State::StartTls(_))
    }

    /// The host has TLS up and accepts the server's certificate: what [`ClientHandshake::receive`]
    /// takes from now on is decrypted, and what [`ClientHandshake::take_transmit`] gives, a
    /// password among it, goes out encrypted. Does nothing where the handshake does not wait for
    /// TLS.
    pub fn tls_started(&mut self) {
        let State::StartTls(subtype) = self.state else {
            return;
        };
        if !self.received.is_empty() {
            return;
        }
        self.encrypted = true;
        self.state = match subtype {
            X509::VncAuth => State::VncAuthChallenge,
            X509::None => State::SecurityResult,
            X509::Plain => {
                let username = self.username.as_deref().unwrap_or_default();
                let password = self.password_bytes();
                self.transmit
                    .extend(vencrypt::plain(username.as_bytes(), password));
                State::SecurityResult
            }
        };
    }

    /// Whether the session runs inside TLS.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Bytes to send to the server, emptied by the call.
    pub fn take_transmit(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.transmit)
    }

    /// Bytes received after ServerInit, which belong to the messages that follow it.
    pub fn take_remaining(&mut self) -> Vec<u8> {
        if self.state != State::Done {
            return Vec::new();
        }
        std::mem::take(&mut self.received)
    }

    fn read_version(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(bytes) = self.received.first_chunk::<{ ProtocolVersion::LEN }>() else {
            return Ok(None);
        };
        let server = ProtocolVersion::parse(bytes).ok_or(HandshakeError::MalformedVersion)?;
        self.version = match server {
            ProtocolVersion::V3_7 | ProtocolVersion::V3_8 => server,
            _ => ProtocolVersion::V3_3,
        };
        self.transmit.extend_from_slice(&self.version.to_bytes());
        self.state = State::SecurityTypes;
        Ok(Some(ProtocolVersion::LEN))
    }

    fn read_security_types(&mut self) -> Result<Option<usize>, HandshakeError> {
        if self.version == ProtocolVersion::V3_3 {
            return self.read_server_chosen_security_type();
        }
        let Some(&count) = self.received.first() else {
            return Ok(None);
        };
        if count == 0 {
            return match self.read_reason(1)? {
                Some(reason) => Err(HandshakeError::ConnectionRefused { reason }),
                None => Ok(None),
            };
        }
        let Some(offered) = self.received.get(1..1 + count as usize) else {
            return Ok(None);
        };
        if self.tls && offered.contains(&SECURITY_VENCRYPT) {
            self.transmit.push(SECURITY_VENCRYPT);
            self.state = State::VeNCryptVersion;
            return Ok(Some(1 + count as usize));
        }
        let types: Vec<u32> = offered.iter().map(|&t| u32::from(t)).collect();
        let Some(chosen) = self.choose_unencrypted(&types)? else {
            return Err(HandshakeError::NoSupportedSecurityType {
                offered: offered.to_vec(),
            });
        };
        self.transmit.push(chosen);
        self.after_security_type(chosen);
        Ok(Some(1 + count as usize))
    }

    fn choose_unencrypted(&self, offered: &[u32]) -> Result<Option<u8>, HandshakeError> {
        if self.encryption_required {
            return Err(HandshakeError::EncryptionUnavailable {
                offered: offered.to_vec(),
            });
        }
        let chosen = offered.iter().find_map(|&t| match u8::try_from(t) {
            Ok(SECURITY_NONE) => Some(SECURITY_NONE),
            Ok(SECURITY_VNC_AUTH) if self.password.is_some() => Some(SECURITY_VNC_AUTH),
            _ => None,
        });
        if chosen.is_none() && offered.contains(&u32::from(SECURITY_VNC_AUTH)) {
            return Err(HandshakeError::PasswordRequired);
        }
        Ok(chosen)
    }

    fn password_bytes(&self) -> &[u8] {
        self.password
            .as_ref()
            .map_or(&[], |password| password.as_bytes())
    }

    fn read_vencrypt_version(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&version) = self.received.first_chunk::<2>() else {
            return Ok(None);
        };
        if version != vencrypt::VERSION {
            let [major, minor] = version;
            return Err(HandshakeError::UnsupportedVeNCryptVersion { major, minor });
        }
        self.transmit.extend_from_slice(&vencrypt::VERSION);
        self.state = State::VeNCryptVersionAnswer;
        Ok(Some(2))
    }

    fn read_vencrypt_version_answer(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&answer) = self.received.first() else {
            return Ok(None);
        };
        if answer != 0 {
            return Err(HandshakeError::VeNCryptVersionRefused);
        }
        self.state = State::VeNCryptSubtypes;
        Ok(Some(1))
    }

    fn read_vencrypt_subtypes(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&count) = self.received.first() else {
            return Ok(None);
        };
        if count == 0 {
            return Err(HandshakeError::NoVeNCryptSubtypes);
        }
        let end = 1 + 4 * usize::from(count);
        let Some(list) = self.received.get(1..end) else {
            return Ok(None);
        };
        let (subtypes, _) = list.as_chunks::<4>();
        let offered: Vec<u32> = subtypes.iter().map(|&s| u32::from_be_bytes(s)).collect();
        let (username, password) = (self.username.is_some(), self.password.is_some());
        if let Some(subtype) = vencrypt::choose_x509(&offered, username, password)? {
            self.transmit
                .extend_from_slice(&subtype.number().to_be_bytes());
            self.state = State::VeNCryptSubtypeAnswer(subtype);
            return Ok(Some(end));
        }
        let Some(chosen) = self.choose_unencrypted(&offered)? else {
            return Err(HandshakeError::NoSupportedVeNCryptSubtype { offered });
        };
        self.transmit
            .extend_from_slice(&u32::from(chosen).to_be_bytes());
        self.after_security_type(chosen);
        Ok(Some(end))
    }

    fn read_vencrypt_subtype_answer(
        &mut self,
        subtype: X509,
    ) -> Result<Option<usize>, HandshakeError> {
        let Some(&answer) = self.received.first() else {
            return Ok(None);
        };
        if answer != 1 {
            return Err(HandshakeError::VeNCryptSubtypeRefused {
                subtype: subtype.number(),
            });
        }
        self.state = State::StartTls(subtype);
        Ok(Some(1))
    }

    /// Version 3.3: the server picks the security type and sends it as a U32.
    fn read_server_chosen_security_type(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(word) = self.received.first_chunk::<4>() else {
            return Ok(None);
        };
        let chosen = u32::from_be_bytes(*word);
        if chosen == u32::from(SECURITY_INVALID) {
            return match self.read_reason(4)? {
                Some(reason) => Err(HandshakeError::ConnectionRefused { reason }),
                None => Ok(None),
            };
        }
        let Some(chosen) = self.choose_unencrypted(&[chosen])? else {
            return Err(HandshakeError::UnexpectedSecurityType { value: chosen });
        };
        self.after_security_type(chosen);
        Ok(Some(4))
    }

    fn after_security_type(&mut self, chosen: u8) {
        self.state = match chosen {
            SECURITY_VNC_AUTH => State::VncAuthChallenge,
            // Before 3.8 there is no SecurityResult after security type None.
            _ if self.version == ProtocolVersion::V3_8 => State::SecurityResult,
            _ => {
                self.send_client_init();
                State::ServerInit
            }
        };
    }

    fn read_vnc_auth_challenge(&mut self) -> Option<usize> {
        let challenge = self.received.first_chunk::<CHALLENGE_LEN>()?;
        let password = self.password_bytes();
        self.transmit
            .extend_from_slice(&vnc_auth::response(password, challenge));
        self.state = State::SecurityResult;
        Some(CHALLENGE_LEN)
    }

    fn read_security_result(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(status) = self.received.first_chunk::<4>() else {
            return Ok(None);
        };
        if u32::from_be_bytes(*status) != 0 {
            if self.version != ProtocolVersion::V3_8 {
                return Err(HandshakeError::SecurityFailed { reason: None });
            }
            return match self.read_reason(4)? {
                Some(reason) => Err(HandshakeError::SecurityFailed {
                    reason: Some(reason),
                }),
                None => Ok(None),
            };
        }
        self.send_client_init();
        self.state = State::ServerInit;
        Ok(Some(4))
    }

    fn send_client_init(&mut self) {
        self.transmit.push(u8::from(self.shared));
    }

    fn read_server_init(&mut self) -> Result<Option<ServerInit>, HandshakeError> {
        const HEADER: usize = 2 + 2 + PixelFormat::LEN + 4;
        let Some(header) = self.received.first_chunk::<HEADER>() else {
            return Ok(None);
        };
        let name_length = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
        check_limit("name-length", name_length, self.limits.max_name_length)?;
        let end = HEADER.saturating_add(name_length as usize);
        let Some(name) = self.received.get(HEADER..end) else {
            return Ok(None);
        };
        let init = ServerInit {
            width: u16::from_be_bytes([header[0], header[1]]),
            height: u16::from_be_bytes([header[2], header[3]]),
            pixel_format: PixelFormat::from_bytes(header[4..20].try_into().unwrap()),
            name: DesktopName::new(name.to_vec()),
        };
        self.received.drain(..end);
        self.state = State::Done;
        Ok(Some(init))
    }

    /// Reads a U32 length and that many bytes starting at `offset`, as a reason string.
    fn read_reason(&self, offset: usize) -> Result<Option<String>, HandshakeError> {
        let Some(length) = self
            .received
            .get(offset..offset + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        else {
            return Ok(None);
        };
        check_limit("reason-length", length, self.limits.max_reason_length)?;
        let start = offset + 4;
        Ok(self
            .received
            .get(start..start.saturating_add(length as usize))
            .map(|b| String::from_utf8_lossy(b).into_owned()))
    }
}

impl std::fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("version", &self.version)
            .field("state", &self.state)
            .field("encrypted", &self.encrypted)
            .finish_non_exhaustive()
    }
}

fn check_limit(field: &'static str, length: u32, max: u32) -> Result<(), HandshakeError> {
    if length > max {
        return Err(HandshakeError::LimitExceeded { field, length, max });
    }
    Ok(())
}
