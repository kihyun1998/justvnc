//! The server role's side of the handshake.

#[cfg(feature = "rsa-aes")]
mod rsa_aes;

use crate::limits::check_limit;
use crate::vencrypt::{self, X509};
use crate::vnc_auth::{self, CHALLENGE_LEN};
use crate::{Channel, HandshakeError, Password, ProtocolVersion, RsaAes, ServerInit};

const SECURITY_VENCRYPT: u8 = 19;
const VENCRYPT_VERSION_REFUSED: u8 = 0xff;
const MAX_PLAIN_FIELD: u32 = 1024;

/// A login the server role can offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityType {
    /// No password, and nothing is encrypted.
    None,
    /// VNC authentication, of which only a password's first 8 bytes count. Nothing is encrypted.
    VncAuth,
    /// The session inside TLS with the host's certificate, and no password (VeNCrypt's X509None).
    X509None,
    /// VNC authentication and the session inside TLS with the host's certificate (VeNCrypt's
    /// X509Vnc).
    X509Vnc,
    /// A user name, a password and the session inside TLS with the host's certificate (VeNCrypt's
    /// X509Plain).
    X509Plain,
    /// A password, with a user name where [`RsaAes::asks_username`](crate::RsaAes) is on, and the
    /// session, encrypted with a 128-bit key that both sides' RSA keys protect (security type 5).
    RsaAes128,
    /// As `RsaAes128`, with a 256-bit key (security type 129).
    RsaAes256,
    /// As `RsaAes128`, but only the login is encrypted (security type 6): the session after it is
    /// not.
    RsaAes128LoginOnly,
    /// As `RsaAes128LoginOnly`, with a 256-bit key (security type 130).
    RsaAes256LoginOnly,
}

impl SecurityType {
    /// Whether the login needs TLS, with a certificate of the host's.
    pub fn uses_tls(self) -> bool {
        self.x509().is_some()
    }

    fn value(self) -> u8 {
        match self {
            Self::None => 1,
            Self::VncAuth => 2,
            Self::X509None | Self::X509Vnc | Self::X509Plain => SECURITY_VENCRYPT,
            Self::RsaAes128 => 5,
            Self::RsaAes256 => 129,
            Self::RsaAes128LoginOnly => 6,
            Self::RsaAes256LoginOnly => 130,
        }
    }

    fn x509(self) -> Option<X509> {
        match self {
            Self::X509None => Some(X509::None),
            Self::X509Vnc => Some(X509::VncAuth),
            Self::X509Plain => Some(X509::Plain),
            _ => None,
        }
    }

    fn uses_rsa_aes(self) -> bool {
        matches!(
            self,
            Self::RsaAes128 | Self::RsaAes256 | Self::RsaAes128LoginOnly | Self::RsaAes256LoginOnly
        )
    }
}

/// What a client logs in with, for the host to decide on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    /// The answer to VNC authentication's challenge.
    VncAuth {
        challenge: [u8; CHALLENGE_LEN],
        response: [u8; CHALLENGE_LEN],
    },
    /// A password, and the user name where the login asks for one.
    Password {
        username: Option<String>,
        password: Password,
    },
}

impl Credentials {
    /// Whether the client knows `password`, compared in constant time. In VNC authentication only
    /// the first 8 bytes count. The user name is not looked at: a host that tells users apart checks
    /// it too.
    pub fn matches_password(&self, password: &[u8]) -> bool {
        match self {
            Self::VncAuth {
                challenge,
                response,
            } => vnc_auth::verify(password, challenge, response),
            Self::Password { password: sent, .. } => vnc_auth::equal(password, sent.as_bytes()),
        }
    }
}

/// What the handshake needs from its host before it can go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The client sent its credentials. Decide with `accept` or `reject`.
    Authenticate(Credentials),
    /// The client chose a login without a password, and the handshake was made `confirming_none`.
    /// Decide with `accept` or `reject`.
    NoAuthentication,
    /// The client chose a login over TLS. Send what `take_transmit` gives, do the TLS handshake as
    /// the server, and call `tls_started`. Bytes received before that call are an error
    /// ([`HandshakeError::DataBeforeTls`]).
    StartTls,
    /// The client sent ClientInit. Answer with `server_init`.
    ClientInit { shared: bool },
}

/// Drives the server side of the RFB handshake from received bytes. Its ProtocolVersion is
/// ready to send as soon as it is made. Its `Debug` output leaves out the bytes received and the
/// bytes waiting to be sent, which can hold a password.
pub struct ServerHandshake {
    offered: ProtocolVersion,
    version: ProtocolVersion,
    security: Vec<SecurityType>,
    challenge: [u8; CHALLENGE_LEN],
    confirm_none: bool,
    chosen: Option<SecurityType>,
    encrypted: bool,
    #[cfg(feature = "rsa-aes")]
    rsa_aes: Option<rsa_aes::Host>,
    state: State,
    step: Option<Step>,
    channel: Channel,
    received: Vec<u8>,
    transmit: Vec<u8>,
}

#[derive(Debug)]
enum State {
    Version,
    SecurityType,
    VeNCryptVersion,
    VeNCryptSubtype,
    StartTls(X509),
    #[cfg(feature = "rsa-aes")]
    RsaAes(Box<rsa_aes::Login>),
    VncAuthResponse,
    Plain,
    Deciding,
    ClientInit,
    ServerInit,
    Done,
    Failed(HandshakeError),
}

impl ServerHandshake {
    /// A handshake offering `version` (3.3, 3.7 or 3.8) and `security`, in order of preference. The
    /// logins over TLS are one security type to a client, offered where the first of them stands. A
    /// 3.3 client gets the first login that 3.3 has, None or VNC authentication, and is refused
    /// where there is none.
    ///
    /// `challenge` is sent if VNC authentication is chosen; it must be random.
    ///
    /// # Panics
    ///
    /// If `security` is empty, holds more than 255 types, or holds an RSA-AES login: that needs a
    /// key, which [`ServerHandshake::with_rsa_aes`] takes.
    pub fn new(
        version: ProtocolVersion,
        security: Vec<SecurityType>,
        challenge: [u8; CHALLENGE_LEN],
    ) -> Self {
        Self::with_rsa_aes(version, security, challenge, None, |_| {})
    }

    /// As [`ServerHandshake::new`], for a `security` that may hold RSA-AES logins, for which
    /// `rsa_aes` has the key. `random` overwrites the bytes it is given with random ones. The keys
    /// of an RSA-AES session come from it, so it has to be fit for cryptography. Without `rsa_aes`
    /// it is not called.
    ///
    /// # Panics
    ///
    /// If `security` is empty, holds more than 255 types, or holds an RSA-AES login while `rsa_aes`
    /// is `None`.
    pub fn with_rsa_aes(
        version: ProtocolVersion,
        security: Vec<SecurityType>,
        challenge: [u8; CHALLENGE_LEN],
        rsa_aes: Option<RsaAes>,
        #[cfg_attr(not(feature = "rsa-aes"), expect(unused_variables))] random: fn(&mut [u8]),
    ) -> Self {
        assert!(
            (1..=255).contains(&security.len()),
            "one to 255 security types"
        );
        assert!(
            rsa_aes.is_some() || !security.iter().any(|login| login.uses_rsa_aes()),
            "an RSA-AES login needs a key"
        );
        Self {
            offered: version,
            version,
            security,
            challenge,
            confirm_none: false,
            chosen: None,
            encrypted: false,
            #[cfg(feature = "rsa-aes")]
            rsa_aes: rsa_aes.map(|rsa_aes| rsa_aes::Host::new(rsa_aes, random)),
            state: State::Version,
            step: None,
            channel: Channel::default(),
            received: Vec::new(),
            transmit: version.to_bytes().to_vec(),
        }
    }

    /// Makes the logins without a password wait for the host too: each is reported as
    /// `Step::NoAuthentication` and answered with `accept` or `reject`, as credentials are.
    /// A Proxy uses this to hold the Viewer until the Target has answered.
    pub fn confirming_none(mut self) -> Self {
        self.confirm_none = true;
        self
    }

    /// Feeds bytes from the client. Returns a step when the host has to act; after acting, call
    /// it again (with no bytes if none came) to go on with what is already buffered. After an error,
    /// every later call returns it again, and `take_transmit` can hold what the client is told.
    pub fn receive(&mut self, data: &[u8]) -> Result<Option<Step>, HandshakeError> {
        self.channel.receive(data);
        let result = self.advance();
        if let Err(error) = &result {
            self.state = State::Failed(error.clone());
        }
        result
    }

    fn advance(&mut self) -> Result<Option<Step>, HandshakeError> {
        loop {
            if let Some(step) = self.step.take() {
                return Ok(Some(step));
            }
            let consumed = match &self.state {
                State::Version => self.read_version()?,
                State::SecurityType => self.read_security_type()?,
                State::VeNCryptVersion => self.read_vencrypt_version()?,
                State::VeNCryptSubtype => self.read_vencrypt_subtype()?,
                State::StartTls(_) if self.received.is_empty() => None,
                State::StartTls(_) => return Err(HandshakeError::DataBeforeTls),
                #[cfg(feature = "rsa-aes")]
                State::RsaAes(_) => self.read_rsa_aes()?,
                State::VncAuthResponse => self.read_vnc_auth_response(),
                State::Plain => self.read_plain()?,
                State::ClientInit => self.read_client_init(),
                State::Deciding | State::ServerInit | State::Done => return Ok(None),
                State::Failed(error) => return Err(error.clone()),
            };
            match consumed {
                Some(consumed) => {
                    self.received.drain(..consumed);
                }
                None => match self.channel.read()? {
                    Some(bytes) => self.received.extend(bytes),
                    None => return Ok(None),
                },
            }
        }
    }

    /// Accepts the credentials of the last `Step::Authenticate`, or the `Step::NoAuthentication`.
    pub fn accept(&mut self) {
        if matches!(self.state, State::Deciding) {
            if self.has_security_result() {
                self.send(&0u32.to_be_bytes());
            }
            self.state = State::ClientInit;
        }
    }

    /// Rejects the credentials of the last `Step::Authenticate`, or the `Step::NoAuthentication`.
    /// Under 3.8 the client is told `reason`; after None before 3.8 it is told nothing, and the
    /// host closes the connection. Every later `receive` returns the failure.
    pub fn reject(&mut self, reason: &str) {
        if !matches!(self.state, State::Deciding) {
            return;
        }
        let mut result = Vec::new();
        if self.has_security_result() {
            result.extend_from_slice(&1u32.to_be_bytes());
        }
        let reason = (self.version == ProtocolVersion::V3_8).then(|| {
            result.extend_from_slice(&string(reason));
            reason.to_owned()
        });
        self.send(&result);
        self.state = State::Failed(HandshakeError::SecurityFailed { reason });
    }

    /// The host has TLS up: what `receive` takes from now on is decrypted, and what
    /// `take_transmit` gives goes out encrypted. Call `receive` after it, with no bytes if none
    /// came. Does nothing where the handshake does not wait for TLS.
    pub fn tls_started(&mut self) {
        let State::StartTls(subtype) = self.state else {
            return;
        };
        if self.step.is_some() || !self.received.is_empty() {
            return;
        }
        self.encrypted = true;
        match subtype {
            X509::None => self.finish_without_password(),
            X509::VncAuth => self.send_challenge(),
            X509::Plain => self.state = State::Plain,
        }
    }

    /// Sends ServerInit after `Step::ClientInit`, which completes the handshake.
    pub fn server_init(&mut self, init: &ServerInit) {
        if matches!(self.state, State::ServerInit) {
            self.send(&init.to_bytes());
            self.state = State::Done;
        }
    }

    /// Whether ServerInit has been sent.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Whether the session is encrypted: inside TLS, or by RSA-AES. A login that was protected alone
    /// ([`SecurityType::RsaAes128LoginOnly`], [`SecurityType::RsaAes256LoginOnly`]) leaves it
    /// `false`.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// The version both sides speak, once the client has answered.
    pub fn version(&self) -> ProtocolVersion {
        self.version
    }

    /// Bytes to send to the client, emptied by the call.
    pub fn take_transmit(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.transmit)
    }

    /// Bytes received after ClientInit, which belong to the messages that follow ServerInit. Where the
    /// session is encrypted, more can wait in [`ServerHandshake::take_channel`].
    pub fn take_remaining(&mut self) -> Vec<u8> {
        if !self.is_done() {
            return Vec::new();
        }
        let mut remaining = std::mem::take(&mut self.received);
        if !self.encrypted
            && let Ok(Some(rest)) = self.channel.read()
        {
            remaining.extend(rest);
        }
        remaining
    }

    /// The layer the messages after ServerInit go through, in both directions, once the handshake
    /// has completed.
    pub fn take_channel(&mut self) -> Channel {
        if !self.is_done() {
            return Channel::default();
        }
        std::mem::take(&mut self.channel)
    }

    fn send(&mut self, bytes: &[u8]) {
        self.transmit.extend(self.channel.seal(bytes));
    }

    fn read_version(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(bytes) = self.received.first_chunk::<{ ProtocolVersion::LEN }>() else {
            return Ok(None);
        };
        let client = ProtocolVersion::parse(bytes).ok_or(HandshakeError::MalformedVersion)?;
        if client.major != 3 {
            return Err(HandshakeError::UnsupportedClientVersion { client });
        }
        let spoken = match client.minor {
            8.. => ProtocolVersion::V3_8,
            7 => ProtocolVersion::V3_7,
            _ => ProtocolVersion::V3_3,
        };
        self.version = spoken.min(self.offered);
        if self.version == ProtocolVersion::V3_3 {
            self.choose_for_3_3()?;
        } else {
            let mut offered: Vec<u8> = Vec::new();
            for login in &self.security {
                if !(login.uses_tls() && offered.contains(&SECURITY_VENCRYPT)) {
                    offered.push(login.value());
                }
            }
            self.transmit.push(offered.len() as u8);
            self.transmit.extend(offered);
            self.state = State::SecurityType;
        }
        Ok(Some(ProtocolVersion::LEN))
    }

    fn choose_for_3_3(&mut self) -> Result<(), HandshakeError> {
        let mut security = self.security.iter().copied();
        let chosen =
            security.find(|login| matches!(login, SecurityType::None | SecurityType::VncAuth));
        let Some(chosen) = chosen else {
            let version = self.version;
            let refusal = HandshakeError::NoSecurityTypeForVersion { version };
            self.transmit.extend_from_slice(&0u32.to_be_bytes());
            self.transmit.extend(string(&refusal.to_string()));
            return Err(refusal);
        };
        self.transmit
            .extend_from_slice(&u32::from(chosen.value()).to_be_bytes());
        self.after_security_type(chosen);
        Ok(())
    }

    fn read_security_type(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&value) = self.received.first() else {
            return Ok(None);
        };
        let Some(&chosen) = self.security.iter().find(|t| t.value() == value) else {
            return Err(HandshakeError::UnexpectedSecurityType {
                value: u32::from(value),
            });
        };
        self.after_security_type(chosen);
        Ok(Some(1))
    }

    fn has_security_result(&self) -> bool {
        self.version == ProtocolVersion::V3_8 || self.chosen != Some(SecurityType::None)
    }

    fn after_security_type(&mut self, chosen: SecurityType) {
        self.chosen = Some(chosen);
        match chosen {
            SecurityType::None => self.finish_without_password(),
            SecurityType::VncAuth => self.send_challenge(),
            SecurityType::X509None | SecurityType::X509Vnc | SecurityType::X509Plain => {
                self.transmit.extend_from_slice(&vencrypt::VERSION);
                self.state = State::VeNCryptVersion;
            }
            SecurityType::RsaAes128
            | SecurityType::RsaAes256
            | SecurityType::RsaAes128LoginOnly
            | SecurityType::RsaAes256LoginOnly => {
                #[cfg(feature = "rsa-aes")]
                self.start_rsa_aes(chosen);
            }
        }
    }

    fn finish_without_password(&mut self) {
        self.state = State::Deciding;
        if self.confirm_none {
            self.step = Some(Step::NoAuthentication);
        } else {
            self.accept();
        }
    }

    fn send_challenge(&mut self) {
        self.send(&self.challenge.clone());
        self.state = State::VncAuthResponse;
    }

    fn read_vencrypt_version(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&version) = self.received.first_chunk::<2>() else {
            return Ok(None);
        };
        if version != vencrypt::VERSION {
            self.transmit.push(VENCRYPT_VERSION_REFUSED);
            let [major, minor] = version;
            return Err(HandshakeError::UnsupportedVeNCryptVersion { major, minor });
        }
        let subtypes: Vec<X509> = self.security.iter().filter_map(|t| t.x509()).collect();
        self.transmit.extend([0, subtypes.len() as u8]);
        for subtype in subtypes {
            self.transmit
                .extend_from_slice(&subtype.number().to_be_bytes());
        }
        self.state = State::VeNCryptSubtype;
        Ok(Some(2))
    }

    fn read_vencrypt_subtype(&mut self) -> Result<Option<usize>, HandshakeError> {
        let Some(&number) = self.received.first_chunk::<4>() else {
            return Ok(None);
        };
        let value = u32::from_be_bytes(number);
        let mut offered = self
            .security
            .iter()
            .filter_map(|&login| Some((login, login.x509()?)));
        let Some((login, subtype)) = offered.find(|(_, subtype)| subtype.number() == value) else {
            self.transmit.push(0);
            return Err(HandshakeError::UnexpectedVeNCryptSubtype { value });
        };
        self.chosen = Some(login);
        self.transmit.push(1);
        self.step = Some(Step::StartTls);
        self.state = State::StartTls(subtype);
        Ok(Some(4))
    }

    fn read_vnc_auth_response(&mut self) -> Option<usize> {
        let response = *self.received.first_chunk::<CHALLENGE_LEN>()?;
        self.decide(Credentials::VncAuth {
            challenge: self.challenge,
            response,
        });
        Some(CHALLENGE_LEN)
    }

    fn read_plain(&mut self) -> Result<Option<usize>, HandshakeError> {
        const LENGTHS: usize = 4 + 4;
        let Some(lengths) = self.received.first_chunk::<LENGTHS>() else {
            return Ok(None);
        };
        let [a, b, c, d, e, f, g, h] = *lengths;
        let username_length = u32::from_be_bytes([a, b, c, d]);
        let password_length = u32::from_be_bytes([e, f, g, h]);
        check_limit("username-length", username_length, MAX_PLAIN_FIELD)?;
        check_limit("password-length", password_length, MAX_PLAIN_FIELD)?;
        let password_start = LENGTHS + username_length as usize;
        let end = password_start + password_length as usize;
        let Some(password) = self.received.get(password_start..end) else {
            return Ok(None);
        };
        let password = Password::new(password);
        let username = self.received[LENGTHS..password_start].to_vec();
        self.decide_password(Some(username), password);
        Ok(Some(end))
    }

    fn decide_password(&mut self, username: Option<Vec<u8>>, password: Password) {
        match username.map(String::from_utf8).transpose() {
            Ok(username) => self.decide(Credentials::Password { username, password }),
            Err(_) => {
                self.state = State::Deciding;
                self.reject("The user name is not UTF-8");
            }
        }
    }

    fn decide(&mut self, credentials: Credentials) {
        self.state = State::Deciding;
        self.step = Some(Step::Authenticate(credentials));
    }

    fn read_client_init(&mut self) -> Option<usize> {
        let shared = *self.received.first()? != 0;
        self.state = State::ServerInit;
        self.step = Some(Step::ClientInit { shared });
        Some(1)
    }
}

impl std::fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("version", &self.version)
            .field("security", &self.security)
            .field("chosen", &self.chosen)
            .field("state", &self.state)
            .field("encrypted", &self.encrypted)
            .finish_non_exhaustive()
    }
}

/// A U32 length and the bytes of `text`.
fn string(text: &str) -> Vec<u8> {
    let length = u32::try_from(text.len()).expect("reason fits a U32 length");
    [&length.to_be_bytes()[..], text.as_bytes()].concat()
}
