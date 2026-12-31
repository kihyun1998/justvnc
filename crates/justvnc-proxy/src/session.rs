use std::collections::VecDeque;

use justvnc_proto::client::ClientHandshake;
#[cfg(feature = "rsa-aes")]
use justvnc_proto::client::{ClientKey, rand_core};
use justvnc_proto::client_message::{self, ClientMessage, ClientMessageReader};
use justvnc_proto::server::{Credentials, SecurityType, ServerHandshake, Step};
use justvnc_proto::server_message::{self, Framed, ServerMessageReader};
use justvnc_proto::vnc_auth::CHALLENGE_LEN;
use justvnc_proto::{
    AlteredMessage, Channel, HandshakeError, Limits, MessageError, Password, PixelFormat,
    ProtocolVersion, RsaAes, ServerInit, ServerKey, encoding,
};

use crate::tap::{ForwardAll, Tap, TargetMessage, UpdateVerdict, Verdict};

/// How a Proxy session behaves.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The highest version offered to the Viewer: 3.3, 3.7 or 3.8.
    pub version: ProtocolVersion,
    /// The logins offered to the Viewer, most preferred first. The Viewer chooses, and may take an
    /// unencrypted one wherever the list holds one. A list that holds only logins that encrypt the
    /// session demands encryption: it keeps out every Viewer that has none of them. RFB 3.3 has only
    /// None and VNC authentication: the first of them is used, and without either a 3.3 Viewer is
    /// refused before it is asked for a credential.
    pub security: Vec<SecurityType>,
    /// How RSA-AES logs Viewers in. It is needed where `security` holds one of its logins, and comes
    /// only with the feature `rsa-aes`.
    pub rsa_aes: Option<RsaAes>,
    /// The ClientInit shared-flag sent to the Target: whether other clients stay connected.
    pub shared: bool,
    pub limits: Limits,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            version: ProtocolVersion::V3_8,
            security: vec![SecurityType::None],
            rsa_aes: None,
            shared: true,
            limits: Limits::default(),
        }
    }
}

/// How the session logs in to the Target ([`ProxySession::connect_target`]).
///
/// The default knows no credentials and no encrypted login. Whatever the Target's order, the
/// session takes RSA-AES that encrypts the session (security types 129 and 5) before VeNCrypt with a
/// certificate, that before RSA-AES that encrypts the login alone (130 and 6), and the unencrypted
/// logins last. It passes 130 and 6 over where it has no password and the Target offers None too.
#[derive(Debug, Clone, Default)]
pub struct TargetLogin {
    /// The user name, for a Target that asks for one with the password: VeNCrypt's X509Plain, and
    /// RSA-AES.
    pub username: Option<String>,
    /// The Target's own password.
    pub password: Option<Password>,
    /// Fail with [`HandshakeError::EncryptionUnavailable`], before a credential is sent, where the
    /// Target leg would not be encrypted.
    pub require_encryption: bool,
    /// The host can do TLS over the Target's stream and judge a certificate: it answers
    /// [`Event::StartTargetTls`].
    pub tls: bool,
    /// The host can judge a Target's RSA key: it answers [`Event::TargetKey`]. Without the feature
    /// `rsa-aes` this changes nothing.
    pub server_keys: bool,
}

/// What the session reports to its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The Viewer chose a login over TLS. The host sends what [`ProxySession::poll_viewer`] still
    /// has, does the TLS handshake as the server over the same stream, and calls
    /// [`ProxySession::viewer_tls_started`]. No credential has been asked for yet.
    StartViewerTls,
    /// The Viewer sent its credentials. Decide with [`ProxySession::accept`] or
    /// [`ProxySession::reject`]: for a fixed password, [`Credentials::matches_password`].
    ///
    /// VNC authentication uses only the first 8 bytes of a password. A host that takes one-time
    /// tokens as passwords should make each token's first 8 bytes as random as it can.
    Authenticate(Credentials),
    /// The Viewer passed security: its credentials were accepted, or it chose a login without any.
    ViewerAuthenticated {
        /// Whether the Viewer leg is encrypted: inside TLS, or by RSA-AES. It is not after a login
        /// that protected the credentials alone ([`SecurityType::RsaAes128LoginOnly`],
        /// [`SecurityType::RsaAes256LoginOnly`]).
        encrypted: bool,
    },
    /// Follows [`Event::ViewerAuthenticated`]. Connect to the Target and call
    /// [`ProxySession::connect_target`], or [`ProxySession::refuse`] it.
    TargetNeeded,
    /// The Target waits for TLS. Comes only where [`TargetLogin::tls`] is on. The host sends what
    /// [`ProxySession::poll_target`] still has, does the TLS handshake over the same stream, judges
    /// the Target's certificate, and calls [`ProxySession::target_tls_started`], or
    /// [`ProxySession::fail_target`]. No credential has been sent yet.
    StartTargetTls,
    /// The Target logs its clients in with RSA-AES and showed its key, which nothing vouches for.
    /// Comes only with the feature `rsa-aes`, where [`TargetLogin::server_keys`] is on. The host
    /// judges the key and calls `ProxySession::accept_target_key`, or
    /// [`ProxySession::fail_target`]. No credential has been sent yet.
    TargetKey(ServerKey),
    /// The Target's handshake completed. `desktop` is its ServerInit, which the Viewer is sent
    /// as it is; messages are relayed from then on.
    TargetConnected {
        desktop: ServerInit,
        /// Whether the Target leg is encrypted: inside TLS, or by RSA-AES. It is not after a login
        /// that protected the credentials alone (RSA-AES of security types 6 and 130).
        encrypted: bool,
    },
    /// The session ended. It is the last event, and comes once.
    Closed { reason: CloseReason },
}

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The host reported that the Viewer closed its connection.
    ViewerClosed,
    /// The host reported that the Target closed its connection.
    TargetClosed,
    /// The host reported that the Viewer's connection failed, with the error's text.
    ViewerLost(String),
    /// The host reported that the Target's connection failed after the login, with the error's text.
    TargetLost(String),
    /// The host rejected the Viewer or refused it a Target, with this reason.
    Refused(String),
    /// The Tap ended the session, with this reason.
    Ended(String),
    /// A leg broke the protocol, or failed its handshake.
    Failed(Error),
}

/// Why the session stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    ViewerHandshake(HandshakeError),
    TargetHandshake(HandshakeError),
    /// The host ended the login to the Target ([`ProxySession::fail_target`]).
    TargetLogin(TargetFailure),
    /// The Viewer sent more than 64 KiB while the session waited for the Target leg
    /// ([`ProxySession::receive_viewer`]).
    TooMuchFromViewer,
    /// A message from the Viewer that cannot be framed.
    Viewer(MessageError),
    /// A message from the Target that cannot be framed.
    Target(MessageError),
    /// The Viewer asked for a pixel format the Target's updates cannot be framed in: not
    /// valid, or colour-mapped.
    UnsupportedPixelFormat(PixelFormat),
    /// The Tap ended the session, with this reason.
    Ended(String),
}

/// Why the host ended the login to a Target. The tokio driver does so before a credential is sent,
/// except where the connection, or TLS after its handshake, fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetFailure {
    /// The Target's name is neither a DNS name nor an IP address, so no certificate can be checked
    /// for it.
    InvalidName,
    /// The connection failed outside TLS before the login was done, with this reason.
    Io(String),
    /// TLS failed, with this reason: its handshake, or what came in it before the login was done.
    Tls(String),
    /// The Target's certificate was not accepted.
    CertificateRefused,
    /// The Target's RSA key was not accepted.
    KeyRefused,
    /// The Proxy could not make its own RSA key for the login, with this reason.
    NoClientKey(String),
}

/// The reason a Viewer is given when the Target leg fails during the handshake. The Target's own
/// reason is not passed on.
const TARGET_FAILED: &str = "Connection to the Target failed";

const MAX_FROM_WAITING_VIEWER: usize = 64 * 1024;

/// A Proxy between one Viewer and one Target, as a state machine: bytes in from either leg,
/// bytes out to either leg.
#[derive(Debug)]
pub struct ProxySession<T = ForwardAll> {
    phase: Phase,
    tap: T,
    closed: bool,
    shared: bool,
    limits: Limits,
    events: VecDeque<Event>,
    to_viewer: Vec<u8>,
    to_target: Vec<u8>,
    failed: Option<Error>,
}

#[derive(Debug)]
enum Phase {
    Handshake {
        viewer: ServerHandshake,
        target: Option<Box<ClientHandshake>>,
        /// The Target's ServerInit, once its handshake is done.
        desktop: Option<ServerInit>,
        /// Target bytes received before there was a target handshake to give them to.
        early_target: Vec<u8>,
        /// The Viewer's security is settled and its SecurityResult waits for the Target.
        settled: bool,
        from_waiting_viewer: usize,
    },
    Relay {
        viewer_reader: ClientMessageReader,
        target_reader: ServerMessageReader,
        viewer: Leg,
        target: Leg,
    },
}

impl ProxySession {
    /// A session with a random VNC authentication challenge for the Viewer.
    ///
    /// # Panics
    ///
    /// Where [`ProxySession::with_challenge`] does, and if the operating system's random number source
    /// fails.
    pub fn new(config: ProxyConfig) -> Self {
        let mut challenge = [0; CHALLENGE_LEN];
        getrandom::fill(&mut challenge).expect("the system random number source works");
        Self::with_challenge(config, challenge)
    }

    /// A session that sends the Viewer `challenge` if VNC authentication is chosen. It must be
    /// random and never reused.
    ///
    /// # Panics
    ///
    /// If `config.security` is empty, holds more than 255 types, or holds an RSA-AES login while
    /// `config.rsa_aes` is `None`.
    pub fn with_challenge(config: ProxyConfig, challenge: [u8; CHALLENGE_LEN]) -> Self {
        #[cfg(feature = "rsa-aes")]
        return Self::with_challenge_and_random(config, challenge, |bytes| {
            getrandom::fill(bytes).expect("the system random number source works");
        });
        #[cfg(not(feature = "rsa-aes"))]
        {
            let viewer = ServerHandshake::new(config.version, config.security, challenge);
            Self::start(viewer, config.shared, config.limits)
        }
    }

    /// As [`ProxySession::with_challenge`], with the host's own random source for RSA-AES on the
    /// Viewer leg: `random` overwrites the bytes it is given with random ones. The leg's keys come
    /// from it, so it has to be fit for cryptography.
    #[cfg(feature = "rsa-aes")]
    pub fn with_challenge_and_random(
        config: ProxyConfig,
        challenge: [u8; CHALLENGE_LEN],
        random: fn(&mut [u8]),
    ) -> Self {
        let (version, security) = (config.version, config.security);
        let viewer = match config.rsa_aes {
            Some(rsa_aes) => {
                ServerHandshake::with_rsa_aes(version, security, challenge, rsa_aes, random)
            }
            None => ServerHandshake::new(version, security, challenge),
        };
        Self::start(viewer, config.shared, config.limits)
    }

    fn start(viewer: ServerHandshake, shared: bool, limits: Limits) -> Self {
        Self {
            phase: Phase::Handshake {
                viewer: viewer.confirming_none(),
                target: None,
                desktop: None,
                early_target: Vec::new(),
                settled: false,
                from_waiting_viewer: 0,
            },
            tap: ForwardAll,
            closed: false,
            shared,
            limits,
            events: VecDeque::new(),
            to_viewer: Vec::new(),
            to_target: Vec::new(),
            failed: None,
        }
    }
}

impl<T: Tap> ProxySession<T> {
    /// The session with `tap` looking at every message it relays.
    pub fn with_tap<U: Tap>(self, tap: U) -> ProxySession<U> {
        ProxySession {
            phase: self.phase,
            tap,
            closed: self.closed,
            shared: self.shared,
            limits: self.limits,
            events: self.events,
            to_viewer: self.to_viewer,
            to_target: self.to_target,
            failed: self.failed,
        }
    }

    pub fn tap(&self) -> &T {
        &self.tap
    }

    pub fn tap_mut(&mut self) -> &mut T {
        &mut self.tap
    }

    /// Tells the session that the Viewer closed its connection; [`Event::Closed`] follows.
    pub fn viewer_closed(&mut self) {
        self.close(CloseReason::ViewerClosed);
    }

    /// Tells the session that the Target closed its connection; [`Event::Closed`] follows. During
    /// the login to the Target a 3.8 Viewer is told that the connection to the Target failed.
    pub fn target_closed(&mut self) {
        if self.target_login().is_some() {
            self.tell_the_viewer_the_target_failed();
        }
        self.close(CloseReason::TargetClosed);
    }

    /// Tells the session that the Viewer's connection failed, with the error's text;
    /// [`Event::Closed`] follows.
    pub fn viewer_lost(&mut self, reason: &str) {
        self.close(CloseReason::ViewerLost(reason.to_owned()));
    }

    /// Tells the session that the Target's connection failed, with the error's text;
    /// [`Event::Closed`] follows. During the login to the Target this is
    /// [`ProxySession::fail_target`] with [`TargetFailure::Io`].
    pub fn target_lost(&mut self, reason: &str) {
        if self.target_login().is_some() {
            self.fail_target(TargetFailure::Io(reason.to_owned()));
        } else {
            self.close(CloseReason::TargetLost(reason.to_owned()));
        }
    }

    /// Feeds bytes received from the Viewer. After an error, every later call returns it again.
    ///
    /// From [`Event::TargetNeeded`] to [`Event::TargetConnected`] the session keeps what the Viewer
    /// sends. More than 64 KiB in that time ends it with [`Error::TooMuchFromViewer`].
    pub fn receive_viewer(&mut self, data: &[u8]) -> Result<(), Error> {
        self.guarded(|session| session.viewer_bytes(data))
    }

    /// Feeds bytes received from the Target. After an error, every later call returns it again.
    pub fn receive_target(&mut self, data: &[u8]) -> Result<(), Error> {
        self.guarded(|session| session.target_bytes(data))
    }

    /// The host has TLS up on the Viewer leg: from now on [`ProxySession::receive_viewer`] takes
    /// decrypted bytes, and what [`ProxySession::poll_viewer`] gives goes out encrypted. Does nothing
    /// unless the session waits for TLS ([`Event::StartViewerTls`]). Fails where the Viewer had sent
    /// more before TLS was up ([`HandshakeError::DataBeforeTls`]); the session has then ended.
    pub fn viewer_tls_started(&mut self) -> Result<(), Error> {
        if let Phase::Handshake { viewer, .. } = &mut self.phase {
            viewer.tls_started();
        }
        self.receive_viewer(&[])
    }

    /// Accepts the credentials of the last [`Event::Authenticate`]. The Viewer is not told
    /// until the Target leg is up; [`Event::TargetNeeded`] follows.
    pub fn accept(&mut self) {
        if let Phase::Handshake {
            viewer, settled, ..
        } = &mut self.phase
            && !*settled
        {
            *settled = true;
            let encrypted = viewer.is_encrypted();
            self.events
                .push_back(Event::ViewerAuthenticated { encrypted });
            self.events.push_back(Event::TargetNeeded);
        }
    }

    /// Rejects the credentials of the last [`Event::Authenticate`]. A 3.8 Viewer is told
    /// `reason`; then the session has ended.
    pub fn reject(&mut self, reason: &str) {
        self.refuse(reason);
    }

    /// Starts the Target leg: the host has connected to the Target, and `login` says how to log in
    /// to it. The Target speaks first, so nothing is sent until
    /// its bytes arrive through [`ProxySession::receive_target`]. Before [`Event::TargetNeeded`]
    /// it does nothing: the Viewer has not passed security yet.
    pub fn connect_target(&mut self, login: TargetLogin) {
        if let Phase::Handshake {
            target: target @ None,
            settled: true,
            ..
        } = &mut self.phase
        {
            *target = Some(Box::new(target_handshake(login, self.shared, self.limits)));
        }
        let early = match &mut self.phase {
            Phase::Handshake { early_target, .. } => std::mem::take(early_target),
            Phase::Relay { .. } => Vec::new(),
        };
        if !early.is_empty() {
            let _ = self.receive_target(&early);
        }
    }

    /// The host has TLS up on the Target leg and accepts the Target's certificate: from now on
    /// [`ProxySession::receive_target`] takes decrypted bytes, and what
    /// [`ProxySession::poll_target`] gives, a password among it, goes out encrypted. Does nothing
    /// unless the session waits for TLS ([`Event::StartTargetTls`]).
    pub fn target_tls_started(&mut self) {
        if let Some(handshake) = self.target_login() {
            handshake.tls_started();
        }
    }

    /// The host accepts the Target's key, and the login goes on with `client_key`, which must not be
    /// used for another one. Making it ([`ClientKey::generate`]) takes long enough to hold up an
    /// async runtime. `rng` gives the session's random number and the padding it is encrypted with.
    /// Does nothing unless the session waits for the answer ([`Event::TargetKey`]).
    #[cfg(feature = "rsa-aes")]
    pub fn accept_target_key(
        &mut self,
        client_key: ClientKey,
        rng: &mut impl rand_core::CryptoRng,
    ) {
        if let Some(handshake) = self.target_login() {
            handshake.accept_server_key(client_key, rng);
        }
    }

    /// Ends the session because the host cannot go on with the login to the Target, or will not. The
    /// reason is for the host and the Tap: a 3.8 Viewer is told only that the connection to the
    /// Target failed. Does nothing unless a login to the Target is under way.
    pub fn fail_target(&mut self, failure: TargetFailure) {
        if self.target_login().is_none() {
            return;
        }
        self.tell_the_viewer_the_target_failed();
        let _ = self.guarded(|_| Err(Error::TargetLogin(failure)));
    }

    /// Ends the session before the Target leg is up, telling a 3.8 Viewer `reason`: the host
    /// could not reach the Target, or will not let this Viewer through.
    pub fn refuse(&mut self, reason: &str) {
        if let Phase::Handshake { viewer, .. } = &mut self.phase {
            viewer.reject(reason);
            self.to_viewer.extend(viewer.take_transmit());
            if let Err(e) = viewer.receive(&[]) {
                self.failed.get_or_insert(Error::ViewerHandshake(e));
            }
            self.close(CloseReason::Refused(reason.to_owned()));
        }
    }

    /// Next bytes to send to the Viewer, if any.
    pub fn poll_viewer(&mut self) -> Option<Vec<u8>> {
        if let Phase::Handshake { viewer, .. } = &mut self.phase {
            self.to_viewer.extend(viewer.take_transmit());
        }
        let bytes = std::mem::take(&mut self.to_viewer);
        (!bytes.is_empty()).then_some(bytes)
    }

    /// Next bytes to send to the Target, if any.
    pub fn poll_target(&mut self) -> Option<Vec<u8>> {
        if let Phase::Handshake {
            target: Some(target),
            ..
        } = &mut self.phase
        {
            self.to_target.extend(target.take_transmit());
        }
        let bytes = std::mem::take(&mut self.to_target);
        (!bytes.is_empty()).then_some(bytes)
    }

    /// Next event for the host, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn target_is_up(&self) -> bool {
        match &self.phase {
            Phase::Handshake { desktop, .. } => desktop.is_some(),
            Phase::Relay { .. } => true,
        }
    }

    fn tell_the_viewer_the_target_failed(&mut self) {
        if let Phase::Handshake { viewer, .. } = &mut self.phase {
            viewer.reject(TARGET_FAILED);
        }
    }

    fn target_login(&mut self) -> Option<&mut ClientHandshake> {
        match &mut self.phase {
            Phase::Handshake {
                target: Some(handshake),
                desktop: None,
                ..
            } if self.failed.is_none() => Some(handshake),
            _ => None,
        }
    }

    fn guarded(&mut self, step: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = step(self);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
            let reason = match error {
                Error::Ended(reason) => CloseReason::Ended(reason.clone()),
                error => CloseReason::Failed(error.clone()),
            };
            self.close(reason);
        }
        result
    }

    fn close(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
            self.events.push_back(Event::Closed { reason });
        }
    }

    fn viewer_bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let Phase::Handshake {
            viewer,
            desktop,
            settled,
            from_waiting_viewer,
            ..
        } = &mut self.phase
        else {
            return self.relay_viewer(data);
        };
        if *settled && desktop.is_none() {
            *from_waiting_viewer += data.len();
            if *from_waiting_viewer > MAX_FROM_WAITING_VIEWER {
                return Err(Error::TooMuchFromViewer);
            }
        }
        match viewer.receive(data).map_err(Error::ViewerHandshake)? {
            Some(Step::StartTls) => self.events.push_back(Event::StartViewerTls),
            Some(Step::Authenticate(credentials)) => {
                self.events.push_back(Event::Authenticate(credentials));
            }
            Some(Step::NoAuthentication) => self.accept(),
            Some(Step::ClientInit { .. }) => self.start_relay()?,
            None => {}
        }
        Ok(())
    }

    fn target_bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let Phase::Handshake {
            viewer,
            target,
            desktop,
            early_target,
            ..
        } = &mut self.phase
        else {
            return self.relay_target(data);
        };
        let Some(handshake) = target else {
            early_target.extend_from_slice(data);
            return Ok(());
        };
        let waited = awaited_from_host(handshake).is_some();
        let init = match handshake.receive(data) {
            Ok(Some(init)) => init,
            Ok(None) => {
                if !waited {
                    self.events.extend(awaited_from_host(handshake));
                }
                return Ok(());
            }
            Err(e) => {
                viewer.reject(TARGET_FAILED);
                return Err(Error::TargetHandshake(e));
            }
        };
        self.events.push_back(Event::TargetConnected {
            desktop: init.clone(),
            encrypted: handshake.is_encrypted(),
        });
        *desktop = Some(init);
        // The Target is up: now the Viewer is told its security succeeded.
        viewer.accept();
        let step = viewer.receive(&[]).map_err(Error::ViewerHandshake)?;
        if let Some(Step::ClientInit { .. }) = step {
            self.start_relay()?;
        }
        Ok(())
    }

    /// Sends the Viewer the Target's ServerInit and starts relaying, once the Viewer has sent
    /// ClientInit and the Target its ServerInit.
    fn start_relay(&mut self) -> Result<(), Error> {
        let Phase::Handshake {
            viewer,
            target: Some(target),
            desktop: Some(desktop),
            ..
        } = &mut self.phase
        else {
            return Ok(());
        };
        viewer.server_init(desktop);
        self.to_viewer.extend(viewer.take_transmit());
        self.to_target.extend(target.take_transmit());
        let viewer = Leg {
            received: viewer.take_remaining(),
            channel: viewer.is_encrypted().then(|| viewer.take_channel()),
        };
        let target = Leg {
            received: target.take_remaining(),
            channel: target.is_encrypted().then(|| target.take_channel()),
        };
        let desktop = desktop.clone();
        self.tap.relay_started(&desktop);
        self.phase = Phase::Relay {
            viewer_reader: ClientMessageReader::new(self.limits),
            target_reader: ServerMessageReader::new(
                &desktop.pixel_format,
                desktop.width,
                desktop.height,
                self.limits,
            ),
            viewer,
            target,
        };
        self.relay_viewer(&[])?;
        self.relay_target(&[])
    }

    fn relay_viewer(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Phase::Relay { viewer, .. } = &mut self.phase {
            viewer.receive(data);
        }
        self.relay_viewer_messages()?;
        while let Phase::Relay { viewer, .. } = &mut self.phase
            && viewer.decrypt_next().map_err(|e| Error::Viewer(e.into()))?
        {
            self.relay_viewer_messages()?;
        }
        Ok(())
    }

    fn relay_viewer_messages(&mut self) -> Result<(), Error> {
        let Self {
            phase:
                Phase::Relay {
                    viewer_reader,
                    target_reader,
                    viewer,
                    target,
                },
            tap,
            to_target,
            ..
        } = self
        else {
            return Ok(());
        };
        let mut at = 0;
        let result = (|| {
            while let Some((message, used)) = viewer_reader
                .next(&viewer.received[at..])
                .map_err(Error::Viewer)?
            {
                let bytes = &viewer.received[at..at + used];
                at += used;
                let (message, bytes) = match tap.viewer_message(&message) {
                    Verdict::Forward => (message, Some(bytes)),
                    Verdict::Drop => continue,
                    Verdict::Replace(replacement) => (replacement, None),
                    Verdict::End(reason) => return Err(Error::Ended(reason)),
                };
                let encoded =
                    || bytes.map_or_else(|| client_message::encode(&message), <[u8]>::to_vec);
                let forwarded = match &message {
                    ClientMessage::SetPixelFormat(format) => {
                        if !format.true_colour || !format.is_valid() {
                            return Err(Error::UnsupportedPixelFormat(*format));
                        }
                        target_reader.set_pixel_format(format);
                        encoded()
                    }
                    ClientMessage::SetEncodings(encodings) => {
                        let narrowed = narrow_encodings(encodings);
                        target_reader.set_last_rect(narrowed.contains(&encoding::LAST_RECT));
                        client_message::set_encodings(&narrowed)
                    }
                    _ => encoded(),
                };
                target.send(to_target, &forwarded);
                tap.forwarded_to_target(&forwarded);
            }
            Ok(())
        })();
        viewer.received.drain(..at);
        result
    }

    fn relay_target(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Phase::Relay { target, .. } = &mut self.phase {
            target.receive(data);
        }
        self.relay_target_messages()?;
        while let Phase::Relay { target, .. } = &mut self.phase
            && target.decrypt_next().map_err(|e| Error::Target(e.into()))?
        {
            self.relay_target_messages()?;
        }
        Ok(())
    }

    fn relay_target_messages(&mut self) -> Result<(), Error> {
        let Self {
            phase:
                Phase::Relay {
                    target_reader,
                    viewer,
                    target,
                    ..
                },
            tap,
            to_viewer,
            ..
        } = self
        else {
            return Ok(());
        };
        let mut at = 0;
        let result = (|| {
            while let Some((framed, used)) = target_reader
                .next(&target.received[at..])
                .map_err(Error::Target)?
            {
                let bytes = &target.received[at..at + used];
                at += used;
                let message = match framed {
                    Framed::Bell => TargetMessage::Bell,
                    Framed::CutText(text) => TargetMessage::CutText(text),
                    piece => match tap.target_update(&piece) {
                        UpdateVerdict::Forward => {
                            if !bytes.is_empty() {
                                viewer.send(to_viewer, bytes);
                                tap.forwarded_to_viewer(bytes);
                            }
                            continue;
                        }
                        UpdateVerdict::End(reason) => return Err(Error::Ended(reason)),
                    },
                };
                let forwarded = match tap.target_message(&message) {
                    Verdict::Forward => bytes.to_vec(),
                    Verdict::Drop => continue,
                    Verdict::Replace(TargetMessage::Bell) => server_message::bell().to_vec(),
                    Verdict::Replace(TargetMessage::CutText(text)) => {
                        server_message::server_cut_text(&text)
                    }
                    Verdict::End(reason) => return Err(Error::Ended(reason)),
                };
                viewer.send(to_viewer, &forwarded);
                tap.forwarded_to_viewer(&forwarded);
            }
            Ok(())
        })();
        target.received.drain(..at);
        result
    }
}

#[derive(Debug)]
struct Leg {
    channel: Option<Channel>,
    received: Vec<u8>,
}

impl Leg {
    fn receive(&mut self, data: &[u8]) {
        match &mut self.channel {
            Some(channel) => channel.receive(data),
            None => self.received.extend_from_slice(data),
        }
    }

    fn decrypt_next(&mut self) -> Result<bool, AlteredMessage> {
        let Some(channel) = &mut self.channel else {
            return Ok(false);
        };
        let decrypted = channel.read()?;
        self.received.extend(decrypted.iter().flatten());
        Ok(decrypted.is_some())
    }

    fn send(&mut self, waiting: &mut Vec<u8>, message: &[u8]) {
        match &mut self.channel {
            Some(channel) => waiting.extend(channel.seal(message)),
            None => waiting.extend_from_slice(message),
        }
    }
}

fn target_handshake(login: TargetLogin, shared: bool, limits: Limits) -> ClientHandshake {
    let mut handshake = ClientHandshake::new(shared, login.password, limits);
    if let Some(username) = login.username {
        handshake = handshake.with_username(username);
    }
    if login.require_encryption {
        handshake = handshake.requiring_encryption();
    }
    if login.tls {
        handshake = handshake.with_tls();
    }
    #[cfg(feature = "rsa-aes")]
    if login.server_keys {
        handshake = handshake.with_server_keys();
    }
    handshake
}

fn awaited_from_host(target: &ClientHandshake) -> Option<Event> {
    #[cfg(feature = "rsa-aes")]
    if let Some(key) = target.server_key() {
        return Some(Event::TargetKey(key.clone()));
    }
    target.wants_tls().then_some(Event::StartTargetTls)
}

/// The encodings from `offered` whose rectangles the Proxy can frame, in the Viewer's order:
/// Raw, CopyRect, Tight, ZRLE, DesktopSize and LastRect, and Tight's quality and compression
/// levels, which change only what is inside a Tight rectangle.
pub fn narrow_encodings(offered: &[i32]) -> Vec<i32> {
    const QUALITY_LEVELS: std::ops::RangeInclusive<i32> = -32..=-23;
    const COMPRESS_LEVELS: std::ops::RangeInclusive<i32> = -256..=-247;
    offered
        .iter()
        .copied()
        .filter(|e| {
            [
                encoding::RAW,
                encoding::COPY_RECT,
                encoding::TIGHT,
                encoding::ZRLE,
                encoding::DESKTOP_SIZE,
                encoding::LAST_RECT,
            ]
            .contains(e)
                || QUALITY_LEVELS.contains(e)
                || COMPRESS_LEVELS.contains(e)
        })
        .collect()
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ViewerHandshake(_) => f.write_str("the Viewer's handshake failed"),
            Self::TargetHandshake(_) => f.write_str("the Target's handshake failed"),
            Self::TargetLogin(_) => f.write_str("the login to the Target was ended"),
            Self::TooMuchFromViewer => {
                f.write_str("the Viewer sent more than 64 KiB before the Target was connected")
            }
            Self::Viewer(_) => f.write_str("the Viewer sent a message that cannot be framed"),
            Self::Target(_) => f.write_str("the Target sent a message that cannot be framed"),
            Self::UnsupportedPixelFormat(format) => {
                write!(f, "pixel format not supported: {format}")
            }
            Self::Ended(reason) => write!(f, "the Tap ended the session: {reason:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ViewerHandshake(e) | Self::TargetHandshake(e) => Some(e),
            Self::TargetLogin(e) => Some(e),
            Self::Viewer(e) | Self::Target(e) => Some(e),
            Self::TooMuchFromViewer | Self::UnsupportedPixelFormat(_) | Self::Ended(_) => None,
        }
    }
}

impl std::fmt::Display for TargetFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName => {
                f.write_str("the Target's name is neither a DNS name nor an IP address")
            }
            Self::Io(reason) => write!(f, "the connection to the Target failed: {reason:?}"),
            Self::Tls(reason) => write!(f, "TLS with the Target failed: {reason:?}"),
            Self::CertificateRefused => f.write_str("the Target's certificate was not accepted"),
            Self::KeyRefused => f.write_str("the Target's RSA key was not accepted"),
            Self::NoClientKey(reason) => {
                write!(f, "the Proxy could not make its RSA key: {reason:?}")
            }
        }
    }
}

impl std::error::Error for TargetFailure {}
