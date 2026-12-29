use std::collections::VecDeque;

use justvnc_decode::{DecodeError, cursor};
use justvnc_proto::client::ClientHandshake;
#[cfg(feature = "rsa-aes")]
use justvnc_proto::client::{ClientKey, rand_core};
use justvnc_proto::server_message::{Framed, ServerMessageReader};
use justvnc_proto::{
    Channel, HandshakeError, Limits, MessageError, NotLatin1, Password, PixelFormat, Rect,
    ServerInit, ServerKey, client_message, encoding,
};

use crate::clipboard::Clipboard;
use crate::continuous_updates::{ContinuousUpdates, ContinuousUpdatesError};
use crate::desktop_size::{DesktopSize, DesktopSizeAnswer, DesktopSizeError};
use crate::encoding_list::EncodingList;
use crate::event_queue::{EncodedRectangle, EventQueue};
use crate::fence::Fences;
use crate::key_positions::KeyPositions;
use crate::outbox::Outbox;

/// An encoding the session can ask the server for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Encoding {
    Raw,
    CopyRect,
    Zrle,
    Tight,
}

impl Encoding {
    pub(crate) fn number(self) -> i32 {
        match self {
            Self::Raw => encoding::RAW,
            Self::CopyRect => encoding::COPY_RECT,
            Self::Zrle => encoding::ZRLE,
            Self::Tight => encoding::TIGHT,
        }
    }
}

/// Whether a session has to be encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encryption {
    /// Encrypted where the server and the host can do it, and unencrypted otherwise.
    /// [`ClientSession::is_encrypted`] says which. Somebody on the network can bring such a session
    /// down to an unencrypted one: use `Require` for a server that was encrypted before.
    #[default]
    Prefer,
    /// Encrypted, or the handshake fails with [`HandshakeError::EncryptionUnavailable`] before a
    /// credential is sent.
    Require,
}

/// What a host can do for its session ([`ClientSession::with_host`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Host {
    /// It can do TLS over the session's stream: it answers [`Event::StartTls`]. The session may
    /// then choose VeNCrypt with a certificate.
    pub tls: bool,
    /// It can judge a server's RSA key: it answers [`Event::ServerKey`]. With the feature
    /// `rsa-aes` the session may then choose RSA-AES; without it, this changes nothing.
    pub server_keys: bool,
}

/// How a client session behaves.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Ask the server to leave other clients connected (ClientInit shared-flag).
    pub shared: bool,
    /// Password for VNC authentication, which is never chosen without one, and for X509Plain,
    /// RSA-AES and MS-Logon, which give it to the server as it is, encrypted. For MS-Logon it is the
    /// Windows account's, in UTF-8 and at most 63 bytes long.
    pub password: Option<Password>,
    /// User name for a server that asks for one with the password, over TLS (VeNCrypt's X509Plain),
    /// in RSA-AES or in MS-Logon. For MS-Logon it is the Windows account's, with its domain where it
    /// has one (`DOMAIN\user`).
    pub username: Option<String>,
    /// Log in with MS-Logon II where the server offers no other login the session can use, as
    /// UltraVNC did before 1.8.2.3. Off by default, because anyone who can read the network traffic
    /// can work out the Windows password from it. Off, such a server is refused with
    /// [`HandshakeError::MsLogonIINotAllowed`]: a host can then explain the risk to its user, and
    /// connect again with this on. MS-Logon III and IV need no setting. Without the feature
    /// `ms-logon` the session knows none of the three, and this changes nothing.
    pub allow_ms_logon_ii: bool,
    /// Whether the session has to be encrypted.
    pub encryption: Encryption,
    /// Pixel format to ask the server for. Without one, the server's own format is used.
    pub pixel_format: Option<PixelFormat>,
    pub limits: Limits,
    /// Encodings to ask the server for, most preferred first. The order is a hint the server may
    /// ignore, and a server may send Raw even when it is not listed.
    pub encodings: Vec<Encoding>,
    /// Ask the server for the cursor's shape, reported as [`Event::Cursor`] for the host to draw at
    /// its own mouse position. The server then stops drawing the pointer into the framebuffer, so
    /// a host that ignores the event shows no pointer: one that does not draw a cursor turns this
    /// off.
    pub cursor: bool,
    /// Ask the server to take desktop sizes ([`ClientSession::request_desktop_size`]), reported as
    /// [`Event::ServerTakesDesktopSize`] where it does. Off by default, because it changes what a
    /// full update request brings: TigerVNC answers every one with an update that holds the size
    /// and no pixels, and the picture comes with the next incremental request. A host that asks
    /// for one full update and saves it would save a black picture.
    pub desktop_size_requests: bool,
    /// Offer the server the positions of keys, which [`ClientSession::key_event_with_position`]
    /// then sends where the server takes them. A virtual machine needs them to get the key that was
    /// pressed. Off by default, because it changes what an update request brings: QEMU answers the
    /// offer with an update that holds no pixels, ahead of the picture. A host that asks for one full
    /// update and saves it would save a black picture.
    pub key_positions: bool,
    /// Share the clipboard with the server, both ways. On by default. Off, the session sends no
    /// clipboard message and reports no clipboard event, whatever the server sends.
    /// [`ClientSession::set_clipboard`] changes it during the session.
    pub clipboard: bool,
    /// JPEG quality level to ask for, 0 (lowest) to 9 (highest); above 9 is taken as 9. Without
    /// one, servers send no JPEG. Asked for only when `encodings` holds Tight.
    /// [`ClientSession::set_jpeg_quality`] changes it during the session.
    #[cfg(feature = "jpeg")]
    pub jpeg_quality: Option<u8>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            shared: true,
            password: None,
            username: None,
            allow_ms_logon_ii: false,
            encryption: Encryption::Prefer,
            pixel_format: None,
            limits: Limits::default(),
            encodings: vec![
                Encoding::CopyRect,
                Encoding::Tight,
                Encoding::Zrle,
                Encoding::Raw,
            ],
            cursor: true,
            desktop_size_requests: false,
            key_positions: false,
            clipboard: true,
            #[cfg(feature = "jpeg")]
            jpeg_quality: Some(8),
        }
    }
}

/// What the session reports to its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server waits for TLS. Comes only in a session whose [`Host::tls`] is on, before
    /// [`Event::Connected`]. The host sends what [`ClientSession::poll_transmit`] still
    /// has, does the TLS handshake over the same stream, judges the server's certificate, and calls
    /// [`ClientSession::tls_started`]. No credential has been sent yet: a host that does not trust
    /// the certificate closes the connection instead.
    StartTls,
    /// The server logs its clients in with RSA-AES and showed its key. Comes only with the feature
    /// `rsa-aes`, in a session whose [`Host::server_keys`] is on, before [`Event::Connected`]. The
    /// host judges the key, which nothing vouches for, and calls
    /// [`ClientSession::accept_server_key`]. No credential has been sent yet: a host that does not
    /// accept the key closes the connection instead.
    ServerKey(ServerKey),
    /// The handshake completed and the server described its desktop.
    Connected(ServerInit),
    /// The server's next FramebufferUpdate has started to arrive: its header is here, and what it
    /// holds may still be on its way. Comes once for every update, before everything else the update
    /// is reported as, and for no other message.
    ///
    /// The event carries no time. A host that measures how long an update takes to arrive takes its
    /// events after every read and notes the time when it gets this one. It counts the bytes of the
    /// reads after that, up to [`Event::UpdateComplete`]: the read that brought this event may have
    /// brought other messages too.
    UpdateStarted,
    /// Pixels for part of the framebuffer.
    Rectangle(Rectangle),
    /// Copy the pixels at (`src_x`, `src_y`), as big as `rect`, to `rect`. The source is read as
    /// it was before the copy, even where it overlaps `rect`.
    Copy { rect: Rect, src_x: u16, src_y: u16 },
    /// The framebuffer is now `width` x `height`, by this host's request, another client's or the
    /// server's own doing. What it shows comes with the next updates. Keep the pixels both sizes
    /// share, as [`Framebuffer`](crate::Framebuffer) does, and ask for the rest with an
    /// incremental request, not a full one: a server that takes desktop sizes answers a full
    /// request with its size again, and rfbproto warns of an endless loop.
    DesktopResized { width: u16, height: u16 },
    /// The server knows [`ClientSession::request_desktop_size`], which from now on does not fail
    /// with [`DesktopSizeError::Unsupported`]. It may still refuse every size. Comes once, with an
    /// update, and only where [`ClientConfig::desktop_size_requests`] is on.
    ServerTakesDesktopSize,
    /// The server's answer to one [`ClientSession::request_desktop_size`], in the order of the
    /// requests. Where it changed the size, [`Event::DesktopResized`] comes first. A server may
    /// never answer.
    DesktopSizeAnswered(DesktopSizeAnswer),
    /// The server has continuous updates: from now on
    /// [`ClientSession::enable_continuous_updates`] does not fail. Comes at most once, and turns
    /// nothing on.
    ServerHasContinuousUpdates,
    /// The server has stopped sending updates that were not asked for, usually because
    /// [`ClientSession::disable_continuous_updates`] told it to. What was on its way has been
    /// reported. From now on updates come only for [`ClientSession::request_update`], unless the
    /// host turned them off and on again before this event came: it then answers the turning off,
    /// and they are still on.
    ContinuousUpdatesEnded,
    /// The cursor to draw at the host's own mouse position from now on, or `None` to draw none.
    /// `None` is not an error: often the server draws the pointer into the framebuffer itself for
    /// now. A server without this feature never sends the event and always draws the pointer
    /// itself. Comes only where [`ClientConfig::cursor`] is on.
    Cursor(Option<Cursor>),
    /// Every rectangle of one FramebufferUpdate has been reported.
    UpdateComplete,
    /// The server has new clipboard text. CRLF line ends become LF in UTF-8 text, and stay in
    /// Latin-1 text, where RFB allows only LF.
    CutText(String),
    /// The server says it takes clipboard text in UTF-8: from now on
    /// [`ClientSession::send_cut_text`] does not fail with [`CutTextError::NotLatin1`]. It comes
    /// some time after `Connected`, and not at all from a server that takes only Latin-1. It comes
    /// again each time [`ClientSession::set_clipboard`] turns the clipboard on.
    ServerTakesUtf8,
    /// The server's clipboard text was longer than `Limits::max_cut_text_length` and was dropped.
    CutTextTooLong,
    /// The server rang its bell.
    Bell,
}

/// Decoded pixels for `rect`, row by row from its top left, in the session's pixel format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rectangle {
    pub rect: Rect,
    pub pixels: Vec<u8>,
}

/// The shape of the server's cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub width: u16,
    pub height: u16,
    /// The pixel of the image that lies at the mouse position. Always inside the image.
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    /// Red, green, blue and alpha of each pixel, one byte each, row by row from the top left. The
    /// colours are not multiplied by alpha (straight alpha).
    pub rgba: Vec<u8>,
}

/// Why the session stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Handshake(HandshakeError),
    Message(MessageError),
    Decode(DecodeError),
    /// The pixel format in use is one this session cannot decode: colour-mapped, or not 8, 16
    /// or 32 bits per pixel.
    UnsupportedPixelFormat(PixelFormat),
}

/// Why [`ClientSession::send_cut_text`] sent nothing. The session goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutTextError {
    /// The text does not fit Latin-1, and the server has not said it takes UTF-8.
    NotLatin1(NotLatin1),
    /// The text is longer than the `max` bytes the server takes unasked, and the server cannot be
    /// told that there is text to ask for. It still gets the text if it asks.
    TooLong { max: u32 },
    /// The clipboard is off ([`ClientConfig::clipboard`], [`ClientSession::set_clipboard`]).
    ClipboardOff,
}

/// The client role as a state machine: bytes in, events and bytes to send out. Its `Debug` output
/// leaves out the bytes waiting to be sent, which can hold a password.
///
/// What the host gives it before [`Event::Connected`] (keys, pointer positions, clipboard text,
/// update requests) is held until the login is done, and then sent as every later message is,
/// encrypted where the session is.
pub struct ClientSession {
    phase: Phase,
    channel: Channel,
    requested_format: Option<PixelFormat>,
    limits: Limits,
    encodings: EncodingList,
    clipboard: Clipboard,
    desktop_size: DesktopSize,
    key_positions: KeyPositions,
    continuous_updates: ContinuousUpdates,
    fences: Fences,
    events: EventQueue,
    transmit: Outbox,
    unsent: VecDeque<u8>,
    encrypted: bool,
    failed: Option<Error>,
}

#[derive(Debug)]
enum Phase {
    Handshake(ClientHandshake),
    Messages {
        reader: ServerMessageReader,
        format: PixelFormat,
        received: Vec<u8>,
        dropping: usize,
    },
}

impl ClientSession {
    /// A session for a host that can neither do TLS nor judge a server's key. It logs in
    /// unencrypted, or fails where [`ClientConfig::encryption`] is [`Encryption::Require`].
    pub fn new(config: ClientConfig) -> Self {
        Self::with_host(config, Host::default())
    }

    /// A session that may choose the encrypted logins `host` can take part in. Whatever the
    /// server's order, it takes RSA-AES that encrypts the session (security types 129 and 5) before
    /// VeNCrypt, and VeNCrypt before RSA-AES that encrypts the login alone (130 and 6). It passes
    /// those last two over where it has no password and the server offers None as well.
    ///
    /// The logins that leave the session unencrypted come after these: with the feature `ms-logon`
    /// MS-Logon IV and III, where the session has a user name and a password, then VNC
    /// authentication and None, and MS-Logon II last, where [`ClientConfig::allow_ms_logon_ii`] is
    /// on.
    pub fn with_host(config: ClientConfig, host: Host) -> Self {
        #[cfg(feature = "ms-logon")]
        return Self::with_host_and_random(config, host, |bytes| {
            getrandom::fill(bytes).expect("the system has random numbers");
        });
        #[cfg(not(feature = "ms-logon"))]
        Self::start(config, host, |handshake| handshake)
    }

    /// As [`ClientSession::with_host`], with the host's own random source for MS-Logon: `random`
    /// overwrites the bytes it is given with random ones. The client's private key comes from it, so
    /// it has to be fit for cryptography.
    #[cfg(feature = "ms-logon")]
    pub fn with_host_and_random(config: ClientConfig, host: Host, random: fn(&mut [u8])) -> Self {
        let allow_ii = config.allow_ms_logon_ii;
        Self::start(config, host, |handshake| {
            let handshake = handshake.with_ms_logon(random);
            if allow_ii {
                handshake.allowing_ms_logon_ii()
            } else {
                handshake
            }
        })
    }

    fn start(
        config: ClientConfig,
        host: Host,
        with_more_logins: impl FnOnce(ClientHandshake) -> ClientHandshake,
    ) -> Self {
        let encodings = EncodingList::new(&config);
        let mut handshake = ClientHandshake::new(config.shared, config.password, config.limits);
        if let Some(username) = config.username {
            handshake = handshake.with_username(username);
        }
        if config.encryption == Encryption::Require {
            handshake = handshake.requiring_encryption();
        }
        if host.tls {
            handshake = handshake.with_tls();
        }
        #[cfg(feature = "rsa-aes")]
        if host.server_keys {
            handshake = handshake.with_server_keys();
        }
        Self {
            phase: Phase::Handshake(with_more_logins(handshake)),
            channel: Channel::default(),
            requested_format: config.pixel_format,
            limits: config.limits,
            encodings,
            clipboard: Clipboard::new(config.clipboard),
            desktop_size: DesktopSize::default(),
            key_positions: KeyPositions::default(),
            continuous_updates: ContinuousUpdates::default(),
            fences: Fences::default(),
            events: EventQueue::new(),
            transmit: Outbox::default(),
            unsent: VecDeque::new(),
            encrypted: false,
            failed: None,
        }
    }

    /// The host has TLS up and trusts the server's certificate: from now on the session takes
    /// decrypted bytes, and what it gives to send, a password among it, goes out encrypted. Does
    /// nothing unless the session waits for TLS ([`Event::StartTls`]).
    pub fn tls_started(&mut self) {
        if let Phase::Handshake(handshake) = &mut self.phase {
            handshake.tls_started();
            self.encrypted = handshake.is_encrypted();
        }
    }

    /// The host accepts the server's key: the login goes on, with an RSA key made here for this
    /// connection alone. That takes long enough to hold up an async runtime, above all in a dev
    /// build, so an async host calls this on a thread that may block. Does nothing unless the
    /// session waits for the answer ([`Event::ServerKey`]), which it never does without the feature
    /// `rsa-aes`.
    ///
    /// # Panics
    ///
    /// If the system's random number source fails.
    pub fn accept_server_key(&mut self) {
        #[cfg(feature = "rsa-aes")]
        if self.waits_for_server_key_answer() {
            let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
            let key = ClientKey::generate(&mut rng);
            self.accept_server_key_with(key, &mut rng);
        }
    }

    /// As [`ClientSession::accept_server_key`], with a key the host made and its own random source,
    /// which gives the client's random number first and then the padding it is encrypted with. Use a
    /// key for one connection only.
    #[cfg(feature = "rsa-aes")]
    pub fn accept_server_key_with(&mut self, key: ClientKey, rng: &mut impl rand_core::CryptoRng) {
        if let Phase::Handshake(handshake) = &mut self.phase {
            handshake.accept_server_key(key, rng);
        }
    }

    #[cfg(feature = "rsa-aes")]
    fn waits_for_server_key_answer(&self) -> bool {
        matches!(&self.phase, Phase::Handshake(handshake) if handshake.server_key().is_some())
    }

    /// Whether the session is encrypted: inside TLS, or by RSA-AES. It is not after a login that
    /// protected the credentials alone: RSA-AES of security types 6 and 130, and MS-Logon.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Feeds bytes received from the server. After an error, every later call returns it again, and
    /// [`ClientSession::poll_event`] returns it once the events before it are taken. A rectangle that
    /// cannot be decoded is not an error here yet: it shows when its event is taken.
    ///
    /// # Panics
    ///
    /// If the system's random number source fails, in an MS-Logon login (feature `ms-logon`).
    pub fn receive(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.process(data);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    /// Asks the server for the contents of `area`: everything, or only what changed.
    pub fn request_update(&mut self, incremental: bool, area: Rect) {
        self.transmit
            .push(client_message::framebuffer_update_request(
                incremental,
                area,
            ));
    }

    /// Tells the server that `keysym` (an X11 keysym) was pressed or released.
    ///
    /// Release the keysym that was pressed, even where Shift has changed what the key means since:
    /// a server can take another keysym for another key, and leave the first one down.
    /// [`ClientSession::key_event_with_position`] sees to that by itself.
    pub fn key_event(&mut self, down: bool, keysym: u32) {
        self.transmit.push(client_message::key_event(down, keysym));
    }

    /// As [`ClientSession::key_event`], with the key's `position` on the keyboard too. A server that
    /// takes positions gets both, and any other server a KeyEvent, so one call does for all of them.
    /// A virtual machine needs the position: QEMU looks a keysym alone up on a US keyboard, so a key
    /// that is missing there does not arrive, and one that sits elsewhere arrives as another key.
    ///
    /// `position` is the key's XT scancode, whatever the keyboard's layout: a one-byte scancode as it
    /// is, and one after 0xe0 with its high bit set, so Right (0xe0 0x4d) is 0xcd. Print is 0x54 and
    /// Pause 0xc6, whatever modifiers are held. Give 0 for a key whose position is not known and for
    /// text that no single key types: it goes as a KeyEvent.
    ///
    /// Always give the right `keysym` as well. Some servers that take positions still go by the
    /// keysym: TigerVNC unless it was started with `-RawKeyboard=1`, and QEMU where `-k` sets a
    /// layout. For a key that has no keysym give 0: its position is sent alone, and nothing where a
    /// KeyEvent would have to carry it.
    ///
    /// Positions are sent only where [`ClientConfig::key_positions`] is on, and from the moment the
    /// server says that it takes them, which it does with an update. A key that was pressed by a
    /// KeyEvent before that is released by one too.
    ///
    /// The keysym may change while a key is held, as when Shift is pressed or let go, and a server
    /// that goes by the keysym would then leave a key down. So the session remembers the keysym it
    /// sent for each `position` that is held. A press with another keysym first releases the key with
    /// the remembered one, and so sends two messages. A release carries the remembered keysym,
    /// whatever keysym is given with it. This holds for a key given to this call alone, with its
    /// `position` known: give its presses and its release here, not to [`ClientSession::key_event`].
    pub fn key_event_with_position(&mut self, down: bool, keysym: u32, position: u8) {
        self.key_positions
            .send(down, keysym, position, &mut self.transmit);
    }

    /// Tells the server where the pointer is and which buttons are held: buttons 1 to 8 are
    /// bits 0 to 7, and a wheel step is a press and release of button 4 (up) or 5 (down).
    pub fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) {
        self.transmit
            .push(client_message::pointer_event(buttons, x, y));
    }

    /// Gives the server new clipboard text. Fails, sending nothing, where the text does not fit
    /// Latin-1 and the server has not said it takes UTF-8 ([`Event::ServerTakesUtf8`]), where the
    /// text is longer than the server takes, or where the clipboard is off.
    ///
    /// `Ok` does not mean the text arrived. Some servers, x11vnc among them, say they take UTF-8
    /// and then ignore it: text outside Latin-1 can be lost there without an error.
    pub fn send_cut_text(&mut self, text: &str) -> Result<(), CutTextError> {
        self.clipboard.send(text, &mut self.transmit)
    }

    /// Turns the clipboard off or on. A session starts as [`ClientConfig::clipboard`] says, and
    /// nothing happens where it already is as asked.
    ///
    /// Off, no clipboard message is sent and no clipboard event reported. What still waited to be
    /// sent or reported is dropped, and the server is not told: a program there that asks for the
    /// host's text gets no answer.
    ///
    /// Turned on again, the session asks the server anew what it takes, and
    /// [`Event::ServerTakesUtf8`] comes again. Neither side's text is caught up on: give the host's
    /// current text to [`ClientSession::send_cut_text`], and the server's comes when it next
    /// changes.
    pub fn set_clipboard(&mut self, on: bool) {
        if on == self.clipboard.is_on() {
            return;
        }
        if on {
            let event = self.clipboard.turn_on();
            if self.failed.is_none() {
                self.events.extend(event);
            }
            self.encodings.extended_clipboard = true;
            if self.list_sent() {
                self.send_encodings();
            }
        } else {
            let mut never_sent = self.transmit.drop_clipboard();
            never_sent.extend(self.fences.drop_clipboard());
            self.clipboard.turn_off(&never_sent);
            self.events.drop_clipboard(&mut self.fences);
            self.fences.release(&mut self.transmit);
            if !self.list_sent() {
                self.encodings.extended_clipboard = false;
            }
        }
    }

    /// Asks the server for another JPEG quality, or with `None` for no JPEG, as
    /// [`ClientConfig::jpeg_quality`] does from the start. Updates on their way still have the old
    /// one. Sends nothing where the server would see no difference, as without Tight among
    /// [`ClientConfig::encodings`].
    #[cfg(feature = "jpeg")]
    pub fn set_jpeg_quality(&mut self, level: Option<u8>) {
        let before = self.encodings.numbers();
        self.encodings.jpeg_quality = level;
        if self.list_sent() && self.encodings.numbers() != before {
            self.send_encodings();
        }
    }

    /// Asks the server to make its desktop `width` x `height`, as one screen: where it had several,
    /// the others go. Fails, sending nothing, where the server has not said that it takes a size
    /// ([`Event::ServerTakesDesktopSize`]), or where the size is 0 or over the session's limits.
    ///
    /// The answer comes as [`Event::DesktopSizeAnswered`], and only in an update, so keep an
    /// incremental update request outstanding. Do not wait for it: a server may never answer, even
    /// where it takes the size, which [`Event::DesktopResized`] then reports alone.
    pub fn request_desktop_size(
        &mut self,
        width: u16,
        height: u16,
    ) -> Result<(), DesktopSizeError> {
        self.desktop_size
            .request(width, height, &self.limits, &mut self.transmit)
    }

    /// Lets the server send updates of `area` as the screen changes, without being asked for each.
    /// With a long round trip that brings many more of them. Called again, it replaces the area.
    /// Fails, sending nothing, where the server has not said that it has continuous updates
    /// ([`Event::ServerHasContinuousUpdates`]).
    ///
    /// While they are on, the server ignores incremental requests and still answers full ones.
    /// The area stays as it is when the desktop changes its size: after
    /// [`Event::DesktopResized`], call this again with the new one. A host that takes its events
    /// slowly gets fewer updates instead of a growing backlog, because the session answers the
    /// server's fences only as the host takes them.
    pub fn enable_continuous_updates(&mut self, area: Rect) -> Result<(), ContinuousUpdatesError> {
        self.continuous_updates
            .switch(Some(area), &mut self.transmit)
    }

    /// Goes back to updates that are asked for one by one. Updates may still come until
    /// [`Event::ContinuousUpdatesEnded`]; from then on ask with [`ClientSession::request_update`].
    /// Fails, sending nothing, where [`ClientSession::enable_continuous_updates`] does.
    pub fn disable_continuous_updates(&mut self) -> Result<(), ContinuousUpdatesError> {
        self.continuous_updates.switch(None, &mut self.transmit)
    }

    /// The pixel format rectangles arrive in, once the handshake has completed.
    pub fn pixel_format(&self) -> Option<PixelFormat> {
        match &self.phase {
            Phase::Messages { format, .. } => Some(*format),
            Phase::Handshake(_) => None,
        }
    }

    /// Next bytes to send to the server, if any. Before [`Event::Connected`] these are the login's
    /// own.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        let bytes = std::mem::take(self.unsent());
        (!bytes.is_empty()).then(|| bytes.into())
    }

    pub(crate) fn unsent(&mut self) -> &mut VecDeque<u8> {
        match &mut self.phase {
            Phase::Handshake(handshake) => self.unsent.extend(handshake.take_transmit()),
            Phase::Messages { .. } if self.transmit.is_empty() => {}
            Phase::Messages { .. } => {
                let sealed = self.channel.seal(&self.transmit.take_bytes());
                self.unsent.extend(sealed);
            }
        }
        &mut self.unsent
    }

    /// Next event for the host, if any. A rectangle is decoded here, and until then the session holds
    /// it as the server sent it. Taking an event can give [`ClientSession::poll_transmit`] more to
    /// send, the answer to a server's fence that came after it, so send what there is before waiting
    /// for the server again.
    ///
    /// Fails where the session has: at a rectangle that cannot be decoded, or at the error
    /// [`ClientSession::receive`] gave. Every event before that place comes first. From then on every
    /// call returns the error, and [`ClientSession::receive`] does too.
    pub fn poll_event(&mut self) -> Result<Option<Event>, Error> {
        let event = match self.events.take() {
            Ok(Some(event)) => event,
            Ok(None) => return self.failed.clone().map_or(Ok(None), Err),
            Err(error) => {
                let failed = self.failed.get_or_insert(Error::Decode(error));
                return Err(failed.clone());
            }
        };
        self.fences.event_taken(&mut self.transmit);
        Ok(Some(event))
    }

    fn process(&mut self, data: &[u8]) -> Result<(), Error> {
        self.clipboard.new_input();
        if let Phase::Handshake(handshake) = &mut self.phase {
            let waited = awaited_from_host(handshake).is_some();
            let Some(init) = handshake.receive(data).map_err(Error::Handshake)? else {
                if !waited {
                    self.events.extend(awaited_from_host(handshake));
                }
                return Ok(());
            };
            let remaining = handshake.take_remaining();
            self.unsent.extend(handshake.take_transmit());
            self.encrypted = handshake.is_encrypted();
            self.channel = handshake.take_channel();
            self.start_messages(init)?;
            self.read_messages(&remaining)?;
        } else {
            self.channel.receive(data);
        }
        while let Some(content) = self.channel.read().map_err(|e| Error::Message(e.into()))? {
            self.read_messages(&content)?;
        }
        Ok(())
    }

    fn start_messages(&mut self, init: ServerInit) -> Result<(), Error> {
        self.limits
            .check_framebuffer(init.width, init.height)
            .map_err(Error::Message)?;
        let format = self.requested_format.unwrap_or(init.pixel_format);
        if !format.true_colour || !format.is_valid() {
            return Err(Error::UnsupportedPixelFormat(format));
        }
        let mut given_during_login = std::mem::take(&mut self.transmit);
        if let Some(requested) = &self.requested_format {
            self.transmit
                .push(client_message::set_pixel_format(requested));
        }
        self.send_encodings();
        self.transmit.append(&mut given_during_login);
        let mut reader = ServerMessageReader::new(&format, init.width, init.height, self.limits)
            .with_last_rect()
            .with_extended_clipboard()
            .with_oversized_cut_text()
            .with_fence()
            .with_continuous_updates()
            .with_update_start();
        if self.encodings.cursor {
            reader = reader.with_cursor();
        }
        if self.encodings.extended_desktop_size {
            reader = reader.with_extended_desktop_size();
        }
        if self.encodings.qemu_extended_key_event {
            reader = reader.with_qemu_extended_key_event();
        }
        self.phase = Phase::Messages {
            reader,
            format,
            received: Vec::new(),
            dropping: 0,
        };
        self.events.push(Event::Connected(init));
        Ok(())
    }

    fn list_sent(&self) -> bool {
        matches!(self.phase, Phase::Messages { .. })
    }

    fn send_encodings(&mut self) {
        self.transmit
            .push(client_message::set_encodings(&self.encodings.numbers()));
    }

    fn read_messages(&mut self, data: &[u8]) -> Result<(), Error> {
        let Phase::Messages {
            reader,
            format,
            received,
            dropping,
        } = &mut self.phase
        else {
            return Ok(());
        };
        received.extend_from_slice(data);
        let mut start = 0;
        loop {
            let dropped = (*dropping).min(received.len() - start);
            *dropping -= dropped;
            start += dropped;
            let Some((framed, used)) = reader.next(&received[start..]).map_err(Error::Message)?
            else {
                break;
            };
            start += used;
            let event = match framed {
                Framed::Rectangle {
                    rect,
                    encoding,
                    data,
                } => {
                    self.events.push_rectangle(EncodedRectangle {
                        rect,
                        encoding,
                        data,
                        format: *format,
                    });
                    continue;
                }
                Framed::Copy { rect, src_x, src_y } => Event::Copy { rect, src_x, src_y },
                Framed::DesktopSize { width, height } => Event::DesktopResized { width, height },
                Framed::ExtendedDesktopSize {
                    width,
                    height,
                    resized,
                    screens,
                    requested,
                } => {
                    self.desktop_size.receive(
                        (width, height),
                        resized,
                        &screens,
                        requested,
                        &mut self.events,
                    );
                    continue;
                }
                Framed::DesktopSizeNotSet { status } => {
                    self.desktop_size.receive_not_set(status, &mut self.events);
                    continue;
                }
                Framed::QemuExtendedKeyEvent => {
                    self.key_positions.receive();
                    continue;
                }
                Framed::Cursor {
                    rect,
                    encoding,
                    data,
                } => Event::Cursor(cursor(rect, encoding, &data, format).map_err(Error::Decode)?),
                Framed::UpdateStart => Event::UpdateStarted,
                Framed::UpdateEnd => Event::UpdateComplete,
                Framed::Bell => Event::Bell,
                Framed::CutText(text) => {
                    self.events.extend(self.clipboard.receive_latin1(&text));
                    continue;
                }
                Framed::OversizedCutText { left } => {
                    *dropping = left as usize;
                    self.events
                        .extend(self.clipboard.receive_oversized_latin1());
                    continue;
                }
                Framed::ExtendedCutText(message) => {
                    let max = self.limits.max_cut_text_length;
                    let transmit = self.fences.transmit_after(&mut self.transmit);
                    let event = self
                        .clipboard
                        .receive(&message, max, transmit)
                        .map_err(Error::Decode)?;
                    self.events.extend(event);
                    continue;
                }
                Framed::OversizedExtendedCutText { flags, left } => {
                    *dropping = left as usize;
                    self.events.extend(self.clipboard.receive_oversized(flags));
                    continue;
                }
                Framed::EndOfContinuousUpdates => self.continuous_updates.receive_end(),
                Framed::Fence { flags, payload } => {
                    self.fences
                        .receive(flags, &payload, self.events.len(), &mut self.transmit);
                    continue;
                }
            };
            self.events.push(event);
        }
        received.drain(..start);
        Ok(())
    }
}

impl std::fmt::Debug for ClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSession")
            .field("phase", &self.phase)
            .field("encrypted", &self.encrypted)
            .field("events", &self.events)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

fn cursor(
    rect: Rect,
    encoding: i32,
    data: &[u8],
    format: &PixelFormat,
) -> Result<Option<Cursor>, DecodeError> {
    if rect.width == 0 || rect.height == 0 {
        return Ok(None);
    }
    Ok(Some(Cursor {
        width: rect.width,
        height: rect.height,
        hotspot_x: rect.x.min(rect.width - 1),
        hotspot_y: rect.y.min(rect.height - 1),
        rgba: cursor::decode(rect, encoding, data, format)?,
    }))
}

fn awaited_from_host(handshake: &ClientHandshake) -> Option<Event> {
    #[cfg(feature = "rsa-aes")]
    if let Some(key) = handshake.server_key() {
        return Some(Event::ServerKey(key.clone()));
    }
    handshake.wants_tls().then_some(Event::StartTls)
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handshake(e) => e.fmt(f),
            Self::Message(e) => e.fmt(f),
            Self::Decode(e) => e.fmt(f),
            Self::UnsupportedPixelFormat(format) => {
                write!(f, "pixel format not supported: {format}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Handshake(e) => e.source(),
            Self::Message(e) => e.source(),
            Self::Decode(e) => e.source(),
            Self::UnsupportedPixelFormat(_) => None,
        }
    }
}

impl std::fmt::Display for CutTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLatin1(e) => e.fmt(f),
            Self::TooLong { max } => write!(
                f,
                "the clipboard text is longer than the {max} bytes the server takes"
            ),
            Self::ClipboardOff => f.write_str("the clipboard is turned off"),
        }
    }
}

impl std::error::Error for CutTextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotLatin1(e) => e.source(),
            Self::TooLong { .. } | Self::ClipboardOff => None,
        }
    }
}
