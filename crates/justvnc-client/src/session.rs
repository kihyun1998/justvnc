use std::collections::VecDeque;

use justvnc_decode::{DecodeError, Decoder, cursor};
use justvnc_proto::client::ClientHandshake;
use justvnc_proto::server_message::{Framed, ServerMessageReader};
use justvnc_proto::{
    HandshakeError, Limits, MessageError, NotLatin1, Password, PixelFormat, Rect, ServerInit,
    client_message, encoding,
};

use crate::clipboard::Clipboard;
use crate::desktop_size::{DesktopSize, DesktopSizeAnswer, DesktopSizeError};

const PSEUDO_ENCODINGS: [i32; 3] = [
    encoding::DESKTOP_SIZE,
    encoding::LAST_RECT,
    encoding::EXTENDED_CLIPBOARD,
];

const CURSOR_ENCODINGS: [i32; 2] = [encoding::CURSOR_WITH_ALPHA, encoding::CURSOR];

fn encodings(config: &ClientConfig) -> Vec<i32> {
    let mut encodings = PSEUDO_ENCODINGS.to_vec();
    if config.desktop_size_requests {
        encodings.push(encoding::EXTENDED_DESKTOP_SIZE);
    }
    if config.cursor {
        encodings.extend(CURSOR_ENCODINGS);
    }
    encodings.extend(config.encodings.iter().map(|e| e.number()));
    #[cfg(feature = "jpeg")]
    if let Some(level) = config.jpeg_quality
        && config.encodings.contains(&Encoding::Tight)
    {
        encodings.push(encoding::JPEG_QUALITY_LOWEST + i32::from(level.min(9)));
    }
    encodings
}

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
    fn number(self) -> i32 {
        match self {
            Self::Raw => encoding::RAW,
            Self::CopyRect => encoding::COPY_RECT,
            Self::Zrle => encoding::ZRLE,
            Self::Tight => encoding::TIGHT,
        }
    }
}

/// How a client session behaves.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Ask the server to leave other clients connected (ClientInit shared-flag).
    pub shared: bool,
    /// Password for VNC authentication. Without one, VNC authentication is never chosen.
    pub password: Option<Password>,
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
    /// JPEG quality level to ask for, 0 (lowest) to 9 (highest); above 9 is taken as 9. Without
    /// one, servers send no JPEG. Asked for only when `encodings` holds Tight.
    #[cfg(feature = "jpeg")]
    pub jpeg_quality: Option<u8>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            shared: true,
            password: None,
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
            #[cfg(feature = "jpeg")]
            jpeg_quality: Some(8),
        }
    }
}

/// What the session reports to its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake completed and the server described its desktop.
    Connected(ServerInit),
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
    /// The server's answer to one [`ClientSession::request_desktop_size`]. Where it changed the
    /// size, [`Event::DesktopResized`] comes first.
    DesktopSizeAnswered(DesktopSizeAnswer),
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
    /// some time after `Connected`, and not at all from a server that takes only Latin-1.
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
}

/// The client role as a state machine: bytes in, events and bytes to send out.
#[derive(Debug)]
pub struct ClientSession {
    phase: Phase,
    requested_format: Option<PixelFormat>,
    limits: Limits,
    encodings: Vec<i32>,
    clipboard: Clipboard,
    desktop_size: DesktopSize,
    events: VecDeque<Event>,
    transmit: VecDeque<u8>,
    failed: Option<Error>,
}

#[derive(Debug)]
enum Phase {
    Handshake(ClientHandshake),
    Messages {
        reader: ServerMessageReader,
        decoder: Decoder,
        format: PixelFormat,
        received: Vec<u8>,
        dropping: usize,
    },
}

impl ClientSession {
    pub fn new(config: ClientConfig) -> Self {
        let encodings = encodings(&config);
        Self {
            phase: Phase::Handshake(ClientHandshake::new(
                config.shared,
                config.password,
                config.limits,
            )),
            requested_format: config.pixel_format,
            limits: config.limits,
            encodings,
            clipboard: Clipboard::default(),
            desktop_size: DesktopSize::default(),
            events: VecDeque::new(),
            transmit: VecDeque::new(),
            failed: None,
        }
    }

    /// Feeds bytes received from the server. After an error, every later call returns it again.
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
            .extend(client_message::framebuffer_update_request(
                incremental,
                area,
            ));
    }

    /// Tells the server that `keysym` (an X11 keysym) was pressed or released.
    pub fn key_event(&mut self, down: bool, keysym: u32) {
        self.transmit
            .extend(client_message::key_event(down, keysym));
    }

    /// Tells the server where the pointer is and which buttons are held: buttons 1 to 8 are
    /// bits 0 to 7, and a wheel step is a press and release of button 4 (up) or 5 (down).
    pub fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) {
        self.transmit
            .extend(client_message::pointer_event(buttons, x, y));
    }

    /// Gives the server new clipboard text. Fails, sending nothing, where the text does not fit
    /// Latin-1 and the server has not said it takes UTF-8 ([`Event::ServerTakesUtf8`]), or where
    /// the text is longer than the server takes.
    ///
    /// `Ok` does not mean the text arrived. Some servers, x11vnc among them, say they take UTF-8
    /// and then ignore it: text outside Latin-1 can be lost there without an error.
    pub fn send_cut_text(&mut self, text: &str) -> Result<(), CutTextError> {
        self.clipboard.send(text, &mut self.transmit)
    }

    /// Asks the server to make its desktop `width` x `height`, as one screen: where it had several,
    /// the others go. Fails, sending nothing, where the server has not said that it takes a size
    /// ([`Event::ServerTakesDesktopSize`]), or where the size is 0 or over the session's limits.
    ///
    /// The answer comes as [`Event::DesktopSizeAnswered`], and only in an update, so keep an
    /// incremental update request outstanding.
    pub fn request_desktop_size(
        &mut self,
        width: u16,
        height: u16,
    ) -> Result<(), DesktopSizeError> {
        self.desktop_size
            .request(width, height, &self.limits, &mut self.transmit)
    }

    /// The pixel format rectangles arrive in, once the handshake has completed.
    pub fn pixel_format(&self) -> Option<PixelFormat> {
        match &self.phase {
            Phase::Messages { format, .. } => Some(*format),
            Phase::Handshake(_) => None,
        }
    }

    /// Next bytes to send to the server, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        let bytes = std::mem::take(self.unsent());
        (!bytes.is_empty()).then(|| bytes.into())
    }

    pub(crate) fn unsent(&mut self) -> &mut VecDeque<u8> {
        if let Phase::Handshake(handshake) = &mut self.phase {
            prepend(handshake.take_transmit(), &mut self.transmit);
        }
        &mut self.transmit
    }

    /// Next event for the host, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn process(&mut self, data: &[u8]) -> Result<(), Error> {
        let data = match &mut self.phase {
            Phase::Handshake(handshake) => {
                let Some(init) = handshake.receive(data).map_err(Error::Handshake)? else {
                    return Ok(());
                };
                let remaining = handshake.take_remaining();
                prepend(handshake.take_transmit(), &mut self.transmit);
                self.start_messages(init)?;
                remaining
            }
            Phase::Messages { .. } => data.to_vec(),
        };
        self.read_messages(&data)
    }

    fn start_messages(&mut self, init: ServerInit) -> Result<(), Error> {
        self.limits
            .check_framebuffer(init.width, init.height)
            .map_err(Error::Message)?;
        let format = self.requested_format.unwrap_or(init.pixel_format);
        if !format.true_colour || !format.is_valid() {
            return Err(Error::UnsupportedPixelFormat(format));
        }
        if let Some(requested) = &self.requested_format {
            self.transmit
                .extend(client_message::set_pixel_format(requested));
        }
        self.transmit
            .extend(client_message::set_encodings(&self.encodings));
        let mut reader = ServerMessageReader::new(&format, init.width, init.height, self.limits)
            .with_last_rect()
            .with_extended_clipboard();
        if self.encodings.contains(&encoding::CURSOR) {
            reader = reader.with_cursor();
        }
        if self.encodings.contains(&encoding::EXTENDED_DESKTOP_SIZE) {
            reader = reader.with_extended_desktop_size();
        }
        self.phase = Phase::Messages {
            reader,
            decoder: Decoder::new(),
            format,
            received: Vec::new(),
            dropping: 0,
        };
        self.events.push_back(Event::Connected(init));
        Ok(())
    }

    fn read_messages(&mut self, data: &[u8]) -> Result<(), Error> {
        let Phase::Messages {
            reader,
            decoder,
            format,
            received,
            dropping,
        } = &mut self.phase
        else {
            return Ok(());
        };
        self.clipboard.new_input();
        received.extend_from_slice(data);
        let mut start = 0;
        loop {
            let dropped = (*dropping).min(received.len() - start);
            *dropping -= dropped;
            start += dropped;
            let size = reader.framebuffer_size();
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
                } => Event::Rectangle(Rectangle {
                    rect,
                    pixels: decoder
                        .decode(rect, encoding, &data, format)
                        .map_err(Error::Decode)?,
                }),
                Framed::Copy { rect, src_x, src_y } => Event::Copy { rect, src_x, src_y },
                Framed::DesktopSize { width, height } => Event::DesktopResized { width, height },
                Framed::ExtendedDesktopSize {
                    width,
                    height,
                    screens,
                    requested,
                } => {
                    self.desktop_size.keep_first_of(&screens);
                    self.events
                        .extend(self.desktop_size.event_for_first_rectangle());
                    if (width, height) != size {
                        self.events
                            .push_back(Event::DesktopResized { width, height });
                    }
                    if !requested {
                        continue;
                    }
                    Event::DesktopSizeAnswered(DesktopSizeAnswer::Done)
                }
                Framed::DesktopSizeNotSet { status } => {
                    self.events
                        .extend(self.desktop_size.event_for_first_rectangle());
                    Event::DesktopSizeAnswered(DesktopSizeAnswer::not_set(status))
                }
                Framed::Cursor {
                    rect,
                    encoding,
                    data,
                } => Event::Cursor(cursor(rect, encoding, &data, format).map_err(Error::Decode)?),
                Framed::UpdateEnd => Event::UpdateComplete,
                Framed::Bell => Event::Bell,
                Framed::CutText(text) => self.clipboard.receive_latin1(&text),
                Framed::ExtendedCutText(message) => {
                    let max = self.limits.max_cut_text_length;
                    let event = self
                        .clipboard
                        .receive(&message, max, &mut self.transmit)
                        .map_err(Error::Decode)?;
                    let Some(event) = event else { continue };
                    event
                }
                Framed::OversizedExtendedCutText { flags, left } => {
                    *dropping = left as usize;
                    let Some(event) = self.clipboard.receive_oversized(flags) else {
                        continue;
                    };
                    event
                }
            };
            self.events.push_back(event);
        }
        received.drain(..start);
        Ok(())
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

fn prepend(first: Vec<u8>, rest: &mut VecDeque<u8>) {
    let mut bytes = VecDeque::from(first);
    bytes.append(rest);
    *rest = bytes;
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
        }
    }
}

impl std::error::Error for CutTextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotLatin1(e) => e.source(),
            Self::TooLong { .. } => None,
        }
    }
}
