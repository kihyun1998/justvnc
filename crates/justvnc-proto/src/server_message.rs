//! Server-to-client messages: framed from the wire (where each message and rectangle ends),
//! and encoded for it.

use crate::extended_clipboard::ExtendedCutText;
use crate::{CutText, Limits, MessageError, PixelFormat, Rect, Screen, encoding, fence, tight};

/// One framed piece of the server's message stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framed {
    /// The header of a FramebufferUpdate, whose rectangles come next. Comes only with
    /// [`ServerMessageReader::with_update_start`]; without it the header belongs to the piece after
    /// it.
    UpdateStart,
    /// A rectangle of pixel data, still in its encoding.
    Rectangle {
        rect: Rect,
        encoding: i32,
        data: Vec<u8>,
    },
    /// Copy the pixels at (`src_x`, `src_y`), as big as `rect`, to `rect` (CopyRect).
    Copy { rect: Rect, src_x: u16, src_y: u16 },
    /// The framebuffer is now `width` x `height` (DesktopSize pseudo-encoding).
    DesktopSize { width: u16, height: u16 },
    /// The framebuffer is `width` x `height`, and shows `screens` (ExtendedDesktopSize
    /// pseudo-encoding). `resized` says that this is not the size it had. `requested` says that
    /// the server names the client's own SetDesktopSize as the reason, and that it was done.
    ExtendedDesktopSize {
        width: u16,
        height: u16,
        resized: bool,
        screens: Vec<Screen>,
        requested: bool,
    },
    /// The server says that the client's own SetDesktopSize was not done, or not yet, for the reason
    /// `status` gives in rfbproto's codes (ExtendedDesktopSize pseudo-encoding). The framebuffer
    /// stays as it is: the size and the screens the rectangle holds are undefined, and left out.
    DesktopSizeNotSet { status: u16 },
    /// The server takes the positions of keys (QEMU Extended Key Event pseudo-encoding). The
    /// rectangle's position and size mean nothing, and are left out.
    QemuExtendedKeyEvent,
    /// The cursor's shape (Cursor or Cursor With Alpha pseudo-encoding). `rect` holds its size, and
    /// its hotspot as the position. `data` is what `encoding` says: pixels and a bitmask, or for
    /// Cursor With Alpha the Raw pixels inside it.
    Cursor {
        rect: Rect,
        encoding: i32,
        data: Vec<u8>,
    },
    /// The last rectangle of a FramebufferUpdate has been framed.
    UpdateEnd,
    /// Bell.
    Bell,
    /// ServerCutText.
    CutText(CutText),
    /// A ServerCutText whose text is longer than [`Limits::max_cut_text_length`]. Only its header is
    /// framed: the next `left` bytes of the stream are the text, for the caller to drop as they come
    /// before it frames anything else. Comes only with
    /// [`ServerMessageReader::with_oversized_cut_text`].
    OversizedCutText { left: u32 },
    /// ServerCutText in its Extended Clipboard form.
    ExtendedCutText(ExtendedCutText),
    /// An Extended Clipboard message too long to accept. Only its header and flags are framed: the
    /// next `left` bytes of the stream are the rest of it, for the caller to drop as they come
    /// before it frames anything else.
    OversizedExtendedCutText { flags: u32, left: u32 },
    /// EndOfContinuousUpdates: the server has the extension, or has stopped sending updates that were
    /// not asked for.
    EndOfContinuousUpdates,
    /// ServerFence, with its flags as they came ([`fence`]).
    Fence { flags: u32, payload: Vec<u8> },
}

/// Frames the server's messages after ServerInit, one piece at a time.
#[derive(Debug)]
pub struct ServerMessageReader {
    bytes_per_pixel: usize,
    tpixel: usize,
    width: u16,
    height: u16,
    limits: Limits,
    last_rect: bool,
    extended_clipboard: bool,
    oversized_cut_text: bool,
    cursor: bool,
    extended_desktop_size: bool,
    qemu_extended_key_event: bool,
    continuous_updates: bool,
    fence: bool,
    update_start: bool,
    rectangles: Rectangles,
    /// Bytes per pixel and per TPIXEL, and LastRect, to take from the next message on.
    next_format: Option<(usize, usize)>,
    next_last_rect: Option<bool>,
}

/// Where the reader is within a FramebufferUpdate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rectangles {
    /// Between messages.
    None,
    /// This many rectangles are still to come.
    Left(u16),
    /// The update said 0xFFFF and ends at a LastRect; this many have come so far.
    UntilLastRect(u32),
}

const FRAMEBUFFER_UPDATE: u8 = 0;
const BELL: u8 = 2;
const SERVER_CUT_TEXT: u8 = 3;
const END_OF_CONTINUOUS_UPDATES: u8 = 150;
const SERVER_FENCE: u8 = 248;

const UPDATE_HEADER: usize = 4;
const RECT_HEADER: usize = 12;
const CUT_TEXT_HEADER: usize = 8;
const FENCE_HEADER: usize = 9;
const COPY_RECT_DATA: usize = 4;
const EXTENDED_CUT_TEXT_ALLOWANCE: u32 = 1024;

impl ServerMessageReader {
    /// A reader for a `width` x `height` framebuffer whose pixels use `format`.
    pub fn new(format: &PixelFormat, width: u16, height: u16, limits: Limits) -> Self {
        Self {
            bytes_per_pixel: format.bytes_per_pixel(),
            tpixel: tight::tpixel_len(format),
            width,
            height,
            limits,
            last_rect: false,
            extended_clipboard: false,
            oversized_cut_text: false,
            cursor: false,
            extended_desktop_size: false,
            qemu_extended_key_event: false,
            continuous_updates: false,
            fence: false,
            update_start: false,
            rectangles: Rectangles::None,
            next_format: None,
            next_last_rect: None,
        }
    }

    /// Accepts the LastRect pseudo-encoding: for a client that offered it, a LastRect rectangle
    /// ends an update, and a count of 0xFFFF means "until the LastRect".
    pub fn with_last_rect(mut self) -> Self {
        self.last_rect = true;
        self
    }

    /// Accepts the Extended Clipboard form of ServerCutText, for a client that offered it. Without
    /// this its negative length reads as a length above any limit.
    pub fn with_extended_clipboard(mut self) -> Self {
        self.extended_clipboard = true;
        self
    }

    /// Frames a ServerCutText over the limit as [`Framed::OversizedCutText`], for a caller that drops
    /// its text and goes on. Without this it is an error. A negative length is never framed so: it
    /// belongs to the Extended Clipboard form ([`ServerMessageReader::with_extended_clipboard`]).
    pub fn with_oversized_cut_text(mut self) -> Self {
        self.oversized_cut_text = true;
        self
    }

    /// Accepts the Cursor and Cursor With Alpha pseudo-encodings, for a client that offered both.
    pub fn with_cursor(mut self) -> Self {
        self.cursor = true;
        self
    }

    /// Accepts the ExtendedDesktopSize pseudo-encoding, for a client that offered it.
    pub fn with_extended_desktop_size(mut self) -> Self {
        self.extended_desktop_size = true;
        self
    }

    /// Accepts the QEMU Extended Key Event pseudo-encoding, for a client that offered it.
    pub fn with_qemu_extended_key_event(mut self) -> Self {
        self.qemu_extended_key_event = true;
        self
    }

    /// Accepts EndOfContinuousUpdates, for a client that offered the ContinuousUpdates
    /// pseudo-encoding.
    pub fn with_continuous_updates(mut self) -> Self {
        self.continuous_updates = true;
        self
    }

    /// Accepts ServerFence, for a client that offered the Fence pseudo-encoding.
    pub fn with_fence(mut self) -> Self {
        self.fence = true;
        self
    }

    /// Frames the header of a FramebufferUpdate by itself, as [`Framed::UpdateStart`], as soon as it
    /// has come, for a caller that has to know when an update starts to arrive.
    pub fn with_update_start(mut self) -> Self {
        self.update_start = true;
        self
    }

    /// Frames pixels in `format` from the next message on. A FramebufferUpdate already under way
    /// keeps the format it started in (rfbproto has the client send SetPixelFormat only with no
    /// update request outstanding).
    pub fn set_pixel_format(&mut self, format: &PixelFormat) {
        self.next_format = Some((format.bytes_per_pixel(), tight::tpixel_len(format)));
    }

    /// Accepts the LastRect pseudo-encoding or not, from the next message on, as the client's
    /// latest SetEncodings says.
    pub fn set_last_rect(&mut self, last_rect: bool) {
        self.next_last_rect = Some(last_rect);
    }

    /// Frames the next piece at the start of `buf`. Returns it and how many bytes of `buf` it
    /// used, or `None` when `buf` does not hold all of it yet.
    pub fn next(&mut self, buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
        match self.rectangles {
            Rectangles::None => {
                if let Some((bytes_per_pixel, tpixel)) = self.next_format.take() {
                    (self.bytes_per_pixel, self.tpixel) = (bytes_per_pixel, tpixel);
                }
                if let Some(last_rect) = self.next_last_rect.take() {
                    self.last_rect = last_rect;
                }
                self.read_message(buf)
            }
            Rectangles::Left(0) => {
                self.rectangles = Rectangles::None;
                Ok(Some((Framed::UpdateEnd, 0)))
            }
            Rectangles::Left(_) | Rectangles::UntilLastRect(_) => {
                let Some((framed, used)) = self.read_rectangle(buf)? else {
                    return Ok(None);
                };
                self.rectangles = match (framed == Framed::UpdateEnd, self.rectangles) {
                    (true, _) => Rectangles::None,
                    (false, Rectangles::Left(left)) => Rectangles::Left(left - 1),
                    (false, Rectangles::UntilLastRect(seen)) => {
                        let max = self.limits.max_rectangles_per_update;
                        if seen + 1 > max {
                            return Err(MessageError::LimitExceeded {
                                field: "number-of-rectangles",
                                length: seen + 1,
                                max,
                            });
                        }
                        Rectangles::UntilLastRect(seen + 1)
                    }
                    (false, Rectangles::None) => unreachable!(),
                };
                Ok(Some((framed, used)))
            }
        }
    }

    fn read_message(&mut self, buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
        let Some(&message_type) = buf.first() else {
            return Ok(None);
        };
        match message_type {
            FRAMEBUFFER_UPDATE => self.read_update_header(buf),
            BELL => Ok(Some((Framed::Bell, 1))),
            SERVER_CUT_TEXT => self.read_cut_text(buf),
            END_OF_CONTINUOUS_UPDATES if self.continuous_updates => {
                Ok(Some((Framed::EndOfContinuousUpdates, 1)))
            }
            SERVER_FENCE if self.fence => read_fence(buf),
            _ => Err(MessageError::UnsupportedMessage { message_type }),
        }
    }

    fn read_cut_text(&self, buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
        let Some(header) = buf.first_chunk::<CUT_TEXT_HEADER>() else {
            return Ok(None);
        };
        let length = [header[4], header[5], header[6], header[7]];
        let signed = i32::from_be_bytes(length);
        if self.extended_clipboard && signed < 0 {
            return self.read_extended_cut_text(buf, signed.unsigned_abs());
        }
        let length = u32::from_be_bytes(length);
        let max = self.limits.max_cut_text_length;
        if length > max {
            if self.oversized_cut_text && signed >= 0 {
                let framed = Framed::OversizedCutText { left: length };
                return Ok(Some((framed, CUT_TEXT_HEADER)));
            }
            return Err(MessageError::LimitExceeded {
                field: "cut-text-length",
                length,
                max,
            });
        }
        let end = CUT_TEXT_HEADER.saturating_add(length as usize);
        let Some(text) = buf.get(CUT_TEXT_HEADER..end) else {
            return Ok(None);
        };
        Ok(Some((
            Framed::CutText(CutText::from_latin1(text.to_vec())),
            end,
        )))
    }

    fn read_extended_cut_text(
        &self,
        buf: &[u8],
        length: u32,
    ) -> Result<Option<(Framed, usize)>, MessageError> {
        const FLAGS: usize = 4;
        const DATA: usize = CUT_TEXT_HEADER + FLAGS;
        let Some(left) = length.checked_sub(FLAGS as u32) else {
            return Err(MessageError::Malformed(
                "Extended Clipboard message shorter than its flags",
            ));
        };
        let Some(flags) = buf.get(CUT_TEXT_HEADER..DATA) else {
            return Ok(None);
        };
        let flags = u32::from_be_bytes([flags[0], flags[1], flags[2], flags[3]]);
        let max = self
            .limits
            .max_cut_text_length
            .saturating_mul(2)
            .saturating_add(EXTENDED_CUT_TEXT_ALLOWANCE);
        if length > max {
            return Ok(Some((
                Framed::OversizedExtendedCutText { flags, left },
                DATA,
            )));
        }
        let end = DATA.saturating_add(left as usize);
        let Some(data) = buf.get(DATA..end) else {
            return Ok(None);
        };
        Ok(Some((
            Framed::ExtendedCutText(ExtendedCutText::from_parts(flags, data)?),
            end,
        )))
    }

    fn read_update_header(&mut self, buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
        let Some(header) = buf.first_chunk::<UPDATE_HEADER>() else {
            return Ok(None);
        };
        let count = u16::from_be_bytes([header[2], header[3]]);
        self.rectangles = if count == 0xFFFF && self.last_rect {
            Rectangles::UntilLastRect(0)
        } else {
            let max = self.limits.max_rectangles_per_update;
            if u32::from(count) > max {
                return Err(MessageError::LimitExceeded {
                    field: "number-of-rectangles",
                    length: u32::from(count),
                    max,
                });
            }
            Rectangles::Left(count)
        };
        if self.update_start {
            return Ok(Some((Framed::UpdateStart, UPDATE_HEADER)));
        }
        match self.next(&buf[UPDATE_HEADER..]) {
            Ok(Some((framed, used))) => Ok(Some((framed, UPDATE_HEADER + used))),
            other => {
                // Nothing past the header was taken, so it is read again next time.
                self.rectangles = Rectangles::None;
                other
            }
        }
    }

    fn read_rectangle(&mut self, buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
        let Some(header) = buf.first_chunk::<RECT_HEADER>() else {
            return Ok(None);
        };
        let rect = Rect::from_bytes(header[..8].try_into().unwrap());
        let encoding = i32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        match encoding {
            encoding::DESKTOP_SIZE => {
                self.limits.check_framebuffer(rect.width, rect.height)?;
                self.width = rect.width;
                self.height = rect.height;
                let framed = Framed::DesktopSize {
                    width: rect.width,
                    height: rect.height,
                };
                Ok(Some((framed, RECT_HEADER)))
            }
            encoding::RAW => {
                if !rect.fits_in(self.width, self.height) {
                    return Err(MessageError::RectangleOutOfBounds { rect });
                }
                let end = usize::from(rect.width)
                    .saturating_mul(usize::from(rect.height))
                    .saturating_mul(self.bytes_per_pixel)
                    .saturating_add(RECT_HEADER);
                let Some(data) = buf.get(RECT_HEADER..end) else {
                    return Ok(None);
                };
                let framed = Framed::Rectangle {
                    rect,
                    encoding,
                    data: data.to_vec(),
                };
                Ok(Some((framed, end)))
            }
            encoding::ZRLE => {
                if !rect.fits_in(self.width, self.height) {
                    return Err(MessageError::RectangleOutOfBounds { rect });
                }
                let Some(length) = buf.get(RECT_HEADER..RECT_HEADER + 4) else {
                    return Ok(None);
                };
                let length = u32::from_be_bytes([length[0], length[1], length[2], length[3]]);
                let max = self.limits.max_compressed_length;
                if length > max {
                    return Err(MessageError::LimitExceeded {
                        field: "zrle-length",
                        length,
                        max,
                    });
                }
                let start = RECT_HEADER + 4;
                let end = start.saturating_add(length as usize);
                let Some(data) = buf.get(start..end) else {
                    return Ok(None);
                };
                let framed = Framed::Rectangle {
                    rect,
                    encoding,
                    data: data.to_vec(),
                };
                Ok(Some((framed, end)))
            }
            encoding::CURSOR | encoding::CURSOR_WITH_ALPHA if self.cursor => {
                self.read_cursor(buf, rect, encoding)
            }
            encoding::EXTENDED_DESKTOP_SIZE if self.extended_desktop_size => {
                self.read_extended_desktop_size(buf, rect)
            }
            encoding::QEMU_EXTENDED_KEY_EVENT if self.qemu_extended_key_event => {
                Ok(Some((Framed::QemuExtendedKeyEvent, RECT_HEADER)))
            }
            encoding::LAST_RECT if self.last_rect => Ok(Some((Framed::UpdateEnd, RECT_HEADER))),
            encoding::TIGHT => {
                if !rect.fits_in(self.width, self.height) {
                    return Err(MessageError::RectangleOutOfBounds { rect });
                }
                let data = &buf[RECT_HEADER..];
                let Some(len) = tight::frame(data, rect, self.tpixel, &self.limits)? else {
                    return Ok(None);
                };
                let framed = Framed::Rectangle {
                    rect,
                    encoding,
                    data: data[..len].to_vec(),
                };
                Ok(Some((framed, RECT_HEADER + len)))
            }
            encoding::COPY_RECT => {
                let Some(src) = buf.get(RECT_HEADER..RECT_HEADER + COPY_RECT_DATA) else {
                    return Ok(None);
                };
                let source = Rect {
                    x: u16::from_be_bytes([src[0], src[1]]),
                    y: u16::from_be_bytes([src[2], src[3]]),
                    ..rect
                };
                for r in [rect, source] {
                    if !r.fits_in(self.width, self.height) {
                        return Err(MessageError::RectangleOutOfBounds { rect: r });
                    }
                }
                let framed = Framed::Copy {
                    rect,
                    src_x: source.x,
                    src_y: source.y,
                };
                Ok(Some((framed, RECT_HEADER + COPY_RECT_DATA)))
            }
            _ => Err(MessageError::UnsupportedEncoding { encoding }),
        }
    }

    fn read_extended_desktop_size(
        &mut self,
        buf: &[u8],
        header: Rect,
    ) -> Result<Option<(Framed, usize)>, MessageError> {
        const REQUESTED_BY_THIS_CLIENT: u16 = 1;
        const NO_ERROR: u16 = 0;
        const SCREENS: usize = RECT_HEADER + 4;
        let Rect {
            x: reason,
            y: status,
            width,
            height,
        } = header;
        let requested = reason == REQUESTED_BY_THIS_CLIENT;
        let not_set = requested && status != NO_ERROR;
        if !not_set {
            self.limits.check_framebuffer(width, height)?;
        }
        let Some(&count) = buf.get(RECT_HEADER) else {
            return Ok(None);
        };
        let end = SCREENS + usize::from(count) * Screen::LEN;
        let Some(screens) = buf.get(SCREENS..end) else {
            return Ok(None);
        };
        if not_set {
            return Ok(Some((Framed::DesktopSizeNotSet { status }, end)));
        }
        let resized = (width, height) != (self.width, self.height);
        (self.width, self.height) = (width, height);
        let (screens, _) = screens.as_chunks();
        let framed = Framed::ExtendedDesktopSize {
            width,
            height,
            resized,
            screens: screens.iter().map(Screen::from_bytes).collect(),
            requested,
        };
        Ok(Some((framed, end)))
    }

    fn read_cursor(
        &self,
        buf: &[u8],
        rect: Rect,
        encoding: i32,
    ) -> Result<Option<(Framed, usize)>, MessageError> {
        self.limits.check_cursor(rect.width, rect.height)?;
        let (width, height) = (usize::from(rect.width), usize::from(rect.height));
        let pixels = width.saturating_mul(height);
        let (start, length) = if encoding == encoding::CURSOR_WITH_ALPHA {
            const PIXELS: usize = RECT_HEADER + 4;
            let Some(inner) = buf.get(RECT_HEADER..PIXELS) else {
                return Ok(None);
            };
            let inner = i32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]);
            if inner != encoding::RAW {
                return Err(MessageError::UnsupportedEncoding { encoding: inner });
            }
            (PIXELS, pixels.saturating_mul(4))
        } else {
            let mask = width.div_ceil(8).saturating_mul(height);
            let pixels = pixels.saturating_mul(self.bytes_per_pixel);
            (RECT_HEADER, pixels.saturating_add(mask))
        };
        let end = start.saturating_add(length);
        let Some(data) = buf.get(start..end) else {
            return Ok(None);
        };
        let framed = Framed::Cursor {
            rect,
            encoding,
            data: data.to_vec(),
        };
        Ok(Some((framed, end)))
    }
}

fn read_fence(buf: &[u8]) -> Result<Option<(Framed, usize)>, MessageError> {
    let Some(&[_, _, _, _, a, b, c, d, length]) = buf.first_chunk::<FENCE_HEADER>() else {
        return Ok(None);
    };
    if usize::from(length) > fence::MAX_PAYLOAD {
        return Err(MessageError::LimitExceeded {
            field: "fence-length",
            length: u32::from(length),
            max: fence::MAX_PAYLOAD as u32,
        });
    }
    let end = FENCE_HEADER + usize::from(length);
    let Some(payload) = buf.get(FENCE_HEADER..end) else {
        return Ok(None);
    };
    let framed = Framed::Fence {
        flags: u32::from_be_bytes([a, b, c, d]),
        payload: payload.to_vec(),
    };
    Ok(Some((framed, end)))
}

/// The header of a FramebufferUpdate holding `count` rectangles.
pub fn framebuffer_update(count: u16) -> [u8; UPDATE_HEADER] {
    let [h, l] = count.to_be_bytes();
    [FRAMEBUFFER_UPDATE, 0, h, l]
}

/// The header of one rectangle of a FramebufferUpdate. Its data follows.
pub fn rectangle(rect: Rect, encoding: i32) -> [u8; RECT_HEADER] {
    let mut out = [0; RECT_HEADER];
    out[..8].copy_from_slice(&rect.to_bytes());
    out[8..12].copy_from_slice(&encoding.to_be_bytes());
    out
}

/// Bell.
pub fn bell() -> [u8; 1] {
    [BELL]
}

/// ServerCutText.
///
/// # Panics
///
/// If the text is longer than `u32::MAX` bytes.
pub fn server_cut_text(text: &CutText) -> Vec<u8> {
    let bytes = text.as_bytes();
    let length = u32::try_from(bytes.len()).expect("cut text fits a U32 length");
    let mut out = vec![SERVER_CUT_TEXT, 0, 0, 0];
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    out
}
