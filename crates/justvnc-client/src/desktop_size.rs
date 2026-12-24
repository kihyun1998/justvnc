use std::collections::VecDeque;

use justvnc_proto::{Limits, Rect, Screen, client_message};

use crate::Event;

/// What came of [`ClientSession::request_desktop_size`](crate::ClientSession::request_desktop_size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopSizeAnswer {
    /// The desktop has the size asked for.
    Done,
    /// The server passed the request on, to a virtual machine's guest for example. The size may
    /// change later or never, and no second answer comes.
    Forwarded,
    /// The server does not allow it.
    Prohibited,
    /// The server lacks the resources for it.
    OutOfResources,
    /// The server cannot lay its screens out in that size.
    InvalidLayout,
    /// It failed for a reason rfbproto does not name, with this status code.
    Other(u16),
}

/// Why [`ClientSession::request_desktop_size`](crate::ClientSession::request_desktop_size) sent
/// nothing. The session goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopSizeError {
    /// The server has not said that it takes a desktop size ([`Event::ServerTakesDesktopSize`]),
    /// which is always so where
    /// [`ClientConfig::desktop_size_requests`](crate::ClientConfig::desktop_size_requests) is off.
    Unsupported,
    /// The width or the height is 0.
    Empty,
    /// The size is over the session's own limits on a framebuffer
    /// ([`Limits::max_framebuffer_width`] and [`Limits::max_framebuffer_height`]), which would end
    /// the session if the server took it.
    TooLarge { max_width: u32, max_height: u32 },
}

impl DesktopSizeAnswer {
    pub(crate) fn not_set(status: u16) -> Self {
        match status {
            1 => Self::Prohibited,
            2 => Self::OutOfResources,
            3 => Self::InvalidLayout,
            4 => Self::Forwarded,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct DesktopSize {
    server_takes: bool,
    first_screen: Option<Screen>,
}

impl DesktopSize {
    pub(crate) fn event_for_first_rectangle(&mut self) -> Option<Event> {
        let known = std::mem::replace(&mut self.server_takes, true);
        (!known).then_some(Event::ServerTakesDesktopSize)
    }

    pub(crate) fn keep_first_of(&mut self, screens: &[Screen]) {
        self.first_screen = screens.first().copied();
    }

    pub(crate) fn request(
        &self,
        width: u16,
        height: u16,
        limits: &Limits,
        transmit: &mut VecDeque<u8>,
    ) -> Result<(), DesktopSizeError> {
        if !self.server_takes {
            return Err(DesktopSizeError::Unsupported);
        }
        if width == 0 || height == 0 {
            return Err(DesktopSizeError::Empty);
        }
        if limits.check_framebuffer(width, height).is_err() {
            return Err(DesktopSizeError::TooLarge {
                max_width: limits.max_framebuffer_width,
                max_height: limits.max_framebuffer_height,
            });
        }
        let (id, flags) = self.first_screen.map_or((0, 0), |s| (s.id, s.flags));
        let rect = Rect {
            x: 0,
            y: 0,
            width,
            height,
        };
        let screens = [Screen { id, rect, flags }];
        transmit.extend(client_message::set_desktop_size(width, height, &screens));
        Ok(())
    }
}

impl std::fmt::Display for DesktopSizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => {
                f.write_str("the server has not said that it takes a desktop size")
            }
            Self::Empty => f.write_str("a desktop size of 0 cannot be asked for"),
            Self::TooLarge {
                max_width,
                max_height,
            } => write!(
                f,
                "the desktop size is above the limit of {max_width}x{max_height}"
            ),
        }
    }
}

impl std::error::Error for DesktopSizeError {}
