use std::collections::VecDeque;

use justvnc_proto::{Rect, client_message};

use crate::Event;

/// Why [`ClientSession::enable_continuous_updates`](crate::ClientSession::enable_continuous_updates)
/// or [`ClientSession::disable_continuous_updates`](crate::ClientSession::disable_continuous_updates)
/// sent nothing. The session goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuousUpdatesError {
    /// The server has not said that it has continuous updates
    /// ([`Event::ServerHasContinuousUpdates`]).
    Unsupported,
}

#[derive(Debug, Default)]
pub(crate) struct ContinuousUpdates {
    server_has: bool,
}

impl ContinuousUpdates {
    pub(crate) fn receive_end(&mut self) -> Event {
        if std::mem::replace(&mut self.server_has, true) {
            Event::ContinuousUpdatesEnded
        } else {
            Event::ServerHasContinuousUpdates
        }
    }

    pub(crate) fn switch(
        &self,
        area: Option<Rect>,
        transmit: &mut VecDeque<u8>,
    ) -> Result<(), ContinuousUpdatesError> {
        if !self.server_has {
            return Err(ContinuousUpdatesError::Unsupported);
        }
        let nothing = Rect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        transmit.extend(client_message::enable_continuous_updates(
            area.is_some(),
            area.unwrap_or(nothing),
        ));
        Ok(())
    }
}

impl std::fmt::Display for ContinuousUpdatesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => {
                f.write_str("the server has not said that it has continuous updates")
            }
        }
    }
}

impl std::error::Error for ContinuousUpdatesError {}
