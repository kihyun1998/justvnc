use std::collections::VecDeque;

use justvnc_decode::{DecodeError, clipboard};
use justvnc_proto::extended_clipboard::{
    ACTIONS, ExtendedCutText, NOTIFY, PEEK, PROVIDE, REQUEST, TEXT,
};
use justvnc_proto::{CutText, client_message};

use crate::{CutTextError, Event};

#[derive(Debug, Default)]
pub(crate) struct Clipboard {
    utf8: Option<Utf8>,
    text: Option<String>,
    unanswered_requests: u32,
    provided_since_input: bool,
}

#[derive(Debug)]
struct Utf8 {
    takes_notify: bool,
    max_unasked: u32,
}

impl Clipboard {
    pub(crate) fn new_input(&mut self) {
        self.provided_since_input = false;
    }

    pub(crate) fn send(
        &mut self,
        text: &str,
        transmit: &mut VecDeque<u8>,
    ) -> Result<(), CutTextError> {
        let sent = match &self.utf8 {
            None => {
                let latin1 = CutText::from_text(text).map_err(CutTextError::NotLatin1)?;
                transmit.extend(client_message::client_cut_text(&latin1));
                Ok(())
            }
            Some(Utf8 {
                takes_notify: true, ..
            }) => {
                send(&ExtendedCutText::Notify { formats: TEXT }, transmit);
                Ok(())
            }
            Some(Utf8 { max_unasked, .. }) => send_unasked(text, *max_unasked, transmit),
        };
        self.text = Some(text.to_owned());
        sent
    }

    pub(crate) fn receive_latin1(&mut self, text: &CutText) -> Event {
        self.text = None;
        Event::CutText(text.to_string())
    }

    pub(crate) fn receive_oversized_latin1(&mut self) -> Event {
        self.text = None;
        Event::CutTextTooLong
    }

    pub(crate) fn receive(
        &mut self,
        message: &ExtendedCutText,
        max: u32,
        transmit: &mut VecDeque<u8>,
    ) -> Result<Option<Event>, DecodeError> {
        match message {
            ExtendedCutText::Caps { accepts, sizes } => {
                let own = ExtendedCutText::Caps {
                    accepts: TEXT | REQUEST | PEEK | NOTIFY | PROVIDE,
                    sizes: vec![0],
                };
                send(&own, transmit);
                let before = self.utf8.take();
                if accepts & TEXT != 0 && accepts & PROVIDE != 0 {
                    self.utf8 = Some(Utf8 {
                        takes_notify: accepts & NOTIFY != 0,
                        max_unasked: sizes[0],
                    });
                }
                Ok((before.is_none() && self.utf8.is_some()).then_some(Event::ServerTakesUtf8))
            }
            ExtendedCutText::Request { formats } => {
                if formats & TEXT != 0
                    && !self.provided_since_input
                    && let Some(text) = &self.text
                {
                    self.provided_since_input = true;
                    send(&provide(&to_wire(text)), transmit);
                }
                Ok(None)
            }
            ExtendedCutText::Peek => {
                let formats = if self.text.is_some() { TEXT } else { 0 };
                send(&ExtendedCutText::Notify { formats }, transmit);
                Ok(None)
            }
            ExtendedCutText::Notify { formats } => {
                if formats & TEXT != 0 {
                    self.text = None;
                    self.unanswered_requests = self.unanswered_requests.saturating_add(1);
                    send(&ExtendedCutText::Request { formats: TEXT }, transmit);
                }
                Ok(None)
            }
            ExtendedCutText::Provide { formats, zlib } => {
                if formats & TEXT == 0 {
                    return Ok(None);
                }
                self.note_provided();
                Ok(Some(match clipboard::inflate_first(zlib, max)? {
                    Some(wire) => Event::CutText(from_wire(&wire)),
                    None => Event::CutTextTooLong,
                }))
            }
        }
    }

    pub(crate) fn receive_oversized(&mut self, flags: u32) -> Option<Event> {
        if flags & ACTIONS != PROVIDE || flags & TEXT == 0 {
            return None;
        }
        self.note_provided();
        Some(Event::CutTextTooLong)
    }

    fn note_provided(&mut self) {
        if self.unanswered_requests > 0 {
            self.unanswered_requests -= 1;
        } else {
            self.text = None;
        }
    }
}

fn send(message: &ExtendedCutText, transmit: &mut VecDeque<u8>) {
    transmit.extend(client_message::extended_client_cut_text(message));
}

fn send_unasked(text: &str, max: u32, transmit: &mut VecDeque<u8>) -> Result<(), CutTextError> {
    let fits = |bytes: &[u8]| bytes.len() <= max as usize;
    let latin1 = CutText::from_text(text).ok().filter(|t| fits(t.as_bytes()));
    let wire = to_wire(text);
    if latin1.is_none() && !fits(&wire) {
        return Err(CutTextError::TooLong { max });
    }
    if let Some(latin1) = latin1 {
        transmit.extend(client_message::client_cut_text(&latin1));
    }
    if fits(&wire) {
        send(&provide(&wire), transmit);
    }
    Ok(())
}

fn provide(wire: &[u8]) -> ExtendedCutText {
    ExtendedCutText::Provide {
        formats: TEXT,
        zlib: clipboard::deflate_one(wire),
    }
}

fn to_wire(text: &str) -> Vec<u8> {
    let mut wire = text
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes();
    wire.push(0);
    wire
}

fn from_wire(wire: &[u8]) -> String {
    let text = wire.strip_suffix(&[0]).unwrap_or(wire);
    String::from_utf8_lossy(text).replace("\r\n", "\n")
}
