use justvnc_decode::{DecodeError, clipboard};
use justvnc_proto::extended_clipboard::{
    ACTIONS, ExtendedCutText, NOTIFY, PEEK, PROVIDE, REQUEST, TEXT,
};
use justvnc_proto::{CutText, client_message};

use crate::outbox::{ClipboardMessage, Outbox};
use crate::{CutTextError, Event};

#[derive(Debug)]
pub(crate) struct Clipboard {
    on: bool,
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

impl Utf8 {
    fn from_caps(accepts: u32, sizes: &[u32]) -> Option<Self> {
        (accepts & TEXT != 0 && accepts & PROVIDE != 0).then(|| Self {
            takes_notify: accepts & NOTIFY != 0,
            max_unasked: sizes[0],
        })
    }
}

impl Clipboard {
    pub(crate) fn new(on: bool) -> Self {
        Self {
            on,
            utf8: None,
            text: None,
            unanswered_requests: 0,
            provided_since_input: false,
        }
    }

    pub(crate) fn is_on(&self) -> bool {
        self.on
    }

    pub(crate) fn turn_on(&mut self) -> Option<Event> {
        self.on = true;
        self.utf8.is_some().then_some(Event::ServerTakesUtf8)
    }

    pub(crate) fn turn_off(&mut self, never_sent: &[ClipboardMessage]) {
        self.on = false;
        if never_sent.contains(&ClipboardMessage::HostText) {
            self.text = None;
        }
        let requests = never_sent
            .iter()
            .filter(|m| **m == ClipboardMessage::Request)
            .count();
        self.unanswered_requests = self.unanswered_requests.saturating_sub(requests as u32);
    }

    pub(crate) fn new_input(&mut self) {
        self.provided_since_input = false;
    }

    pub(crate) fn send(&mut self, text: &str, transmit: &mut Outbox) -> Result<(), CutTextError> {
        if !self.on {
            return Err(CutTextError::ClipboardOff);
        }
        let sent = match &self.utf8 {
            None => {
                let latin1 = CutText::from_text(text).map_err(CutTextError::NotLatin1)?;
                transmit.push_clipboard(
                    ClipboardMessage::HostText,
                    client_message::client_cut_text(&latin1),
                );
                Ok(())
            }
            Some(Utf8 {
                takes_notify: true, ..
            }) => {
                let notify = ExtendedCutText::Notify { formats: TEXT };
                send(ClipboardMessage::HostText, &notify, transmit);
                Ok(())
            }
            Some(Utf8 { max_unasked, .. }) => send_unasked(text, *max_unasked, transmit),
        };
        self.text = Some(text.to_owned());
        sent
    }

    pub(crate) fn receive_latin1(&mut self, text: &CutText) -> Option<Event> {
        self.text = None;
        self.on.then(|| Event::CutText(text.to_string()))
    }

    pub(crate) fn receive_oversized_latin1(&mut self) -> Option<Event> {
        self.text = None;
        self.on.then_some(Event::CutTextTooLong)
    }

    pub(crate) fn receive(
        &mut self,
        message: &ExtendedCutText,
        max: u32,
        transmit: &mut Outbox,
    ) -> Result<Option<Event>, DecodeError> {
        let took_utf8 = self.utf8.is_some();
        self.note(message);
        if !self.on {
            return Ok(None);
        }
        match message {
            ExtendedCutText::Caps { .. } => {
                let own = ExtendedCutText::Caps {
                    accepts: TEXT | REQUEST | PEEK | NOTIFY | PROVIDE,
                    sizes: vec![0],
                };
                send(ClipboardMessage::Answer, &own, transmit);
                Ok((!took_utf8 && self.utf8.is_some()).then_some(Event::ServerTakesUtf8))
            }
            ExtendedCutText::Request { formats } => {
                if formats & TEXT != 0
                    && !self.provided_since_input
                    && let Some(text) = &self.text
                {
                    self.provided_since_input = true;
                    let provide = provide(&to_wire(text));
                    send(ClipboardMessage::Answer, &provide, transmit);
                }
                Ok(None)
            }
            ExtendedCutText::Peek => {
                let formats = if self.text.is_some() { TEXT } else { 0 };
                let notify = ExtendedCutText::Notify { formats };
                send(ClipboardMessage::Answer, &notify, transmit);
                Ok(None)
            }
            ExtendedCutText::Notify { formats } => {
                if formats & TEXT != 0 {
                    self.unanswered_requests = self.unanswered_requests.saturating_add(1);
                    let request = ExtendedCutText::Request { formats: TEXT };
                    send(ClipboardMessage::Request, &request, transmit);
                }
                Ok(None)
            }
            ExtendedCutText::Provide { formats, zlib } => {
                if formats & TEXT == 0 {
                    return Ok(None);
                }
                Ok(Some(match clipboard::inflate_first(zlib, max)? {
                    Some(wire) => Event::CutText(from_wire(&wire)),
                    None => Event::CutTextTooLong,
                }))
            }
        }
    }

    fn note(&mut self, message: &ExtendedCutText) {
        match message {
            ExtendedCutText::Caps { accepts, sizes } => {
                self.utf8 = Utf8::from_caps(*accepts, sizes);
            }
            ExtendedCutText::Notify { formats } if formats & TEXT != 0 => self.text = None,
            ExtendedCutText::Provide { formats, .. } if formats & TEXT != 0 => self.note_provided(),
            _ => {}
        }
    }

    pub(crate) fn receive_oversized(&mut self, flags: u32) -> Option<Event> {
        if flags & ACTIONS != PROVIDE || flags & TEXT == 0 {
            return None;
        }
        self.note_provided();
        self.on.then_some(Event::CutTextTooLong)
    }

    fn note_provided(&mut self) {
        if self.unanswered_requests > 0 {
            self.unanswered_requests -= 1;
        } else {
            self.text = None;
        }
    }
}

fn send(kind: ClipboardMessage, message: &ExtendedCutText, transmit: &mut Outbox) {
    transmit.push_clipboard(kind, client_message::extended_client_cut_text(message));
}

fn send_unasked(text: &str, max: u32, transmit: &mut Outbox) -> Result<(), CutTextError> {
    let fits = |bytes: &[u8]| bytes.len() <= max as usize;
    let latin1 = CutText::from_text(text).ok().filter(|t| fits(t.as_bytes()));
    let wire = to_wire(text);
    if latin1.is_none() && !fits(&wire) {
        return Err(CutTextError::TooLong { max });
    }
    if let Some(latin1) = latin1 {
        transmit.push_clipboard(
            ClipboardMessage::HostText,
            client_message::client_cut_text(&latin1),
        );
    }
    if fits(&wire) {
        send(ClipboardMessage::HostText, &provide(&wire), transmit);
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
