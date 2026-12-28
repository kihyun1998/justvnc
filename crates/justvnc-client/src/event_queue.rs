use std::collections::VecDeque;

use justvnc_decode::{DecodeError, Decoder};
use justvnc_proto::{PixelFormat, Rect};

use crate::fence::Fences;
use crate::{Event, Rectangle};

#[derive(Debug)]
pub(crate) struct EventQueue {
    waiting: VecDeque<Waiting>,
    decoder: Decoder,
}

#[derive(Debug)]
enum Waiting {
    Event(Event),
    Rectangle(EncodedRectangle),
}

#[derive(Debug)]
pub(crate) struct EncodedRectangle {
    pub(crate) rect: Rect,
    pub(crate) encoding: i32,
    pub(crate) data: Vec<u8>,
    pub(crate) format: PixelFormat,
}

impl EventQueue {
    pub(crate) fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            decoder: Decoder::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.waiting.len()
    }

    pub(crate) fn push(&mut self, event: Event) {
        self.waiting.push_back(Waiting::Event(event));
    }

    pub(crate) fn push_rectangle(&mut self, rectangle: EncodedRectangle) {
        self.waiting.push_back(Waiting::Rectangle(rectangle));
    }

    pub(crate) fn take(&mut self) -> Result<Option<Event>, DecodeError> {
        let Some(waiting) = self.waiting.pop_front() else {
            return Ok(None);
        };
        let event = match waiting {
            Waiting::Event(event) => event,
            Waiting::Rectangle(EncodedRectangle {
                rect,
                encoding,
                data,
                format,
            }) => {
                let pixels = self
                    .decoder
                    .decode(rect, encoding, &data, &format)
                    .inspect_err(|_| self.waiting.clear())?;
                Event::Rectangle(Rectangle { rect, pixels })
            }
        };
        Ok(Some(event))
    }

    pub(crate) fn drop_clipboard(&mut self, fences: &mut Fences) {
        let mut kept = 0;
        self.waiting.retain(|waiting| {
            let about_clipboard = matches!(
                waiting,
                Waiting::Event(Event::CutText(_) | Event::CutTextTooLong | Event::ServerTakesUtf8)
            );
            if about_clipboard {
                fences.event_dropped(kept);
            } else {
                kept += 1;
            }
            !about_clipboard
        });
    }
}

impl Extend<Event> for EventQueue {
    fn extend<T: IntoIterator<Item = Event>>(&mut self, events: T) {
        self.waiting.extend(events.into_iter().map(Waiting::Event));
    }
}
