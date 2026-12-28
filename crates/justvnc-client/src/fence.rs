use std::collections::VecDeque;

use justvnc_proto::{client_message, fence};

use crate::outbox::{ClipboardMessage, Outbox};

#[derive(Debug, Default)]
pub(crate) struct Fences {
    events_taken: u64,
    waiting: VecDeque<Answer>,
}

#[derive(Debug)]
struct Answer {
    after_events: u64,
    blocks_after: bool,
    messages: Outbox,
}

impl Fences {
    pub(crate) fn receive(
        &mut self,
        flags: u32,
        payload: &[u8],
        events_waiting: usize,
        transmit: &mut Outbox,
    ) {
        if flags & fence::REQUEST == 0 {
            return;
        }
        let kept = flags & (fence::BLOCK_BEFORE | fence::BLOCK_AFTER);
        let answer = client_message::client_fence(kept, payload);
        if events_waiting == 0 {
            transmit.push(answer);
        } else {
            let mut messages = Outbox::default();
            messages.push(answer);
            self.waiting.push_back(Answer {
                after_events: self.events_taken + events_waiting as u64,
                blocks_after: kept & fence::BLOCK_AFTER != 0,
                messages,
            });
        }
    }

    pub(crate) fn transmit_after<'a>(&'a mut self, transmit: &'a mut Outbox) -> &'a mut Outbox {
        let blocking = self.waiting.iter_mut().rfind(|answer| answer.blocks_after);
        match blocking {
            Some(answer) => &mut answer.messages,
            None => transmit,
        }
    }

    pub(crate) fn drop_clipboard(&mut self) -> Vec<ClipboardMessage> {
        self.waiting
            .iter_mut()
            .flat_map(|answer| answer.messages.drop_clipboard())
            .collect()
    }

    pub(crate) fn event_dropped(&mut self, events_before: u64) {
        for answer in &mut self.waiting {
            if answer.after_events > self.events_taken + events_before {
                answer.after_events -= 1;
            }
        }
    }

    pub(crate) fn event_taken(&mut self, transmit: &mut Outbox) {
        self.events_taken += 1;
        self.release(transmit);
    }

    pub(crate) fn release(&mut self, transmit: &mut Outbox) {
        while let Some(mut answer) = self
            .waiting
            .pop_front_if(|answer| answer.after_events <= self.events_taken)
        {
            transmit.append(&mut answer.messages);
        }
    }
}
