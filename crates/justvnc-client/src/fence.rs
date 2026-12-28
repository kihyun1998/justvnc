use std::collections::VecDeque;

use justvnc_proto::{client_message, fence};

#[derive(Debug, Default)]
pub(crate) struct Fences {
    events_taken: u64,
    waiting: VecDeque<Answer>,
}

#[derive(Debug)]
struct Answer {
    after_events: u64,
    blocks_after: bool,
    bytes: VecDeque<u8>,
}

impl Fences {
    pub(crate) fn receive(
        &mut self,
        flags: u32,
        payload: &[u8],
        events_waiting: usize,
        transmit: &mut VecDeque<u8>,
    ) {
        if flags & fence::REQUEST == 0 {
            return;
        }
        let kept = flags & (fence::BLOCK_BEFORE | fence::BLOCK_AFTER);
        let answer = client_message::client_fence(kept, payload);
        if events_waiting == 0 {
            transmit.extend(answer);
        } else {
            self.waiting.push_back(Answer {
                after_events: self.events_taken + events_waiting as u64,
                blocks_after: kept & fence::BLOCK_AFTER != 0,
                bytes: answer.into(),
            });
        }
    }

    pub(crate) fn transmit_after<'a>(
        &'a mut self,
        transmit: &'a mut VecDeque<u8>,
    ) -> &'a mut VecDeque<u8> {
        let blocking = self.waiting.iter_mut().rfind(|answer| answer.blocks_after);
        match blocking {
            Some(answer) => &mut answer.bytes,
            None => transmit,
        }
    }

    pub(crate) fn event_taken(&mut self, transmit: &mut VecDeque<u8>) {
        self.events_taken += 1;
        while let Some(mut answer) = self
            .waiting
            .pop_front_if(|answer| answer.after_events <= self.events_taken)
        {
            transmit.append(&mut answer.bytes);
        }
    }
}
