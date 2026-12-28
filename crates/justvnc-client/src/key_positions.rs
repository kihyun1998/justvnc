use std::collections::BTreeMap;

use justvnc_proto::client_message;

use crate::outbox::Outbox;

const UNKNOWN_POSITION: u8 = 0;
const UNKNOWN_KEYSYM: u32 = 0;

#[derive(Debug, Default)]
pub(crate) struct KeyPositions {
    server_takes: bool,
    held: BTreeMap<u8, Key>,
}

#[derive(Debug, Clone, Copy)]
struct Key {
    keysym: u32,
    position: u8,
    by_position: bool,
}

impl KeyPositions {
    pub(crate) fn receive(&mut self) {
        self.server_takes = true;
    }

    pub(crate) fn send(&mut self, down: bool, keysym: u32, position: u8, transmit: &mut Outbox) {
        let held = self.held.get(&position).copied();
        let given = Key {
            keysym,
            position,
            by_position: held.map_or(self.server_takes && position != UNKNOWN_POSITION, |held| {
                held.by_position
            }),
        };
        if down {
            self.press(held, given, transmit);
        } else {
            self.held.remove(&position);
            held.unwrap_or(given).send(false, transmit);
        }
    }

    fn press(&mut self, held: Option<Key>, given: Key, transmit: &mut Outbox) {
        if !given.can_be_sent() {
            return;
        }
        let key = match held {
            Some(held) if given.keysym == UNKNOWN_KEYSYM => held,
            _ => given,
        };
        if let Some(held) = held
            && held.keysym != key.keysym
        {
            held.send(false, transmit);
        }
        key.send(true, transmit);
        if key.position != UNKNOWN_POSITION {
            self.held.insert(key.position, key);
        }
    }
}

impl Key {
    fn can_be_sent(self) -> bool {
        self.by_position || self.keysym != UNKNOWN_KEYSYM
    }

    fn send(self, down: bool, transmit: &mut Outbox) {
        if self.by_position {
            transmit.push(client_message::qemu_extended_key_event(
                down,
                self.keysym,
                self.position,
            ));
        } else if self.can_be_sent() {
            transmit.push(client_message::key_event(down, self.keysym));
        }
    }
}
