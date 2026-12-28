use std::collections::VecDeque;

#[derive(Debug, Default)]
pub(crate) struct Outbox {
    messages: VecDeque<Message>,
}

#[derive(Debug)]
struct Message {
    clipboard: Option<ClipboardMessage>,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardMessage {
    HostText,
    Request,
    Answer,
}

impl Outbox {
    pub(crate) fn push(&mut self, bytes: impl Into<Vec<u8>>) {
        self.messages.push_back(Message {
            clipboard: None,
            bytes: bytes.into(),
        });
    }

    pub(crate) fn push_clipboard(&mut self, message: ClipboardMessage, bytes: Vec<u8>) {
        self.messages.push_back(Message {
            clipboard: Some(message),
            bytes,
        });
    }

    pub(crate) fn append(&mut self, other: &mut Self) {
        self.messages.append(&mut other.messages);
    }

    pub(crate) fn drop_clipboard(&mut self) -> Vec<ClipboardMessage> {
        let mut dropped = Vec::new();
        self.messages.retain(|message| {
            dropped.extend(message.clipboard);
            message.clipboard.is_none()
        });
        dropped
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    pub(crate) fn take_bytes(&mut self) -> Vec<u8> {
        let messages: Vec<_> = self.messages.drain(..).map(|m| m.bytes).collect();
        messages.concat()
    }
}
