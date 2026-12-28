//! What lies between the bytes on the wire and the RFB bytes they carry.

use crate::{HandshakeError, MessageError};

#[cfg(feature = "rsa-aes")]
mod encryption;

#[cfg(feature = "rsa-aes")]
pub(crate) use encryption::{Cipher, Encryption};

/// The layer a login leaves between RFB and the wire: none, or the encrypted messages of RSA-AES
/// (feature `rsa-aes`). A boundary between encrypted messages means nothing to RFB.
#[derive(Debug, Default)]
pub struct Channel {
    received: Vec<u8>,
    already_read: usize,
    #[cfg(feature = "rsa-aes")]
    encryption: Option<Box<Encryption>>,
}

/// An encrypted message does not decrypt: it was changed on its way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlteredMessage;

impl Channel {
    /// Feeds bytes from the wire.
    pub fn receive(&mut self, data: &[u8]) {
        self.received.drain(..self.already_read);
        self.already_read = 0;
        self.received.extend_from_slice(data);
    }

    /// The next RFB bytes, or `None` until more bytes arrive: one encrypted message's content,
    /// which can be empty, or everything received where nothing is encrypted.
    pub fn read(&mut self) -> Result<Option<Vec<u8>>, AlteredMessage> {
        #[cfg(feature = "rsa-aes")]
        if let Some(encryption) = &mut self.encryption {
            let Some((content, used)) = encryption.open(&self.received[self.already_read..])?
            else {
                return Ok(None);
            };
            self.already_read += used;
            return Ok(Some(content));
        }
        let bytes = self.received.split_off(self.already_read);
        self.received.clear();
        self.already_read = 0;
        Ok((!bytes.is_empty()).then_some(bytes))
    }

    /// `content` as it goes on the wire. Each call's result has to be sent whole and in order.
    pub fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        #[cfg(feature = "rsa-aes")]
        if let Some(encryption) = &mut self.encryption {
            return encryption.seal(content);
        }
        content.to_vec()
    }
}

#[cfg(feature = "rsa-aes")]
impl Channel {
    pub(crate) fn start_encryption(&mut self, encryption: Encryption, received_encrypted: Vec<u8>) {
        *self = Self {
            received: received_encrypted,
            already_read: 0,
            encryption: Some(Box::new(encryption)),
        };
    }

    pub(crate) fn limit_messages(&mut self, largest: u16) {
        if let Some(encryption) = &mut self.encryption {
            encryption.limit_messages(largest);
        }
    }

    pub(crate) fn stop_encryption(&mut self) {
        self.encryption = None;
    }
}

impl From<AlteredMessage> for HandshakeError {
    fn from(_: AlteredMessage) -> Self {
        Self::AlteredMessage
    }
}

impl From<AlteredMessage> for MessageError {
    fn from(_: AlteredMessage) -> Self {
        Self::AlteredMessage
    }
}

impl std::fmt::Display for AlteredMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an encrypted message from the server was changed on its way")
    }
}

impl std::error::Error for AlteredMessage {}
