//! RSA-AES's encrypted messages: a U16 length, that many bytes under AES-EAX and their code. The
//! length is authenticated too, and the nonce counts each direction's messages from 0.

use aes::{Aes128, Aes256};
use eax::aead::{AeadInOut, KeyInit};
use eax::{Eax, Nonce, Tag};

use super::AlteredMessage;

const LENGTH_LEN: usize = 2;
const CODE_LEN: usize = 16;
/// neatvnc, the library wayvnc uses, loses messages above about 4096 bytes without an error.
const LARGEST_SENT: usize = 2048;

pub(crate) struct Encryption {
    outgoing: Counted,
    incoming: Counted,
    largest_received: u16,
}

pub(crate) enum Cipher {
    Aes128(Eax<Aes128>),
    Aes256(Eax<Aes256>),
}

struct Counted {
    cipher: Cipher,
    messages: u128,
}

impl Encryption {
    pub(crate) fn new(outgoing: Cipher, incoming: Cipher) -> Self {
        Self {
            outgoing: Counted::new(outgoing),
            incoming: Counted::new(incoming),
            largest_received: u16::MAX,
        }
    }

    pub(super) fn limit_messages(&mut self, largest: u16) {
        self.largest_received = largest;
    }

    pub(super) fn open(
        &mut self,
        received: &[u8],
    ) -> Result<Option<(Vec<u8>, usize)>, AlteredMessage> {
        let Some(&length) = received.first_chunk::<LENGTH_LEN>() else {
            return Ok(None);
        };
        if u16::from_be_bytes(length) > self.largest_received {
            return Err(AlteredMessage);
        }
        let code = LENGTH_LEN + usize::from(u16::from_be_bytes(length));
        let end = code + CODE_LEN;
        let Some(message) = received.get(..end) else {
            return Ok(None);
        };
        let mut content = message[LENGTH_LEN..code].to_vec();
        let code = message[code..]
            .first_chunk::<CODE_LEN>()
            .expect("the code is the message's end");
        self.incoming.open(length, &mut content, code)?;
        Ok(Some((content, end)))
    }

    pub(super) fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        let mut sealed = Vec::new();
        for part in content.chunks(LARGEST_SENT) {
            self.outgoing.seal(part, &mut sealed);
        }
        sealed
    }
}

impl Cipher {
    pub(crate) fn aes128(key: &[u8; 16]) -> Self {
        Self::Aes128(Eax::new(key.into()))
    }

    pub(crate) fn aes256(key: &[u8; 32]) -> Self {
        Self::Aes256(Eax::new(key.into()))
    }
}

impl Counted {
    fn new(cipher: Cipher) -> Self {
        Self {
            cipher,
            messages: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; 16] {
        let nonce = self.messages.to_le_bytes();
        self.messages += 1;
        nonce
    }

    fn open(
        &mut self,
        length: [u8; LENGTH_LEN],
        content: &mut [u8],
        code: &[u8; CODE_LEN],
    ) -> Result<(), AlteredMessage> {
        let nonce = Nonce::from(self.next_nonce());
        let code = Tag::from(*code);
        match &self.cipher {
            Cipher::Aes128(eax) => {
                eax.decrypt_inout_detached(&nonce, &length, content.into(), &code)
            }
            Cipher::Aes256(eax) => {
                eax.decrypt_inout_detached(&nonce, &length, content.into(), &code)
            }
        }
        .map_err(|_| AlteredMessage)
    }

    fn seal(&mut self, content: &[u8], out: &mut Vec<u8>) {
        let length = u16::try_from(content.len())
            .expect("a message to send is cut to fit its length")
            .to_be_bytes();
        out.extend_from_slice(&length);
        let start = out.len();
        out.extend_from_slice(content);
        let nonce = Nonce::from(self.next_nonce());
        let content = &mut out[start..];
        let code = match &self.cipher {
            Cipher::Aes128(eax) => eax.encrypt_inout_detached(&nonce, &length, content.into()),
            Cipher::Aes256(eax) => eax.encrypt_inout_detached(&nonce, &length, content.into()),
        }
        .expect("EAX takes far more than one message");
        out.extend_from_slice(&code);
    }
}

impl std::fmt::Debug for Encryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Encryption(..)")
    }
}
