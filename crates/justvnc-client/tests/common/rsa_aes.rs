//! The server's side of an RSA-AES login, for tests. Its keys are made when a test runs.

mod crypto;

use std::sync::LazyLock;

use aes::{Aes128, Aes256};
use eax::aead::{AeadInOut, KeyInit};
use eax::{Eax, Nonce, Tag};
use justvnc_proto::client::ClientKey;
use rsa::PrivateKey;
use rsa::traits::PublicKeyParts;

pub use crypto::{CLIENT_KEY_LEN, FixedRng, encrypts_session, random_len};

/// The random numbers `interop/rsa_aes_answers.py` uses. The 128-bit types take the first half.
pub const CLIENT_RANDOM: [u8; 32] = counting_from(0x01);
pub const SERVER_RANDOM: [u8; 32] = counting_from(0xa0);

pub const ASKS_USERNAME_AND_PASSWORD: u8 = 1;
pub const ASKS_PASSWORD: u8 = 2;

const fn counting_from(first: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    let mut i = 0;
    while i < bytes.len() {
        bytes[i] = first + i as u8;
        i += 1;
    }
    bytes
}

static SERVER_KEY: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::new(&mut FixedRng::starting_with(b"server"), 1024).unwrap());

static CLIENT_KEY: LazyLock<ClientKey> =
    LazyLock::new(|| ClientKey::generate(&mut FixedRng::starting_with(b"client")));

/// One client key for all of a test program's logins, since making one is slow.
pub fn client_key() -> ClientKey {
    CLIENT_KEY.clone()
}

/// A key message: `bits`, and both numbers as long as that.
pub fn key_message(bits: u32, modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let size = bits.div_ceil(8) as usize;
    let padded = |number: &[u8]| [vec![0; size - number.len()], number.to_vec()].concat();
    [
        bits.to_be_bytes().to_vec(),
        padded(modulus),
        padded(exponent),
    ]
    .concat()
}

/// The length of the client's encrypted random number, for [`ScriptedServer`]'s key of 1024 bits.
pub const CLIENT_RANDOM_LEN: usize = 2 + 128;

/// The server's side of one login, from its key on.
pub struct ScriptedServer {
    security_type: u8,
    keys: Option<Keys>,
}

struct Keys {
    to_client: Direction,
    from_client: Direction,
    client_hash: Vec<u8>,
}

struct Direction {
    key: Vec<u8>,
    messages: u128,
}

impl ScriptedServer {
    pub fn new(security_type: u8) -> Self {
        Self {
            security_type,
            keys: None,
        }
    }

    /// The first message: the server's key.
    pub fn key(&self) -> Vec<u8> {
        let public = SERVER_KEY.as_public_key();
        key_message(1024, &public.n_bytes(), &public.e_bytes())
    }

    /// Takes the client's key and random number. Returns the random number it decrypted, and the
    /// server's own two messages: its random number and its hash.
    pub fn exchange(&mut self, sent: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        assert_eq!(sent.len(), CLIENT_KEY_LEN + CLIENT_RANDOM_LEN);
        let (client_key, client_random) = sent.split_at(CLIENT_KEY_LEN);
        assert_eq!(client_key[..4], 2048u32.to_be_bytes());
        assert_eq!(client_random[..2], 128u16.to_be_bytes());
        let client_random = SERVER_KEY.pkcs1v15_decrypt(&client_random[2..]).unwrap();
        let security_type = self.security_type;
        let server_random = &SERVER_RANDOM[..random_len(security_type)];

        let to_client = crypto::aes_key(security_type, &client_random, server_random);
        let from_client = crypto::aes_key(security_type, server_random, &client_random);
        self.keys = Some(Keys {
            to_client: Direction::new(to_client),
            from_client: Direction::new(from_client),
            client_hash: crypto::hash(security_type, client_key, &self.key()),
        });
        let hash = crypto::hash(security_type, &self.key(), client_key);
        let random = crypto::encrypt_random(client_key, server_random);
        (client_random, random, self.seal(&hash))
    }

    /// As [`ScriptedServer::exchange`], with the server's first encrypted message still to come.
    pub fn exchange_without_hash(&mut self, sent: &[u8]) {
        self.exchange(sent);
        self.keys.as_mut().unwrap().to_client.messages = 0;
    }

    /// The hash the client has to send.
    pub fn client_hash(&self) -> &[u8] {
        &self.keys.as_ref().unwrap().client_hash
    }

    pub fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        self.keys.as_mut().unwrap().to_client.seal(content)
    }

    /// `content` as this server sends it once it has the credentials.
    pub fn after_login(&mut self, content: &[u8]) -> Vec<u8> {
        if encrypts_session(self.security_type) {
            self.seal(content)
        } else {
            content.to_vec()
        }
    }

    /// The contents of the messages in `sent`, which has to hold whole ones.
    pub fn open(&mut self, mut sent: &[u8]) -> Vec<Vec<u8>> {
        let mut contents = Vec::new();
        while !sent.is_empty() {
            let end = 2 + usize::from(u16::from_be_bytes([sent[0], sent[1]])) + 16;
            let (message, rest) = sent.split_at(end);
            contents.push(self.keys.as_mut().unwrap().from_client.open(message));
            sent = rest;
        }
        contents
    }
}

impl Direction {
    fn new(key: Vec<u8>) -> Self {
        Self { key, messages: 0 }
    }

    fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        self.messages += 1;
        crypto::seal(&self.key, self.messages - 1, content)
    }

    fn open(&mut self, message: &[u8]) -> Vec<u8> {
        let nonce = Nonce::from(self.messages.to_le_bytes());
        self.messages += 1;
        let (length, rest) = message.split_at(2);
        let (content, code) = rest.split_at(rest.len() - 16);
        let mut content = content.to_vec();
        let code = Tag::from(*code.first_chunk::<16>().unwrap());
        let buffer = content.as_mut_slice().into();
        if self.key.len() == 32 {
            let eax = Eax::<Aes256>::new_from_slice(&self.key).unwrap();
            eax.decrypt_inout_detached(&nonce, length, buffer, &code)
        } else {
            let eax = Eax::<Aes128>::new_from_slice(&self.key).unwrap();
            eax.decrypt_inout_detached(&nonce, length, buffer, &code)
        }
        .expect("the client's message decrypts");
        content
    }
}
