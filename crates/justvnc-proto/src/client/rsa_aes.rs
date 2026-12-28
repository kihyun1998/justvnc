//! RSA-AES (security types 5, 6, 129 and 130), the client's side: rfbproto, "RSA-AES Security Type".

use rsa::rand_core::CryptoRng;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{ClientHandshake, State};
use crate::channel::{AlteredMessage, Cipher, Encryption};
use crate::{Channel, HandshakeError, Password, ServerKey};

const SERVER_KEY_BITS: std::ops::RangeInclusive<u32> = 1024..=8192;
const CLIENT_KEY_BITS: u16 = 2048;

const ASKS_USERNAME_AND_PASSWORD: u8 = 1;
const ASKS_PASSWORD: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kind {
    security_type: u8,
    strength: Strength,
    encrypts_session: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strength {
    Aes128,
    Aes256,
}

const KINDS_BY_PREFERENCE: [Kind; 4] = [
    Kind {
        security_type: 129,
        strength: Strength::Aes256,
        encrypts_session: true,
    },
    Kind {
        security_type: 5,
        strength: Strength::Aes128,
        encrypts_session: true,
    },
    Kind {
        security_type: 130,
        strength: Strength::Aes256,
        encrypts_session: false,
    },
    Kind {
        security_type: 6,
        strength: Strength::Aes128,
        encrypts_session: false,
    },
];

impl Strength {
    fn random_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    fn hash(self, first: &[u8], second: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128 => Sha1::new()
                .chain_update(first)
                .chain_update(second)
                .finalize()
                .to_vec(),
            Self::Aes256 => Sha256::new()
                .chain_update(first)
                .chain_update(second)
                .finalize()
                .to_vec(),
        }
    }

    fn cipher(self, receiver_random: &[u8], sender_random: &[u8]) -> Cipher {
        let hash = Zeroizing::new(self.hash(receiver_random, sender_random));
        match self {
            Self::Aes128 => Cipher::aes128(hash.first_chunk().expect("SHA-1 gives 20 bytes")),
            Self::Aes256 => Cipher::aes256(hash.first_chunk().expect("SHA-256 gives 32 bytes")),
        }
    }
}

/// The RSA key a client makes for one RSA-AES login (feature `rsa-aes`), of 2048 bits. It is
/// overwritten with zeros when it is dropped, and its `Debug` output shows nothing of it.
#[derive(Clone)]
pub struct ClientKey(PrivateKey);

impl ClientKey {
    /// Makes a key. It takes long enough to hold up an async runtime, above all in a dev build, so
    /// an async host does it on a thread that may block.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(
            PrivateKey::new(rng, usize::from(CLIENT_KEY_BITS))
                .expect("a random source that cannot fail gives a key"),
        )
    }

    fn encoded(&self) -> Vec<u8> {
        let size = self.0.size();
        let mut encoded = u32::from(CLIENT_KEY_BITS).to_be_bytes().to_vec();
        for number in [self.0.n_bytes(), self.0.e_bytes()] {
            encoded.resize(encoded.len() + size - number.len(), 0);
            encoded.extend_from_slice(&number);
        }
        encoded
    }

    fn decrypt(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, AlteredMessage> {
        self.0
            .pkcs1v15_decrypt(encrypted)
            .map(Zeroizing::new)
            .map_err(|_| AlteredMessage)
    }
}

impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientKey(..)")
    }
}

pub(super) struct Login {
    kind: Kind,
    stage: Stage,
}

enum Stage {
    ServerKey,
    Answer {
        server_key: ServerKey,
        public: PublicKey,
    },
    ServerRandom(Box<KeysExchanged>),
    ServerHash {
        expected: Vec<u8>,
    },
    CredentialsAsked,
}

struct KeysExchanged {
    client_key: ClientKey,
    client_random: Zeroizing<Vec<u8>>,
    client_hash: Vec<u8>,
    server_hash: Vec<u8>,
}

impl ClientHandshake {
    /// Lets the handshake choose RSA-AES, for a host that can judge a server's key: one that
    /// watches [`ClientHandshake::server_key`] and answers with
    /// [`ClientHandshake::accept_server_key`].
    pub fn with_server_keys(mut self) -> Self {
        self.server_keys = true;
        self
    }

    /// The server's key, while the handshake waits for the host to judge it. A host that does not
    /// accept it closes the connection. Bytes received before the answer are an error
    /// ([`HandshakeError::DataBeforeClientKey`]).
    pub fn server_key(&self) -> Option<&ServerKey> {
        match &self.state {
            State::RsaAes(login) => match &login.stage {
                Stage::Answer { server_key, .. } => Some(server_key),
                _ => None,
            },
            _ => None,
        }
    }

    /// The host accepts the server's key: the login goes on with `client_key`, which must not be
    /// used for another one. `rng` gives the client's random number first, and then the padding it
    /// is encrypted with. Does nothing where the handshake does not wait for the answer.
    pub fn accept_server_key(&mut self, client_key: ClientKey, rng: &mut impl CryptoRng) {
        let State::RsaAes(login) = &mut self.state else {
            return;
        };
        let Stage::Answer { server_key, public } = &login.stage else {
            return;
        };
        if !self.received.is_empty() {
            return;
        }
        let strength = login.kind.strength;
        let mut client_random = Zeroizing::new(vec![0; strength.random_len()]);
        rng.fill_bytes(&mut client_random);
        let encrypted = public
            .pkcs1v15_encrypt_with_rng(rng, &client_random)
            .expect("a key of 1024 bits or more takes 32 bytes");
        let length = u16::try_from(encrypted.len()).expect("a key has at most 8192 bits");
        let encoded = client_key.encoded();
        let client_hash = strength.hash(&encoded, &server_key.encoded);
        let server_hash = strength.hash(&server_key.encoded, &encoded);
        self.transmit.extend(encoded);
        self.transmit.extend(length.to_be_bytes());
        self.transmit.extend(encrypted);
        login.stage = Stage::ServerRandom(Box::new(KeysExchanged {
            client_key,
            client_random,
            client_hash,
            server_hash,
        }));
    }

    pub(super) fn choose_rsa_aes(&self, encrypts_session: bool, offered: &[u8]) -> Option<Kind> {
        if !self.server_keys {
            return None;
        }
        KINDS_BY_PREFERENCE.into_iter().find(|kind| {
            kind.encrypts_session == encrypts_session && offered.contains(&kind.security_type)
        })
    }

    pub(super) fn start_rsa_aes(&mut self, kind: Kind) {
        self.transmit.push(kind.security_type);
        self.state = State::RsaAes(Box::new(Login {
            kind,
            stage: Stage::ServerKey,
        }));
    }

    pub(super) fn read_rsa_aes(&mut self) -> Result<Option<usize>, HandshakeError> {
        let State::RsaAes(login) = &mut self.state else {
            return Ok(None);
        };
        let kind = login.kind;
        let step = match &login.stage {
            Stage::ServerKey => read_server_key(&self.received)?,
            Stage::Answer { .. } if self.received.is_empty() => None,
            Stage::Answer { .. } => return Err(HandshakeError::DataBeforeClientKey),
            Stage::ServerRandom(keys) => keys.read_server_random(
                kind.strength,
                &mut self.received,
                &mut self.channel,
                &mut self.transmit,
            )?,
            Stage::ServerHash { expected } => {
                read_server_hash(expected, &self.received, &mut self.channel)?
            }
            Stage::CredentialsAsked => return self.read_credentials_asked(kind),
        };
        Ok(step.map(|(used, next)| {
            login.stage = next;
            used
        }))
    }

    fn read_credentials_asked(&mut self, kind: Kind) -> Result<Option<usize>, HandshakeError> {
        let Some(&asked) = self.received.first() else {
            return Ok(None);
        };
        let credentials = credentials(asked, self.username.as_deref(), self.password.as_ref())?;
        self.transmit.extend(self.channel.seal(&credentials));
        if kind.encrypts_session {
            self.channel.limit_messages(u16::MAX);
            self.encrypted = true;
        } else {
            self.channel.stop_encryption();
        }
        self.state = State::SecurityResult;
        Ok(Some(1))
    }
}

impl KeysExchanged {
    fn read_server_random(
        &self,
        strength: Strength,
        received: &mut Vec<u8>,
        channel: &mut Channel,
        transmit: &mut Vec<u8>,
    ) -> Result<Option<(usize, Stage)>, HandshakeError> {
        let Some(length) = received.first_chunk::<2>() else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes(*length));
        if length != self.client_key.0.size() {
            return Err(HandshakeError::AlteredMessage);
        }
        let end = 2 + length;
        let Some(encrypted) = received.get(2..end) else {
            return Ok(None);
        };
        let server_random = self.client_key.decrypt(encrypted)?;
        if server_random.len() != strength.random_len() {
            return Err(HandshakeError::AlteredMessage);
        }
        let encryption = Encryption::new(
            strength.cipher(&server_random, &self.client_random),
            strength.cipher(&self.client_random, &server_random),
        );
        let expected = self.server_hash.clone();
        channel.start_encryption(encryption, received.split_off(end));
        channel.limit_messages(expected.len() as u16);
        transmit.extend(channel.seal(&self.client_hash));
        Ok(Some((end, Stage::ServerHash { expected })))
    }
}

fn read_server_key(received: &[u8]) -> Result<Option<(usize, Stage)>, HandshakeError> {
    let Some(bits) = received.first_chunk::<4>() else {
        return Ok(None);
    };
    let bits = u32::from_be_bytes(*bits);
    if !SERVER_KEY_BITS.contains(&bits) {
        return Err(HandshakeError::UnsupportedServerKeySize { bits });
    }
    let size = bits.div_ceil(8) as usize;
    let Some(encoded) = received.get(..4 + 2 * size) else {
        return Ok(None);
    };
    let (modulus, exponent) = encoded[4..].split_at(size);
    let zeros = exponent.iter().take_while(|&&byte| byte == 0).count();
    let public = PublicKey::new(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(&exponent[zeros..]),
    )
    .map_err(|_| HandshakeError::InvalidServerKey)?;
    if public.size() != size {
        return Err(HandshakeError::InvalidServerKey);
    }
    let fingerprint: Vec<String> = Sha1::digest(encoded)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let server_key = ServerKey {
        encoded: encoded.to_vec(),
        fingerprint: fingerprint.join("-"),
        sha256: Sha256::digest(encoded).into(),
    };
    Ok(Some((encoded.len(), Stage::Answer { server_key, public })))
}

fn read_server_hash(
    expected: &[u8],
    received: &[u8],
    channel: &mut Channel,
) -> Result<Option<(usize, Stage)>, HandshakeError> {
    let Some(hash) = received.get(..expected.len()) else {
        return Ok(None);
    };
    if hash != expected {
        return Err(HandshakeError::ServerHashMismatch);
    }
    channel.limit_messages(1);
    Ok(Some((expected.len(), Stage::CredentialsAsked)))
}

fn credentials(
    asked: u8,
    username: Option<&str>,
    password: Option<&Password>,
) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
    let (username, password) = match (asked, username, password) {
        (ASKS_PASSWORD, _, Some(password)) => ("", password),
        (ASKS_PASSWORD, _, None) => return Err(HandshakeError::PasswordRequired),
        (ASKS_USERNAME_AND_PASSWORD, Some(username), Some(password)) => (username, password),
        (ASKS_USERNAME_AND_PASSWORD, username, password) => {
            return Err(HandshakeError::CredentialsRequired {
                username: username.is_none(),
                password: password.is_none(),
            });
        }
        (value, ..) => return Err(HandshakeError::UnexpectedCredentialsAsked { value }),
    };
    let password = password.as_bytes();
    let (Ok(username_len), Ok(password_len)) =
        (u8::try_from(username.len()), u8::try_from(password.len()))
    else {
        return Err(HandshakeError::CredentialsTooLong {
            username: username.len() > usize::from(u8::MAX),
            password: password.len() > usize::from(u8::MAX),
        });
    };
    let mut credentials = Zeroizing::new(Vec::with_capacity(2 + username.len() + password.len()));
    credentials.push(username_len);
    credentials.extend_from_slice(username.as_bytes());
    credentials.push(password_len);
    credentials.extend_from_slice(password);
    Ok(credentials)
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stage = match self.stage {
            Stage::ServerKey => "ServerKey",
            Stage::Answer { .. } => "Answer",
            Stage::ServerRandom { .. } => "ServerRandom",
            Stage::ServerHash { .. } => "ServerHash",
            Stage::CredentialsAsked => "CredentialsAsked",
        };
        f.debug_struct("Login")
            .field("security_type", &self.kind.security_type)
            .field("stage", &stage)
            .finish()
    }
}
