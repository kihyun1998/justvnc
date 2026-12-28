//! RSA-AES (security types 5, 6, 129 and 130), the client's side: rfbproto, "RSA-AES Security Type".

use rsa::rand_core::CryptoRng;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{ClientHandshake, State};
use crate::channel::{AlteredMessage, Cipher, Encryption};
use crate::{HandshakeError, Password, ServerKey};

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
    ServerRandom {
        client_key: ClientKey,
        client_random: Zeroizing<Vec<u8>>,
        server_key: Vec<u8>,
    },
    ServerHash {
        expected: Vec<u8>,
    },
    CredentialsAsked,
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
        let mut client_random = Zeroizing::new(vec![0; login.kind.strength.random_len()]);
        rng.fill_bytes(&mut client_random);
        let encrypted = public
            .pkcs1v15_encrypt_with_rng(rng, &client_random)
            .expect("a key of 1024 bits or more takes 32 bytes");
        let length = u16::try_from(encrypted.len()).expect("a key has at most 8192 bits");
        self.transmit.extend(client_key.encoded());
        self.transmit.extend(length.to_be_bytes());
        self.transmit.extend(encrypted);
        login.stage = Stage::ServerRandom {
            client_key,
            client_random,
            server_key: server_key.encoded.clone(),
        };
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
        let strength = login.kind.strength;
        match &login.stage {
            Stage::ServerKey => {
                let Some((server_key, public)) = read_server_key(&self.received)? else {
                    return Ok(None);
                };
                let used = server_key.encoded.len();
                login.stage = Stage::Answer { server_key, public };
                Ok(Some(used))
            }
            Stage::Answer { .. } if self.received.is_empty() => Ok(None),
            Stage::Answer { .. } => Err(HandshakeError::DataBeforeClientKey),
            Stage::ServerRandom {
                client_key,
                client_random,
                server_key,
            } => {
                let Some(length) = self.received.first_chunk::<2>() else {
                    return Ok(None);
                };
                let length = usize::from(u16::from_be_bytes(*length));
                if length != client_key.0.size() {
                    return Err(HandshakeError::AlteredMessage);
                }
                let end = 2 + length;
                let Some(encrypted) = self.received.get(2..end) else {
                    return Ok(None);
                };
                let server_random = client_key.decrypt(encrypted)?;
                if server_random.len() != strength.random_len() {
                    return Err(HandshakeError::AlteredMessage);
                }
                let encryption = Encryption::new(
                    strength.cipher(&server_random, client_random),
                    strength.cipher(client_random, &server_random),
                );
                let client_key = client_key.encoded();
                let hash = strength.hash(&client_key, server_key);
                let expected = strength.hash(server_key, &client_key);
                let after = self.received.split_off(end);
                self.channel.start_encryption(encryption, after);
                self.channel.limit_messages(expected.len() as u16);
                self.transmit.extend(self.channel.seal(&hash));
                login.stage = Stage::ServerHash { expected };
                Ok(Some(end))
            }
            Stage::ServerHash { expected } => {
                let Some(hash) = self.received.get(..expected.len()) else {
                    return Ok(None);
                };
                if hash != expected.as_slice() {
                    return Err(HandshakeError::ServerHashMismatch);
                }
                let used = expected.len();
                self.channel.limit_messages(1);
                login.stage = Stage::CredentialsAsked;
                Ok(Some(used))
            }
            Stage::CredentialsAsked => {
                let Some(&asked) = self.received.first() else {
                    return Ok(None);
                };
                let credentials =
                    credentials(asked, self.username.as_deref(), self.password.as_ref())?;
                self.transmit.extend(self.channel.seal(&credentials));
                if login.kind.encrypts_session {
                    self.channel.limit_messages(u16::MAX);
                    self.encrypted = true;
                } else {
                    self.channel.stop_encryption();
                }
                self.state = State::SecurityResult;
                Ok(Some(1))
            }
        }
    }
}

fn read_server_key(received: &[u8]) -> Result<Option<(ServerKey, PublicKey)>, HandshakeError> {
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
    Ok(Some((server_key, public)))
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
