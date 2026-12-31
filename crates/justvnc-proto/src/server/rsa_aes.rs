//! RSA-AES (security types 5, 6, 129 and 130), the server's side: rfbproto, "RSA-AES Security Type".

use std::convert::Infallible;

use rsa::PublicKey;
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts;
use zeroize::Zeroizing;

use super::{SecurityType, ServerHandshake, State};
use crate::channel::Encryption;
use crate::rsa_aes::{
    self, ASKS_PASSWORD, ASKS_USERNAME_AND_PASSWORD, KINDS_BY_PREFERENCE, Kind, Strength,
    UnusableKey, key_message,
};
use crate::vnc_auth::CHALLENGE_LEN;
use crate::{HandshakeError, Password, ProtocolVersion, RsaAes, RsaKey};

const LARGEST_CREDENTIALS: u16 = 1 + 255 + 1 + 255;

pub(super) struct Host {
    rsa_aes: RsaAes,
    random: Random,
}

#[derive(Clone, Copy)]
struct Random(fn(&mut [u8]));

pub(super) struct Login {
    kind: Kind,
    stage: Stage,
}

enum Stage {
    ClientKey,
    ClientRandom(KeysExchanged),
    ClientHash { expected: Vec<u8> },
    Credentials,
}

struct KeysExchanged {
    server_random: Zeroizing<Vec<u8>>,
    client_hash: Vec<u8>,
    server_hash: Vec<u8>,
}

impl ServerHandshake {
    /// As [`ServerHandshake::new`], for a `security` that may hold RSA-AES logins. `random`
    /// overwrites the bytes it is given with random ones. The keys of the session come from it, so
    /// it has to be fit for cryptography.
    ///
    /// # Panics
    ///
    /// If `security` is empty or holds more than 255 types.
    pub fn with_rsa_aes(
        version: ProtocolVersion,
        security: Vec<SecurityType>,
        challenge: [u8; CHALLENGE_LEN],
        rsa_aes: RsaAes,
        random: fn(&mut [u8]),
    ) -> Self {
        let mut handshake = Self::start(version, security, challenge);
        handshake.rsa_aes = Some(Host {
            rsa_aes,
            random: Random(random),
        });
        handshake
    }

    pub(super) fn start_rsa_aes(&mut self, chosen: SecurityType) {
        let Some(host) = &self.rsa_aes else {
            return;
        };
        let kind = KINDS_BY_PREFERENCE
            .into_iter()
            .find(|kind| kind.security_type == chosen.value())
            .expect("the login is one of RSA-AES");
        self.transmit.extend(key_message(&*host.rsa_aes.key.0));
        self.state = State::RsaAes(Box::new(Login {
            kind,
            stage: Stage::ClientKey,
        }));
    }

    pub(super) fn read_rsa_aes(&mut self) -> Result<Option<usize>, HandshakeError> {
        let (State::RsaAes(login), Some(host)) = (&mut self.state, &mut self.rsa_aes) else {
            return Ok(None);
        };
        let kind = login.kind;
        let (used, next) = match &login.stage {
            Stage::ClientKey => {
                let Some((message, key)) = read_client_key(&self.received)? else {
                    return Ok(None);
                };
                let (random, keys) = host.answer_key(kind.strength, message, &key);
                self.transmit.extend(random);
                (message.len(), Stage::ClientRandom(keys))
            }
            Stage::ClientRandom(keys) => {
                let size = host.rsa_aes.key.0.size();
                let Some((encrypted, end)) = rsa_aes::read_random_message(&self.received, size)?
                else {
                    return Ok(None);
                };
                let client_random = host.decrypt(kind.strength, encrypted);
                let encryption = Encryption::new(
                    kind.strength.cipher(&client_random, &keys.server_random),
                    kind.strength.cipher(&keys.server_random, &client_random),
                );
                let expected = keys.client_hash.clone();
                self.channel
                    .start_encryption(encryption, self.received.split_off(end));
                self.channel.limit_messages(expected.len() as u16);
                self.transmit.extend(self.channel.seal(&keys.server_hash));
                (end, Stage::ClientHash { expected })
            }
            Stage::ClientHash { expected } => {
                let Some(hash) = self.received.get(..expected.len()) else {
                    return Ok(None);
                };
                if hash != expected {
                    return Err(HandshakeError::ClientHashMismatch);
                }
                let asked = if host.rsa_aes.asks_username {
                    ASKS_USERNAME_AND_PASSWORD
                } else {
                    ASKS_PASSWORD
                };
                self.transmit.extend(self.channel.seal(&[asked]));
                self.channel.limit_messages(LARGEST_CREDENTIALS);
                (hash.len(), Stage::Credentials)
            }
            Stage::Credentials => return Ok(self.read_credentials(kind)),
        };
        login.stage = next;
        Ok(Some(used))
    }

    fn read_credentials(&mut self, kind: Kind) -> Option<usize> {
        let (username, rest) = split_field(&self.received)?;
        let (password, _) = split_field(rest)?;
        let used = 1 + username.len() + 1 + password.len();
        let username = username.to_vec();
        let password = Password::new(password);
        if kind.encrypts_session {
            self.channel.limit_messages(u16::MAX);
            self.encrypted = true;
        } else {
            self.channel.stop_encryption();
        }
        let host = self.rsa_aes.as_ref()?;
        let username = host.rsa_aes.asks_username.then_some(username);
        self.decide_password(username, password);
        Some(used)
    }
}

impl Host {
    fn answer_key(
        &mut self,
        strength: Strength,
        client_key: &[u8],
        key: &PublicKey,
    ) -> (Vec<u8>, KeysExchanged) {
        let server_key = key_message(&*self.rsa_aes.key.0);
        let server_random = self.random.number(strength);
        let message = rsa_aes::random_message(key, &mut self.random, &server_random);
        let keys = KeysExchanged {
            server_random,
            client_hash: strength.hash(client_key, &server_key),
            server_hash: strength.hash(&server_key, client_key),
        };
        (message, keys)
    }

    fn decrypt(&mut self, strength: Strength, encrypted: &[u8]) -> Zeroizing<Vec<u8>> {
        let made_up = self.random.number(strength);
        let RsaKey(key) = &self.rsa_aes.key;
        match key.pkcs1v15_decrypt_with_rng(&mut self.random, encrypted) {
            Ok(random) if random.len() == made_up.len() => Zeroizing::new(random),
            _ => made_up,
        }
    }
}

fn read_client_key(received: &[u8]) -> Result<Option<(&[u8], PublicKey)>, HandshakeError> {
    rsa_aes::read_key_message(received).map_err(|unusable| match unusable {
        UnusableKey::Size { bits } => HandshakeError::UnsupportedClientKeySize { bits },
        UnusableKey::Invalid => HandshakeError::InvalidClientKey,
    })
}

fn split_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&length, rest) = bytes.split_first()?;
    rest.split_at_checked(usize::from(length))
}

impl Random {
    fn number(self, strength: Strength) -> Zeroizing<Vec<u8>> {
        let mut number = Zeroizing::new(vec![0; strength.random_len()]);
        (self.0)(&mut number);
        number
    }

    fn array<const N: usize>(self) -> [u8; N] {
        let mut bytes = [0; N];
        (self.0)(&mut bytes);
        bytes
    }
}

impl TryRng for Random {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.array()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.array()))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
        (self.0)(bytes);
        Ok(())
    }
}

impl TryCryptoRng for Random {}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stage = match self.stage {
            Stage::ClientKey => "ClientKey",
            Stage::ClientRandom(_) => "ClientRandom",
            Stage::ClientHash { .. } => "ClientHash",
            Stage::Credentials => "Credentials",
        };
        f.debug_struct("Login")
            .field("security_type", &self.kind.security_type)
            .field("stage", &stage)
            .finish()
    }
}
