//! MS-Logon II, III and IV (security types 113, 118 and 119), UltraVNC's logins with a Windows
//! account, the client's side. II: rfbproto, "MSLogonII Authentication".

use blake2::Blake2bMac;
use blake2::digest::typenum::{IsLessOrEqual, True, U24, U32, U64};
use blake2::digest::{FixedOutput, KeyInit, Update};
use chacha20poly1305::{AeadInOut, XChaCha20Poly1305};
use des::Des;
use des::cipher::BlockCipherEncrypt;
use des::cipher::array::{Array, ArraySize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use super::{ClientHandshake, State};
use crate::HandshakeError;

const USERNAME_LEN: usize = 256;
const PASSWORD_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Two,
    Three,
    Four,
}

const KINDS_BY_PREFERENCE: [Kind; 3] = [Kind::Four, Kind::Three, Kind::Two];

impl Kind {
    fn security_type(self) -> u8 {
        match self {
            Self::Two => 113,
            Self::Three => 118,
            Self::Four => 119,
        }
    }
}

pub(super) struct Settings {
    random: fn(&mut [u8]),
    allow_ii: bool,
}

type Fields = [Zeroizing<Vec<u8>>; 2];

impl ClientHandshake {
    /// Lets the handshake choose MS-Logon IV and III, UltraVNC's logins with a Windows account,
    /// where it has a user name and a password. `random` overwrites the bytes it is given with
    /// random ones. The client's private key comes from it, so it has to be fit for cryptography.
    ///
    /// With `allow_ii` the handshake may choose II as well, where the server offers no other login it
    /// can use. Anyone who can read the network traffic can work out the password from it.
    pub fn with_ms_logon(mut self, random: fn(&mut [u8]), allow_ii: bool) -> Self {
        self.ms_logon = Some(Settings { random, allow_ii });
        self
    }

    pub(super) fn choose_ms_logon(&self, offered: &[u8]) -> Result<Option<Kind>, HandshakeError> {
        let Some(settings) = &self.ms_logon else {
            return Ok(None);
        };
        match settings.strongest(offered) {
            Some(kind) if kind != Kind::Two && self.missing_credentials().is_none() => {
                self.fitting_credentials().map(|_| Some(kind))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn choose_last_ms_logon(
        &self,
        offered: &[u8],
    ) -> Result<Option<Kind>, HandshakeError> {
        let Some(settings) = &self.ms_logon else {
            return Ok(None);
        };
        match (settings.strongest(offered), self.missing_credentials()) {
            (Some(_), Some(missing)) => Err(missing),
            (Some(kind), None) => self.fitting_credentials().map(|_| Some(kind)),
            (None, _) if offered.contains(&Kind::Two.security_type()) => {
                Err(HandshakeError::MsLogonIINotAllowed)
            }
            (None, _) => Ok(None),
        }
    }

    fn missing_credentials(&self) -> Option<HandshakeError> {
        let (username, password) = (self.username.is_none(), self.password.is_none());
        (username || password).then_some(HandshakeError::CredentialsRequired { username, password })
    }

    fn fitting_credentials(&self) -> Result<(&[u8], &[u8]), HandshakeError> {
        let username = self.username.as_deref().unwrap_or_default().as_bytes();
        let password = self.password_bytes();
        let too_long = (
            username.len() >= USERNAME_LEN,
            password.len() >= PASSWORD_LEN,
        );
        match too_long {
            (false, false) => Ok((username, password)),
            (username, password) => Err(HandshakeError::CredentialsTooLong { username, password }),
        }
    }

    fn fields(&self, fill: fn(&mut [u8])) -> Result<Fields, HandshakeError> {
        let (username, password) = self.fitting_credentials()?;
        Ok([
            field(username, USERNAME_LEN, fill),
            field(password, PASSWORD_LEN, fill),
        ])
    }

    pub(super) fn start_ms_logon(&mut self, kind: Kind) {
        self.transmit.push(kind.security_type());
        self.state = State::MsLogon(kind);
    }

    pub(super) fn read_ms_logon(&mut self) -> Result<Option<usize>, HandshakeError> {
        let (State::MsLogon(kind), Some(settings)) = (&self.state, &self.ms_logon) else {
            return Ok(None);
        };
        let (kind, random) = (*kind, settings.random);
        let used = match kind {
            Kind::Two => {
                let Some(values) = self.received.first_chunk::<24>() else {
                    return Ok(None);
                };
                let fields = self.fields(random)?;
                answer_ii(values, fields, random, &mut self.transmit)?;
                values.len()
            }
            Kind::Three | Kind::Four => {
                let Some(key) = self.received.first_chunk::<32>() else {
                    return Ok(None);
                };
                let fill = if kind == Kind::Four {
                    |_: &mut [u8]| {}
                } else {
                    random
                };
                let fields = self.fields(fill)?;
                answer_x25519(kind, *key, fields, random, &mut self.transmit)?;
                key.len()
            }
        };
        self.state = State::SecurityResult;
        Ok(Some(used))
    }
}

impl Settings {
    fn strongest(&self, offered: &[u8]) -> Option<Kind> {
        KINDS_BY_PREFERENCE.into_iter().find(|&kind| {
            offered.contains(&kind.security_type()) && (kind != Kind::Two || self.allow_ii)
        })
    }
}

fn answer_ii(
    values: &[u8; 24],
    fields: Fields,
    random: fn(&mut [u8]),
    transmit: &mut Vec<u8>,
) -> Result<(), HandshakeError> {
    let number = |at: usize| {
        u64::from_be_bytes(*values[at..].first_chunk().expect("24 bytes hold 3 numbers"))
    };
    let (generator, modulus, server_public) = (number(0), number(8), number(16));
    if modulus == 0 {
        return Err(HandshakeError::InvalidMsLogonKey);
    }
    let mut private = Zeroizing::new([0; 8]);
    random(&mut *private);
    let private = Zeroizing::new(u64::from_be_bytes(*private));
    let public = power(generator, *private, modulus);
    let secret = Zeroizing::new(power(server_public, *private, modulus).to_be_bytes());
    transmit.extend(public.to_be_bytes());
    send_in_des(&secret, fields, transmit);
    Ok(())
}

fn answer_x25519(
    kind: Kind,
    server_key: [u8; 32],
    fields: Fields,
    random: fn(&mut [u8]),
    transmit: &mut Vec<u8>,
) -> Result<(), HandshakeError> {
    let mut private = Zeroizing::new([0; 32]);
    random(&mut *private);
    let private = StaticSecret::from(*private);
    let secret = private.diffie_hellman(&PublicKey::from(server_key));
    if !secret.was_contributory() {
        return Err(HandshakeError::InvalidMsLogonKey);
    }
    transmit.extend(PublicKey::from(&private).as_bytes());
    if kind == Kind::Four {
        send_in_xchacha20(&secret, fields, transmit);
    } else {
        let mut hash = Zeroizing::new([0; 32]);
        FixedOutput::finalize_into(
            Sha256::new_with_prefix(secret.as_bytes()),
            (&mut *hash).into(),
        );
        let key = hash.first_chunk().expect("SHA-256 gives 32 bytes");
        send_in_des(key, fields, transmit);
    }
    Ok(())
}

fn send_in_des(secret: &[u8; 8], fields: Fields, transmit: &mut Vec<u8>) {
    for mut field in fields {
        encrypt_des_cbc(secret, &mut field);
        transmit.extend_from_slice(&field);
    }
}

fn send_in_xchacha20(secret: &SharedSecret, fields: Fields, transmit: &mut Vec<u8>) {
    let mut key = Zeroizing::new([0; 32]);
    derive::<U32>(secret, b"uvnc-mslogon4-key", (&mut *key).into());
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let texts = [&b"uvnc-mslogon4-user"[..], b"uvnc-mslogon4-passwd"];
    for (mut field, text) in fields.into_iter().zip(texts) {
        let mut nonce = Array::default();
        derive::<U24>(secret, text, &mut nonce);
        let tag = cipher
            .encrypt_inout_detached(&nonce, &[], field.as_mut_slice().into())
            .expect("XChaCha20-Poly1305 takes far more than one field");
        transmit.extend_from_slice(&field);
        transmit.extend_from_slice(&tag);
    }
}

fn field(text: &[u8], len: usize, fill: fn(&mut [u8])) -> Zeroizing<Vec<u8>> {
    let mut field = Zeroizing::new(vec![0; len]);
    let (start, rest) = field.split_at_mut(text.len() + 1);
    start[..text.len()].copy_from_slice(text);
    fill(rest);
    field
}

fn power(base: u64, exponent: u64, modulus: u64) -> u64 {
    let (base, modulus) = (u128::from(base), u128::from(modulus));
    let result = (0..u64::BITS).rev().fold(1 % modulus, |result, bit| {
        let square = result * result % modulus;
        if exponent >> bit & 1 == 1 {
            square * base % modulus
        } else {
            square
        }
    });
    u64::try_from(result).expect("a remainder is smaller than its modulus")
}

/// DES in CBC mode as UltraVNC does it: the bits of each byte of the key reversed, as in VNC
/// authentication, and the key as it is for the initialisation vector.
fn encrypt_des_cbc(secret: &[u8; 8], field: &mut [u8]) {
    let key = Zeroizing::new(secret.map(u8::reverse_bits));
    let des = Des::new((&*key).into());
    let mut previous = *secret;
    let (blocks, _) = field.as_chunks_mut::<8>();
    for block in blocks {
        for (byte, before) in block.iter_mut().zip(previous) {
            *byte ^= before;
        }
        des.encrypt_block(block.into());
        previous = *block;
    }
}

fn derive<Size>(secret: &SharedSecret, text: &[u8], out: &mut Array<u8, Size>)
where
    Size: ArraySize + IsLessOrEqual<U64, Output = True>,
{
    Blake2bMac::<Size>::new_from_slice(secret.as_bytes())
        .expect("BLAKE2b takes a key of 32 bytes")
        .chain(text)
        .finalize_into(out);
}
