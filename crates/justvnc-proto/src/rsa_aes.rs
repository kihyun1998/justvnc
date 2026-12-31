//! What both sides of an RSA-AES login (security types 5, 6, 129 and 130) compute: rfbproto,
//! "RSA-AES Security Type".

use rsa::rand_core::CryptoRng;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ServerKey;
use crate::channel::{AlteredMessage, Cipher};

pub(crate) const ASKS_USERNAME_AND_PASSWORD: u8 = 1;
pub(crate) const ASKS_PASSWORD: u8 = 2;

const KEY_BITS: std::ops::RangeInclusive<u32> = 1024..=8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strength {
    Aes128,
    Aes256,
}

impl Strength {
    pub(crate) fn random_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    pub(crate) fn hash(self, first: &[u8], second: &[u8]) -> Vec<u8> {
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

    pub(crate) fn cipher(self, receiver_random: &[u8], sender_random: &[u8]) -> Cipher {
        let hash = Zeroizing::new(self.hash(receiver_random, sender_random));
        match self {
            Self::Aes128 => Cipher::aes128(hash.first_chunk().expect("SHA-1 gives 20 bytes")),
            Self::Aes256 => Cipher::aes256(hash.first_chunk().expect("SHA-256 gives 32 bytes")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Kind {
    pub(crate) security_type: u8,
    pub(crate) strength: Strength,
    pub(crate) encrypts_session: bool,
}

pub(crate) const KINDS_BY_PREFERENCE: [Kind; 4] = [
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

pub(crate) enum UnusableKey {
    Size { bits: u32 },
    Invalid,
}

pub(crate) fn key_message(key: &impl PublicKeyParts) -> Vec<u8> {
    let size = key.size();
    let bits = u32::try_from(8 * size).expect("a key has at most 8192 bits");
    let mut message = bits.to_be_bytes().to_vec();
    for number in [key.n_bytes(), key.e_bytes()] {
        message.resize(message.len() + size - number.len(), 0);
        message.extend_from_slice(&number);
    }
    message
}

pub(crate) fn read_key_message(received: &[u8]) -> Result<Option<(&[u8], PublicKey)>, UnusableKey> {
    let Some(bits) = received.first_chunk::<4>() else {
        return Ok(None);
    };
    let bits = u32::from_be_bytes(*bits);
    if !KEY_BITS.contains(&bits) {
        return Err(UnusableKey::Size { bits });
    }
    let size = bits.div_ceil(8) as usize;
    let Some(message) = received.get(..4 + 2 * size) else {
        return Ok(None);
    };
    let (modulus, exponent) = message[4..].split_at(size);
    let zeros = exponent.iter().take_while(|&&byte| byte == 0).count();
    let key = PublicKey::new(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(&exponent[zeros..]),
    )
    .map_err(|_| UnusableKey::Invalid)?;
    if key.size() != size {
        return Err(UnusableKey::Invalid);
    }
    Ok(Some((message, key)))
}

pub(crate) fn server_key(message: &[u8]) -> ServerKey {
    let fingerprint: Vec<String> = Sha1::digest(message)[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    ServerKey {
        encoded: message.to_vec(),
        fingerprint: fingerprint.join("-"),
        sha256: Sha256::digest(message).into(),
    }
}

pub(crate) fn random_message(
    key: &PublicKey,
    rng: &mut (impl CryptoRng + ?Sized),
    random: &[u8],
) -> Vec<u8> {
    let encrypted = key
        .pkcs1v15_encrypt_with_rng(rng, random)
        .expect("a key of 1024 bits or more takes 32 bytes");
    let length = u16::try_from(encrypted.len()).expect("a key has at most 8192 bits");
    [&length.to_be_bytes()[..], &encrypted].concat()
}

pub(crate) fn read_random_message(
    received: &[u8],
    size: usize,
) -> Result<Option<(&[u8], usize)>, AlteredMessage> {
    let Some(length) = received.first_chunk::<2>() else {
        return Ok(None);
    };
    if usize::from(u16::from_be_bytes(*length)) != size {
        return Err(AlteredMessage);
    }
    let end = 2 + size;
    Ok(received.get(2..end).map(|encrypted| (encrypted, end)))
}
