//! What either side of an RSA-AES login computes, apart from the library's own code. The tests of both
//! roles and of the Proxy use it, and so do the fuzz targets that log in with RSA-AES.

use std::convert::Infallible;

use aes::{Aes128, Aes256};
use eax::aead::{AeadInOut, KeyInit};
use eax::{Eax, Nonce};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::{BoxedUint, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// The length of the key message of a client, whose key has 2048 bits.
pub const CLIENT_KEY_LEN: usize = 4 + 2 * 256;

pub fn encrypts_session(security_type: u8) -> bool {
    matches!(security_type, 5 | 129)
}

fn uses_aes_256(security_type: u8) -> bool {
    matches!(security_type, 129 | 130)
}

/// The length of a random number, and of an AES key.
pub fn random_len(security_type: u8) -> usize {
    if uses_aes_256(security_type) { 32 } else { 16 }
}

pub fn hash(security_type: u8, first: &[u8], second: &[u8]) -> Vec<u8> {
    let both = [first, second].concat();
    if uses_aes_256(security_type) {
        Sha256::digest(both).to_vec()
    } else {
        Sha1::digest(both).to_vec()
    }
}

pub fn aes_key(security_type: u8, receiver_random: &[u8], sender_random: &[u8]) -> Vec<u8> {
    let mut key = hash(security_type, receiver_random, sender_random);
    key.truncate(random_len(security_type));
    key
}

/// One side's random number as it goes to the other, whose key message is `receiver_key`, of a key
/// of 2048 bits.
pub fn encrypt_random(receiver_key: &[u8], random: &[u8]) -> Vec<u8> {
    let (modulus, exponent) = receiver_key[4..].split_at(256);
    let public = PublicKey::new(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(exponent),
    )
    .unwrap();
    let encrypted = public
        .pkcs1v15_encrypt_with_rng(&mut FixedRng::starting_with(&[]), random)
        .unwrap();
    [&256u16.to_be_bytes()[..], &encrypted].concat()
}

/// `content` as the message that `index` others encrypted with `key` went before.
pub fn seal(key: &[u8], index: u128, content: &[u8]) -> Vec<u8> {
    let nonce = Nonce::from(index.to_le_bytes());
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    let mut content = content.to_vec();
    let buffer = content.as_mut_slice().into();
    let code = if key.len() == 32 {
        let eax = Eax::<Aes256>::new_from_slice(key).unwrap();
        eax.encrypt_inout_detached(&nonce, &length, buffer).unwrap()
    } else {
        let eax = Eax::<Aes128>::new_from_slice(key).unwrap();
        eax.encrypt_inout_detached(&nonce, &length, buffer).unwrap()
    };
    [&length[..], &content, &code].concat()
}

/// Gives `first` and then numbers that only look random, the same ones in every run.
pub struct FixedRng {
    first: Vec<u8>,
    state: u64,
}

impl FixedRng {
    pub fn starting_with(first: &[u8]) -> Self {
        Self {
            first: first.to_vec(),
            state: 25,
        }
    }

    /// SplitMix64.
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.next() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.next())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst {
            *byte = if self.first.is_empty() {
                self.next() as u8
            } else {
                self.first.remove(0)
            };
        }
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}
