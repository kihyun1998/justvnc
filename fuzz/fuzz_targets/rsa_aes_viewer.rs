//! A host's RSA key and random numbers, and a Viewer that logs in to it with RSA-AES, for
//! `server_session` and `proxy_session`. No input finds its way through that login by itself.

use std::cell::RefCell;
use std::sync::LazyLock;

use justvnc_proto::server::SecurityType;
use justvnc_proto::{RsaAes, RsaKey};
use rsa::pkcs8::EncodePrivateKey;
use rsa::rand_core::Rng;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};

use crate::crypto::{self, FixedRng};

const VIEWER_RANDOM: [u8; 32] = [0xa5; 32];
const HOST_RANDOM: [u8; 32] = [0x5a; 32];

static PRIVATE_KEY: LazyLock<PrivateKey> =
    LazyLock::new(|| PrivateKey::new(&mut FixedRng::starting_with(&[]), 1024).unwrap());

static HOST_KEY: LazyLock<RsaKey> = LazyLock::new(|| {
    let der = PRIVATE_KEY.to_pkcs8_der().unwrap();
    RsaKey::from_der(der.as_bytes()).unwrap()
});

thread_local! {
    static RANDOM: RefCell<FixedRng> = RefCell::new(FixedRng::starting_with(&HOST_RANDOM));
}

/// The host's random source, the same in every run once [`host`] was called.
pub fn random(bytes: &mut [u8]) {
    RANDOM.with_borrow_mut(|rng| rng.fill_bytes(bytes));
}

pub fn host(asks_username: bool) -> RsaAes {
    RANDOM.set(FixedRng::starting_with(&HOST_RANDOM));
    RsaAes {
        key: HOST_KEY.clone(),
        asks_username,
    }
}

/// Every login that protects the credentials.
pub const ENCRYPTED_LOGINS: [SecurityType; 7] = [
    SecurityType::X509None,
    SecurityType::X509Vnc,
    SecurityType::X509Plain,
    SecurityType::RsaAes128,
    SecurityType::RsaAes256,
    SecurityType::RsaAes128LoginOnly,
    SecurityType::RsaAes256LoginOnly,
];

/// What one side of an RSA-AES login sends once it has the random numbers.
pub struct Messages {
    security_type: u8,
    key: Vec<u8>,
    sealed: u128,
}

impl Messages {
    pub fn new(security_type: u8, receiver_random: &[u8], sender_random: &[u8]) -> Self {
        Self {
            security_type,
            key: crypto::aes_key(security_type, receiver_random, sender_random),
            sealed: 0,
        }
    }

    /// `content` as it is sent: encrypted in the first two messages, a hash and then the question for
    /// the credentials or the credentials, and in the later ones where the security type encrypts the
    /// session.
    pub fn message(&mut self, content: &[u8]) -> Vec<u8> {
        if self.sealed < 2 || crypto::encrypts_session(self.security_type) {
            self.sealed += 1;
            crypto::seal(&self.key, self.sealed - 1, content)
        } else {
            content.to_vec()
        }
    }
}

/// The Viewer, once it has the host's key.
pub struct Viewer(Messages);

impl Viewer {
    /// Also returns the Viewer's key, random number and hash. `None` unless the Viewer has sent its
    /// version and an RSA-AES type and nothing after them, and the host has answered with its key.
    pub fn answering(sent: &[u8], received: &[u8]) -> Option<(Self, Vec<u8>)> {
        let &[.., security_type @ (5 | 129 | 6 | 130)] = sent.as_array::<13>()? else {
            return None;
        };
        let host_key = HOST_KEY.server_key().encoded;
        if !received.ends_with(&host_key) {
            return None;
        }
        let size = crypto::random_len(security_type);
        let (viewer_random, host_random) = (&VIEWER_RANDOM[..size], &HOST_RANDOM[..size]);
        let mut viewer = Self(Messages::new(security_type, host_random, viewer_random));
        // Any odd number of 2048 bits is taken for a modulus.
        let mut reply = 2048u32.to_be_bytes().to_vec();
        reply.extend([0xc1; 256]);
        reply.extend([0; 253]);
        reply.extend([1, 0, 1]);
        let hash = crypto::hash(security_type, &reply, &host_key);
        let public: &PublicKey = PRIVATE_KEY.as_public_key();
        let encrypted = public
            .pkcs1v15_encrypt_with_rng(&mut FixedRng::starting_with(&[]), viewer_random)
            .unwrap();
        reply.extend((public.size() as u16).to_be_bytes());
        reply.extend(encrypted);
        reply.extend(viewer.message(&hash));
        Some((viewer, reply))
    }

    pub fn message(&mut self, content: &[u8]) -> Vec<u8> {
        self.0.message(content)
    }
}

/// Whether a login of this security type encrypts the session. VeNCrypt is offered with X509
/// subtypes alone.
pub fn encrypts(security_type: u8) -> bool {
    security_type == 19 || crypto::encrypts_session(security_type)
}
