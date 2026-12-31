//! What another implementation encrypts, for both sides of a login with [`CLIENT_RANDOM`] and
//! [`SERVER_RANDOM`].

/// The random numbers `interop/rsa_aes_answers.py` uses. The 128-bit types take the first half.
pub const CLIENT_RANDOM: [u8; 32] = counting_from(0x01);
pub const SERVER_RANDOM: [u8; 32] = counting_from(0xa0);

const fn counting_from(first: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    let mut i = 0;
    while i < bytes.len() {
        bytes[i] = first + i as u8;
        i += 1;
    }
    bytes
}

/// Messages of a login with the password `justvnc-secret`, encrypted by pycryptodome
/// (`interop/rsa_aes_answers.py`).
pub struct Answers {
    pub asks_password: &'static str,
    pub security_result: &'static str,
    pub server_init: &'static str,
    pub credentials: &'static str,
    pub client_init: &'static str,
}

pub const AES_128: Answers = Answers {
    asks_password: "00013e7df2151970582d137376d5d16c47e167",
    security_result: "0004e5f00a8dcf538dafa15b3056dfe621fe69f3d0b0",
    server_init: concat!(
        "002448a6fce5f362fc1d06494f9f8548aca32f5fe59ca4ceb0cdd8883f9fcb8a99859d48",
        "7028e13dcc735860502231d847d76756fe4c"
    ),
    credentials: "0010c53b77381b99e30c283dcda4d9f0b9f314133652c00acf0cf9f274643b1a4c2e",
    client_init: "00015dc2407d5c639e142e347a8e418a99c9f5",
};

pub const AES_256: Answers = Answers {
    asks_password: "0001f478eb609c688f91c7efd9a7d329080742",
    security_result: "0004abaeedda54bd2030149b156c89572479139d97ac",
    server_init: concat!(
        "00244ea130fff71758dda9e4521b42e36d28b94feb0ba8cbbd6093a5fa95c3f574c39993",
        "b9bde72cf59517fb54ea9b0b921ee35152e4"
    ),
    credentials: "00106cfd9d068cd7cd694785570b27fd2d97378f4c97368dd1222622dfced9d5c458",
    client_init: "00016d240e90f414029c28cbb16af429b2b73e",
};
