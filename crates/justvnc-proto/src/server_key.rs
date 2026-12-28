/// The RSA key a server proves itself with in an RSA-AES login (feature `rsa-aes`). Nothing vouches
/// for it: only the user, or a program that kept it from an earlier connection, can say that it is
/// the right server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKey {
    /// The key as the server sent it: its size in bits as a U32, its modulus and its public
    /// exponent, each as long as that size, all big-endian.
    pub encoded: Vec<u8>,
    /// The fingerprint TigerVNC's viewer shows for the same key, such as
    /// `d3-0a-41-77-9c-e2-5b-08`, for a person to compare: the first 8 bytes of the SHA-1 of
    /// `encoded`. Too short to recognise a server by: keep `sha256` for that.
    pub fingerprint: String,
    /// Its SHA-256 fingerprint, to keep and compare the next time: the digest of `encoded`.
    pub sha256: [u8; 32],
}
