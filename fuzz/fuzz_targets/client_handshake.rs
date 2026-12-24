//! Runs the client side of the handshake on arbitrary server bytes.
//!
//! Input: a flags byte, a chunk size (0: all at once), then the server's bytes. Flags: bit 0, a
//! password is set; bit 1, a user name is set; bit 2, the host can do TLS; bit 3, encryption is
//! required. With bit 2, a length comes before the server's bytes: how many of them arrive before
//! the host starts TLS, where the handshake asks for it.
#![no_main]

use justvnc_proto::client::ClientHandshake;
use justvnc_proto::{HandshakeError, Limits, Password, ServerInit};
use libfuzzer_sys::fuzz_target;

/// Where the handshake ended up: what it returned, what it sent and what it left over.
type Outcome = (Result<Option<ServerInit>, HandshakeError>, Vec<u8>, Vec<u8>);

const PASSWORD: u8 = 1;
const USERNAME: u8 = 2;
const TLS: u8 = 4;
const ENCRYPTION_REQUIRED: u8 = 8;

/// Feeds `before_tls` and then `rest`, each in chunks of `size`.
fn run(flags: u8, before_tls: &[u8], rest: &[u8], size: usize) -> Outcome {
    let password = (flags & PASSWORD != 0).then(|| Password::new("justvnc-secret"));
    let mut handshake = ClientHandshake::new(false, password, Limits::default());
    if flags & USERNAME != 0 {
        handshake = handshake.with_username("justvnc");
    }
    if flags & TLS != 0 {
        handshake = handshake.with_tls();
    }
    if flags & ENCRYPTION_REQUIRED != 0 {
        handshake = handshake.requiring_encryption();
    }
    let mut transmit = Vec::new();
    let mut result = Ok(None);
    for part in [before_tls, rest] {
        for chunk in part.chunks(size) {
            result = handshake.receive(chunk);
            transmit.extend(handshake.take_transmit());
            if !matches!(result, Ok(None)) {
                break;
            }
        }
        if !matches!(result, Ok(None)) {
            break;
        }
        handshake.tls_started();
        transmit.extend(handshake.take_transmit());
    }
    if flags & ENCRYPTION_REQUIRED != 0 && matches!(result, Ok(Some(_))) {
        assert!(handshake.is_encrypted(), "logged in unencrypted");
    }
    (result, transmit, handshake.take_remaining())
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, chunk], server)) = data.split_first_chunk::<2>() else {
        return;
    };
    let (before_tls, rest) = match server.split_first() {
        Some((&length, server)) if flags & TLS != 0 => {
            server.split_at(usize::from(length).min(server.len()))
        }
        _ => (server, &[][..]),
    };
    let at_once = run(flags, before_tls, rest, usize::MAX);
    if chunk != 0 {
        let (result, transmit, remaining) = run(flags, before_tls, rest, usize::from(chunk));
        assert_eq!(
            (result, transmit),
            (at_once.0, at_once.1),
            "the handshake depends on how its bytes arrive"
        );
        // Chunks after the one that completed ServerInit were never fed.
        assert!(at_once.2.starts_with(&remaining));
    }
});
