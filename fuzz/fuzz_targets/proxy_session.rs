//! Runs a Proxy session on arbitrary bytes from both legs, interleaved.
//!
//! Input: two flags bytes, then chunks. Each chunk is a header byte (bit 7: from the Target,
//! otherwise from the Viewer; bits 0 to 6: its length) and that many bytes. The first flags: bit 0,
//! VNC authentication instead of None on the viewer leg; bit 1, the Viewer accepted; bit 2, the
//! Target given a password; bit 3, the host refuses the Target instead of connecting; bit 4, a Tap
//! that drops every third Viewer message, replaces SetEncodings, swaps the Target's Bell and
//! clipboard text, and ends the session at the 200th update piece; bit 5, the encrypted logins
//! offered on the viewer leg, before the one of bit 0; bit 6, once the Proxy has sent its RSA key,
//! the target plays the RSA-AES Viewer, and each later chunk from the Viewer is the content of one of
//! its messages.
//!
//! The second flags say how the host logs in to the Target: bit 0, it can judge the Target, so TLS
//! and RSA-AES may be chosen; bit 1, it accepts the certificate or the key; bit 2, encryption is
//! required; bit 3, a user name is set; bit 4, once a key is accepted, the target plays the RSA-AES
//! server: it sends a random number and the right hash, and each later chunk from the Target is the
//! content of one of its messages, the first encrypted, and the others where the security type
//! encrypts the session.
#![no_main]

#[path = "../../crates/justvnc-client/tests/common/rsa_aes/crypto.rs"]
mod crypto;
mod rsa_aes_viewer;

use std::sync::LazyLock;

use crypto::{CLIENT_KEY_LEN, FixedRng};
use justvnc_proto::server::SecurityType;
use justvnc_proto::{Password, ProtocolVersion};
use justvnc_proxy::{
    ClientKey, ClientMessage, CutText, Error, Event, Framed, ProxyConfig, ProxySession, Tap,
    TargetFailure, TargetLogin, TargetMessage, UpdateVerdict, Verdict,
};
use libfuzzer_sys::fuzz_target;
use rsa_aes_viewer::{Messages, Viewer};

/// A Tap whose verdicts change from message to message.
struct Meddler {
    on: bool,
    count: usize,
}

impl Tap for Meddler {
    fn viewer_message(&mut self, message: &ClientMessage) -> Verdict<ClientMessage> {
        self.count += 1;
        match message {
            _ if !self.on => Verdict::Forward,
            ClientMessage::SetEncodings(_) => {
                Verdict::Replace(ClientMessage::SetEncodings(vec![7, 5, -224, 16, 0, -239]))
            }
            _ if self.count.is_multiple_of(3) => Verdict::Drop,
            _ => Verdict::Forward,
        }
    }

    fn target_message(&mut self, message: &TargetMessage) -> Verdict<TargetMessage> {
        match message {
            _ if !self.on => Verdict::Forward,
            TargetMessage::Bell => Verdict::Replace(TargetMessage::CutText(CutText::from_latin1(
                b"bell".to_vec(),
            ))),
            TargetMessage::CutText(_) => Verdict::Replace(TargetMessage::Bell),
        }
    }

    fn target_update(&mut self, _: &Framed) -> UpdateVerdict {
        self.count += 1;
        if self.on && self.count == 200 {
            UpdateVerdict::End("enough".into())
        } else {
            UpdateVerdict::Forward
        }
    }
}

const ENCRYPTED_LOGINS: u8 = 32;
const PLAYS_VIEWER: u8 = 64;

const JUDGES: u8 = 1;
const ACCEPTS: u8 = 2;
const REQUIRES_ENCRYPTION: u8 = 4;
const USERNAME: u8 = 8;
const PLAYS_SERVER: u8 = 16;

const CLIENT_RANDOM: [u8; 32] = [0xa5; 32];
const SERVER_RANDOM: [u8; 32] = [0x5a; 32];

static CLIENT_KEY: LazyLock<ClientKey> =
    LazyLock::new(|| ClientKey::generate(&mut FixedRng::starting_with(&[])));

/// The RSA-AES server, once it has the client's key, and its random number and hash. `sent` starts with
/// the client's key message.
fn play_server(security_type: u8, server_key: &[u8], sent: &[u8]) -> (Messages, Vec<u8>) {
    let client_key = &sent[..CLIENT_KEY_LEN];
    let size = crypto::random_len(security_type);
    let (client_random, server_random) = (&CLIENT_RANDOM[..size], &SERVER_RANDOM[..size]);
    let mut server = Messages::new(security_type, client_random, server_random);
    let mut reply = crypto::encrypt_random(client_key, server_random);
    reply.extend(server.message(&crypto::hash(security_type, server_key, client_key)));
    (server, reply)
}

fn everything_for_the_target(proxy: &mut ProxySession<Meddler>) -> Vec<u8> {
    std::iter::from_fn(|| proxy.poll_target())
        .flatten()
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, login], mut chunks)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut security = Vec::new();
    if flags & ENCRYPTED_LOGINS != 0 {
        security.extend(rsa_aes_viewer::ENCRYPTED_LOGINS);
    }
    security.push(if flags & 1 != 0 {
        SecurityType::VncAuth
    } else {
        SecurityType::None
    });
    let mut proxy = ProxySession::with_challenge_and_random(
        ProxyConfig {
            version: ProtocolVersion::V3_8,
            security,
            rsa_aes: Some(rsa_aes_viewer::host(true)),
            ..ProxyConfig::default()
        },
        [0x22; 16],
        rsa_aes_viewer::random,
    )
    .with_tap(Meddler {
        on: flags & 16 != 0,
        count: 0,
    });
    let mut to_target = Vec::new();
    let mut server: Option<Messages> = None;
    let mut viewer: Option<Viewer> = None;
    let (mut from_viewer, mut to_viewer) = (Vec::new(), Vec::new());
    while let Some((&header, rest)) = chunks.split_first() {
        let len = usize::from(header & 0x7f).min(rest.len());
        let (bytes, after) = rest.split_at(len);
        chunks = after;
        let mut result = if header & 0x80 != 0 {
            match &mut server {
                Some(server) => proxy.receive_target(&server.message(bytes)),
                None => proxy.receive_target(bytes),
            }
        } else {
            if from_viewer.len() < 13 {
                from_viewer.extend(bytes);
            }
            match &mut viewer {
                Some(viewer) => proxy.receive_viewer(&viewer.message(bytes)),
                None => proxy.receive_viewer(bytes),
            }
        };
        while let Some(event) = proxy.poll_event() {
            to_target.extend(everything_for_the_target(&mut proxy));
            match event {
                Event::StartViewerTls => {
                    while proxy.poll_viewer().is_some() {}
                    result = result.and(proxy.viewer_tls_started());
                }
                Event::Authenticate(_) if flags & 2 != 0 => proxy.accept(),
                Event::Authenticate(_) => proxy.reject("no"),
                Event::TargetNeeded if flags & 8 != 0 => proxy.refuse("unreachable"),
                Event::TargetNeeded => {
                    proxy.connect_target(TargetLogin {
                        username: (login & USERNAME != 0).then(|| "justvnc".into()),
                        password: (flags & 4 != 0).then(|| Password::new("justvnc-secret")),
                        require_encryption: login & REQUIRES_ENCRYPTION != 0,
                        tls: login & JUDGES != 0,
                        server_keys: login & JUDGES != 0,
                    });
                }
                Event::StartTargetTls | Event::TargetKey(_) if login & ACCEPTS == 0 => {
                    assert!(login & JUDGES != 0, "asked a host that cannot judge");
                    proxy.fail_target(TargetFailure::KeyRefused);
                    proxy.target_tls_started();
                    result = Err(Error::TargetLogin(TargetFailure::KeyRefused));
                }
                Event::StartTargetTls => proxy.target_tls_started(),
                Event::TargetKey(key) => {
                    proxy.accept_target_key(
                        CLIENT_KEY.clone(),
                        &mut FixedRng::starting_with(&CLIENT_RANDOM),
                    );
                    let sent = everything_for_the_target(&mut proxy);
                    if login & PLAYS_SERVER != 0 {
                        let security_type = *to_target.last().unwrap();
                        let (playing, reply) = play_server(security_type, &key.encoded, &sent);
                        server = Some(playing);
                        result = proxy.receive_target(&reply);
                    }
                }
                Event::TargetConnected { encrypted, .. } => {
                    assert!(
                        encrypted || login & REQUIRES_ENCRYPTION == 0,
                        "logged in unencrypted"
                    );
                    assert!(
                        !encrypted || login & JUDGES != 0 && login & ACCEPTS != 0,
                        "logged in to a Target nobody accepted"
                    );
                }
                Event::ViewerAuthenticated { encrypted } => {
                    let chosen = from_viewer.get(12).copied().unwrap_or_default();
                    let expected = !from_viewer.starts_with(b"RFB 003.003\n")
                        && rsa_aes_viewer::encrypts(chosen);
                    assert_eq!(encrypted, expected);
                }
                Event::Closed { .. } => {}
            }
        }
        to_viewer.extend(std::iter::from_fn(|| proxy.poll_viewer()).flatten());
        if flags & PLAYS_VIEWER != 0
            && viewer.is_none()
            && result.is_ok()
            && let Some((playing, reply)) = Viewer::answering(&from_viewer, &to_viewer)
        {
            viewer = Some(playing);
            assert_eq!(
                proxy.receive_viewer(&reply),
                Ok(()),
                "refused what a Viewer sends"
            );
        }
        let sent = everything_for_the_target(&mut proxy);
        if matches!(result, Err(Error::TargetLogin(_))) {
            assert_eq!(sent, [], "sent to a Target that was refused");
        }
        to_target.extend(sent);
        if let Err(e) = result {
            assert_eq!(
                proxy.receive_viewer(&[]),
                Err(e.clone()),
                "the error did not stick"
            );
            assert_eq!(proxy.receive_target(&[]), Err(e), "the error did not stick");
            break;
        }
    }
});
