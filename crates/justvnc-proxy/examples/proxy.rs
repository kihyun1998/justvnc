//! A Proxy in front of one Target, for any number of Viewers.
//!
//! Usage: cargo run -p justvnc-proxy --features tls,rsa-aes --example proxy -- [LISTEN] [TARGET]
//! (defaults 127.0.0.1:15952 and 127.0.0.1:15900). `--features tokio` alone leaves out the
//! encrypted logins, of Viewers and to the Target.
//!
//! `JUSTVNC_TOKEN` is the password Viewers give. `JUSTVNC_LOGINS` and the variables that go with it
//! choose their logins: see `logins/mod.rs` beside justvnc-server's `pattern` example.
//! `JUSTVNC_TARGET_PASSWORD` is the Target's own password, and
//! `JUSTVNC_TARGET_USERNAME` the user name for a Target that asks for both.
//!
//! `JUSTVNC_TARGET_SHA256` is the fingerprint, in hex, of the certificate or the key the Target
//! must show; without it only a certificate the operating system trusts is accepted. The
//! fingerprint a Target shows is printed. `JUSTVNC_TARGET_REQUIRE_ENCRYPTION` set to anything
//! refuses a Target whose leg would not be encrypted.
//!
//! `JUSTVNC_BLOCK_CLIPBOARD` set to anything drops clipboard text both ways. `JUSTVNC_RECORD` set
//! to a directory records each session there, as `<time>-<port>.jvrec`; play one back with
//! justvnc-record's `replay` example. Each session's events are printed.

#[path = "../../justvnc-server/examples/logins/mod.rs"]
mod logins;

use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use justvnc_proxy::tokio::{Target, TargetIdentity, serve};
use justvnc_proxy::{
    ClientMessage, Credentials, Event, ProxyConfig, ServerInit, Tap, TargetMessage, Verdict,
};
use justvnc_record::{Direction, RecordingWriter};
use logins::Logins;
use tokio::net::{TcpListener, TcpStream};

/// Prints the session's events, drops clipboard text and records the session if asked to.
struct Log {
    peer: std::net::SocketAddr,
    block_clipboard: bool,
    record_in: Option<PathBuf>,
    recording: Option<(RecordingWriter<BufWriter<File>>, Instant)>,
}

impl Log {
    fn record(&mut self, direction: Direction, bytes: &[u8]) {
        if let Some((writer, started)) = &mut self.recording
            && let Err(e) = writer.write(direction, started.elapsed(), bytes)
        {
            println!("{} recording stopped: {e}", self.peer);
            self.recording = None;
        }
    }
}

impl Tap for Log {
    fn viewer_message(&mut self, message: &ClientMessage) -> Verdict<ClientMessage> {
        match message {
            ClientMessage::CutText(text) if self.block_clipboard => {
                println!("{} clipboard to the Target dropped: {text}", self.peer);
                Verdict::Drop
            }
            _ => Verdict::Forward,
        }
    }

    fn target_message(&mut self, message: &TargetMessage) -> Verdict<TargetMessage> {
        match message {
            TargetMessage::CutText(text) if self.block_clipboard => {
                println!("{} clipboard to the Viewer dropped: {text}", self.peer);
                Verdict::Drop
            }
            _ => Verdict::Forward,
        }
    }

    fn relay_started(&mut self, desktop: &ServerInit) {
        let Some(dir) = &self.record_in else {
            return;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let path = dir.join(format!("{}-{}.jvrec", now.as_secs(), self.peer.port()));
        match File::create(&path).and_then(|f| RecordingWriter::new(BufWriter::new(f), desktop)) {
            Ok(writer) => {
                println!("{} recording to {}", self.peer, path.display());
                self.recording = Some((writer, Instant::now()));
            }
            Err(e) => println!("{} cannot record to {}: {e}", self.peer, path.display()),
        }
    }

    fn forwarded_to_viewer(&mut self, bytes: &[u8]) {
        self.record(Direction::ToViewer, bytes);
    }

    fn forwarded_to_target(&mut self, bytes: &[u8]) {
        self.record(Direction::ToTarget, bytes);
    }

    fn event(&mut self, event: &Event) {
        if let Event::Closed { .. } = event
            && let Some((writer, _)) = &mut self.recording
        {
            let _ = writer.flush();
        }
        match event {
            Event::Authenticate(_) => {}
            Event::TargetConnected { desktop, encrypted } => println!(
                "{} target connected: {}x{} {:?}, encrypted: {encrypted}",
                self.peer,
                desktop.width,
                desktop.height,
                desktop.name.to_string_lossy()
            ),
            event => println!("{} {event:?}", self.peer),
        }
    }
}

/// Accepts a Target that shows the fingerprint `known`, or, where none is known, a certificate the
/// operating system trusts.
fn is_the_target(identity: &TargetIdentity, known: Option<&str>) -> bool {
    let shown: String = identity
        .sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trusted = match identity {
        TargetIdentity::Certificate(certificate) => match &certificate.system_trust {
            Ok(()) => true,
            Err(reason) => {
                println!("the system does not trust the Target's certificate: {reason}");
                false
            }
        },
        TargetIdentity::Key(_) => false,
    };
    let accepted = known.map_or(trusted, |known| known.eq_ignore_ascii_case(&shown));
    println!("the Target shows the fingerprint {shown}, accepted: {accepted}");
    accepted
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let listen = args.next().unwrap_or_else(|| "127.0.0.1:15952".into());
    let target = args.next().unwrap_or_else(|| "127.0.0.1:15900".into());
    let logins = Logins::from_env(std::env::var("JUSTVNC_TOKEN").ok())?;
    let target_username = std::env::var("JUSTVNC_TARGET_USERNAME").ok();
    let target_password = std::env::var("JUSTVNC_TARGET_PASSWORD").ok();
    let target_sha256 = std::env::var("JUSTVNC_TARGET_SHA256").ok();
    let require_encryption = std::env::var_os("JUSTVNC_TARGET_REQUIRE_ENCRYPTION").is_some();
    let block_clipboard = std::env::var_os("JUSTVNC_BLOCK_CLIPBOARD").is_some();
    let record_in = std::env::var_os("JUSTVNC_RECORD").map(PathBuf::from);
    let listener = TcpListener::bind(&listen).await?;
    println!(
        "listening on {listen}, offering {:?}, relaying to {target}",
        logins.security
    );
    loop {
        let (stream, peer) = listener.accept().await?;
        let (target, logins, record_in) = (target.clone(), logins.clone(), record_in.clone());
        let (target_username, target_password, target_sha256) = (
            target_username.clone(),
            target_password.clone(),
            target_sha256.clone(),
        );
        tokio::spawn(async move {
            println!("{peer} connected");
            let config = ProxyConfig {
                security: logins.security.clone(),
                rsa_aes: logins.rsa_aes.clone(),
                ..ProxyConfig::default()
            };
            let authenticate = |credentials: Credentials| {
                let allowed = logins.allow(&credentials);
                async move { allowed }
            };
            let connect = || async move {
                let stream = TcpStream::connect(&target)
                    .await
                    .map_err(|e| format!("Target unreachable: {e}"))?;
                println!("{peer} authenticated; connected to {target}");
                let host = target.rsplit_once(':').map_or(&*target, |(host, _)| host);
                let target = Target {
                    username: target_username,
                    password: target_password.as_deref().map(Into::into),
                    require_encryption,
                    ..Target::new(stream, host.trim_matches(['[', ']']))
                };
                Ok(target.judged_by(|identity| async move {
                    is_the_target(&identity, target_sha256.as_deref())
                }))
            };
            let tap = Log {
                peer,
                block_clipboard,
                record_in,
                recording: None,
            };
            #[cfg(feature = "tls")]
            let served = match logins.certificate.clone() {
                Some(certificate) => {
                    use justvnc_proxy::tokio::serve_tls;
                    serve_tls(stream, certificate, config, tap, authenticate, connect).await
                }
                None => serve(stream, config, tap, authenticate, connect).await,
            };
            #[cfg(not(feature = "tls"))]
            let served = serve(stream, config, tap, authenticate, connect).await;
            match served {
                Ok(ended) => println!("{peer} {ended:?}"),
                Err(e) => println!("{peer} ended: {e:?}"),
            }
        });
    }
}
