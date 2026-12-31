//! justvnc's client role through the Proxy to a real TigerVNC. Run like the client role's
//! interop tests (`docs/development.md`).
#![cfg(feature = "tokio")]

#[path = "../../justvnc-client/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::tigervnc::server_at;

use justvnc_client::{ClientConfig, Event, Framebuffer, Rect};
use justvnc_proxy::tokio::{Target, serve};
use justvnc_proxy::{Credentials, ForwardAll, Password, ProxyConfig, SecurityType, Tap};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// Starts a Proxy for one Viewer in front of `target`. The Viewer authenticates with "token123".
/// Returns the Proxy's address.
async fn proxy_to<T, P>(target: Target<T>, tap: P) -> std::net::SocketAddr
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    P: Tap + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = ProxyConfig {
            security: vec![SecurityType::VncAuth],
            ..ProxyConfig::default()
        };
        let authenticate =
            |credentials: Credentials| async move { credentials.matches_password(b"token123") };
        let _ = serve(stream, config, tap, authenticate, || async { Ok(target) }).await;
    });
    address
}

async fn target_at(variable: &str) -> Target<TcpStream> {
    Target::new(server_at(variable).await, "127.0.0.1")
}

async fn viewer(proxy: std::net::SocketAddr) -> justvnc_client::tokio::Connection<TcpStream> {
    let stream = TcpStream::connect(proxy).await.unwrap();
    let config = ClientConfig {
        password: Some(Password::new("token123")),
        ..ClientConfig::default()
    };
    justvnc_client::tokio::connect(stream, config)
        .await
        .unwrap()
}

/// Xvnc's `-retro` root window: a 4-pixel diagonal stipple, white where this holds.
fn retro_is_white(x: usize, y: usize) -> bool {
    x % 4 == [3, 1, 2, 0][y % 4]
}

/// Views the whole screen through the Proxy at `proxy` and checks it against the stipple.
async fn assert_shows_the_stipple(proxy: std::net::SocketAddr) {
    let frame = tokio::time::timeout(Duration::from_secs(20), async {
        let mut connection = viewer(proxy).await;
        let desktop = connection.desktop().clone();
        let area = Rect {
            x: 0,
            y: 0,
            width: desktop.width,
            height: desktop.height,
        };
        connection.request_update(false, area).await.unwrap();
        let mut framebuffer =
            Framebuffer::new(desktop.width, desktop.height, connection.pixel_format());
        loop {
            let event = connection.next_event().await.unwrap();
            framebuffer.apply(&event);
            if event == Event::UpdateComplete {
                return framebuffer;
            }
        }
    })
    .await
    .expect("no complete update in time");

    // Rows 0..300 lie above the centred cursor; every pixel there follows the stipple.
    let width = usize::from(frame.width());
    for y in 0..300 {
        for x in 0..width {
            let pixel = &frame.pixels()[(y * width + x) * 4..][..4];
            let white = pixel[..3] == [0xff, 0xff, 0xff];
            assert_eq!(white, retro_is_white(x, y), "pixel ({x}, {y}) = {pixel:?}");
        }
    }
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn captures_a_frame_from_tigervnc_through_the_proxy() {
    let proxy = proxy_to(target_at("JUSTVNC_TIGERVNC_ADDR").await, ForwardAll).await;

    assert_shows_the_stipple(proxy).await;
}

#[tokio::test]
#[ignore = "needs TigerVNC with a password; set JUSTVNC_TIGERVNC_AUTH_ADDR"]
async fn logs_in_to_tigervnc_with_its_own_password_for_a_viewer_with_a_token() {
    let target = Target {
        password: Some("justvnc-secret".into()),
        ..target_at("JUSTVNC_TIGERVNC_AUTH_ADDR").await
    };
    let proxy = proxy_to(target, ForwardAll).await;

    let connection = tokio::time::timeout(Duration::from_secs(20), viewer(proxy))
        .await
        .expect("no handshake in time");

    assert!(connection.desktop().width > 0);
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn relays_clipboard_text_to_tigervnc() {
    let proxy = proxy_to(target_at("JUSTVNC_TIGERVNC_ADDR").await, ForwardAll).await;
    let mut connection = viewer(proxy).await;

    connection.send_cut_text("through the proxy").await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let exec = env("JUSTVNC_TIGERVNC_EXEC");
    let mut words = exec.split_whitespace();
    let output = std::process::Command::new(words.next().unwrap())
        .args(words)
        .args(["sh", "-c", "DISPLAY=:0 xsel -o -b"])
        .output()
        .unwrap();
    assert_eq!(output.stdout, b"through the proxy");
}

/// Encrypted logins to the Target, with the two containers the client role's own tests of them use.
#[cfg(any(feature = "tls", feature = "rsa-aes"))]
mod encrypted {
    use std::sync::{Arc, Mutex};

    use justvnc_proxy::Event;
    use justvnc_proxy::tokio::TargetIdentity;

    use super::common::tigervnc::ObservedStream;
    use super::*;

    /// A Tap that keeps whether the Target leg is encrypted.
    #[derive(Clone, Default)]
    struct Encrypted(Arc<Mutex<Option<bool>>>);

    impl Tap for Encrypted {
        fn event(&mut self, event: &Event) {
            if let Event::TargetConnected { encrypted, .. } = event {
                *self.0.lock().unwrap() = Some(*encrypted);
            }
        }
    }

    struct Seen {
        encrypted: bool,
        /// What the Proxy sent to the Target.
        sent: Vec<u8>,
        /// What the Target showed.
        identity: TargetIdentity,
    }

    /// Views the screen of `target`, whose identity is accepted.
    async fn view<T>(target: Target<T>) -> Seen
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let stream = ObservedStream::new(target.stream);
        let sent = stream.sent.clone();
        let shown = Arc::new(Mutex::new(None));
        let judged = shown.clone();
        let target = Target {
            stream,
            server_name: target.server_name,
            username: target.username,
            password: target.password,
            require_encryption: target.require_encryption,
            judge: None,
        }
        .judged_by(move |identity| async move {
            *judged.lock().unwrap() = Some(identity);
            true
        });
        let tap = Encrypted::default();
        let proxy = proxy_to(target, tap.clone()).await;

        assert_shows_the_stipple(proxy).await;

        let encrypted = tap.0.lock().unwrap().expect("no Target connected");
        let sent = sent.lock().unwrap().clone();
        let identity = shown.lock().unwrap().take().expect("not asked");
        Seen {
            encrypted,
            sent,
            identity,
        }
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    #[ignore = "needs TigerVNC with TLS_USER and XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_TLS_ADDR"]
    async fn captures_a_frame_over_each_certificate_subtype() {
        let (user, password) = (Some("justvnc"), Some("justvnc-secret"));
        for (username, password, subtype) in [
            (None, None, 260u32),
            (None, password, 261),
            (user, password, 262),
        ] {
            let seen = view(Target {
                username: username.map(Into::into),
                password: password.map(Into::into),
                require_encryption: true,
                ..target_at("JUSTVNC_TIGERVNC_TLS_ADDR").await
            })
            .await;

            assert!(seen.encrypted, "{subtype}");
            // The version, security type 19 and VeNCrypt's version 0.2 come before the subtype.
            assert_eq!(seen.sent[15..19], subtype.to_be_bytes());
            let TargetIdentity::Certificate(certificate) = seen.identity else {
                panic!("asked about {:?}", seen.identity);
            };
            assert!(certificate.system_trust.is_err());
        }
    }

    #[cfg(feature = "rsa-aes")]
    #[tokio::test]
    #[ignore = "needs TigerVNC with RSA_USER and XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn captures_a_frame_with_each_rsa_aes_type() {
        use super::common::rsa_aes::encrypts_session;
        use super::common::tigervnc::offering_only;

        for security_type in [&[5], &[129], &[6], &[130]] {
            let encrypted = encrypts_session(security_type[0]);
            let stream = offering_only(security_type).await;

            let seen = view(Target {
                username: Some("justvnc".into()),
                password: Some("justvnc-secret".into()),
                require_encryption: encrypted,
                ..Target::new(stream, "127.0.0.1")
            })
            .await;

            assert_eq!(seen.encrypted, encrypted, "{security_type:?}");
            assert_eq!(seen.sent[12..13], *security_type);
            assert!(matches!(seen.identity, TargetIdentity::Key(_)));
        }
    }
}
