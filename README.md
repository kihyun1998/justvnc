# justvnc

A Rust implementation of VNC (the RFB protocol, RFC 6143 and the community rfbproto). It plays the client role, the server role, or both at once as a Proxy between a Viewer and a Target.

The protocol core is sans-IO: each role is a state machine that takes bytes in and gives bytes and events out, and never owns a socket or a runtime. The `tokio` feature adds thin drivers over Tokio streams.

## Features

Nothing is on by default. Turn on the roles you use:

| Feature | What it adds |
|---|---|
| `client` | `justvnc::client`: connect to a server, receive decoded rectangles, send input |
| `server` | `justvnc::server`: serve a framebuffer you supply through a trait, receive input |
| `proxy` | `justvnc::proxy`: relay a Viewer to a Target, with a Tap that sees every message |
| `decode` | `justvnc::decode`: pixel decoding on its own (the client role includes it) |
| `record` | `justvnc::record`: Recordings of sessions, written and read; with `client`, replayed |
| `frames` | Recordings exported as PNG keyframes and changed regions, with an index |
| `tokio` | the Tokio drivers of whichever roles are on |
| `tls` | TLS for the Tokio drivers of whichever roles are on, with rustls; includes those drivers |
| `rsa-aes` | RSA-AES (RA2) logins for whichever roles are on: encryption with an RSA key and no certificate, in pure Rust |
| `ms-logon` | MS-Logon II, III and IV logins for the client role, for UltraVNC servers that take a Windows account, in pure Rust |
| `jpeg` | Tight JPEG for the client role and the decoder, in pure Rust |

`justvnc::proto`, the handshakes, messages and framing, is always there.

Supported: RFB 3.3, 3.7 and 3.8; security types None and VNC authentication, VeNCrypt with a server certificate (X509None, X509Vnc, X509Plain) and RSA-AES (RA2, RA2_256, RA2ne, RA2ne_256) in every role, and in the client role UltraVNC's MS-Logon II, III and IV; Raw, CopyRect, ZRLE and Tight (JPEG with `jpeg`), with DesktopSize and LastRect; clipboard text in Latin-1, and in the client role as UTF-8 where the server has Extended Clipboard; the cursor's shape, requests for another desktop size, continuous updates and key positions (QEMU Extended Key Event) in the client role.

## Client

```toml
justvnc = { version = "0.0.0", features = ["client", "tokio"] }
```

```rust,no_run
use justvnc::client::tokio::connect;
use justvnc::client::{ClientConfig, Event, Rect};
use tokio::net::TcpStream;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect("127.0.0.1:5900").await?;
    let mut connection = connect(stream, ClientConfig::default()).await?;
    let desktop = connection.desktop();
    let whole = Rect { x: 0, y: 0, width: desktop.width, height: desktop.height };
    connection.request_update(false, whole).await?;
    loop {
        match connection.next_event().await? {
            Event::Rectangle(r) => println!("{:?}: {} bytes", r.rect, r.pixels.len()),
            Event::UpdateComplete => return Ok(()),
            _ => {}
        }
    }
}
```

`ClientConfig` takes a password for VNC authentication, a pixel format to ask for, and the encodings to ask for, most preferred first, such as `encodings: vec![Encoding::Zrle, Encoding::CopyRect]`. By default it asks for CopyRect, Tight, ZRLE and Raw. The order is a hint the server may ignore; an encoding left out is one the server should not use, except Raw, which it may always send. `justvnc::client::Framebuffer` applies the events to a whole-screen buffer.

The server's cursor comes as `Event::Cursor`, an RGBA image to draw at the user's own mouse position, so that the pointer does not wait for the network. The server then leaves the pointer out of the screen: a program that does not draw the cursor sets `cursor: false`.

The clipboard is shared both ways: the server's text comes as `Event::CutText`, and `send_cut_text` gives it the program's. A program that shares none, because its user only watches, sets `clipboard: false`, or calls `set_clipboard(false)` during the session and `set_clipboard(true)` to go on. With the `jpeg` feature, `set_jpeg_quality` changes the JPEG quality during the session. The session sends the list of encodings itself; a program that sends one of its own can lose the picture.

With `desktop_size_requests: true` a program can ask the server for another desktop size, such as its window's. `Event::ServerTakesDesktopSize` says that the server knows the request, `request_desktop_size(width, height)` makes it, and `Event::DesktopSizeAnswered` says what came of it, though a server may never answer. It is off by default because servers then answer a full update request with the size, and TigerVNC with no pixels until the next incremental request.

A key event says what a key means (its keysym), and a virtual machine needs to know which key it was. QEMU looks the keysym up on a US keyboard: the Hangul key is not there and never arrives, and a German keyboard's y arrives as the key that types z there. With `key_positions: true`, `key_event_with_position(down, keysym, position)` sends both where the server takes positions, and an ordinary key event anywhere else, so a program makes the same call for every server. The position is the key's XT scancode, with the high bit set for one after 0xe0, or 0 where it is not known. Always give the right keysym too: some servers that take positions still go by it, TigerVNC by default among them. The setting is off by default because QEMU then sends an update without pixels ahead of the picture, and a program that stops at the first complete update, as the one above does, would get no picture.

`Event::UpdateStarted` says that an update has started to arrive, and `Event::UpdateComplete` that all of it has. A program that chooses the JPEG quality by how long updates take measures from the one to the other, not from its request: the server may send other messages first, and the session answers some of them without an event.

A program that asks for each update gets at most one per round trip. Where the server has continuous updates (TigerVNC and wayvnc do), `Event::ServerHasContinuousUpdates` says so, and after `enable_continuous_updates(area)` the server sends updates as the screen changes, without being asked. Call it again with the new area after `Event::DesktopResized`. `disable_continuous_updates()` ends them, and after `Event::ContinuousUpdatesEnded` the program asks for each update again. A program that takes its events slowly gets fewer updates, not a growing backlog.

### Encryption

With the `tls` feature, `connect_tls` encrypts the session where the server has a certificate (VeNCrypt). It checks the certificate against the ones the operating system trusts. Many VNC servers have a self-signed one, so a certificate that does not pass is handed to a function of yours, and the connection goes on only if that returns `true`:

```toml
justvnc = { version = "0.0.0", features = ["client", "tls"] }
```

```rust,no_run
use justvnc::client::tokio::{UntrustedIdentity, connect_tls};
use justvnc::client::{ClientConfig, Encryption};
use tokio::net::TcpStream;

/// The fingerprint a person compared with the server's own once.
const KNOWN: [u8; 32] = [0; 32];

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect("vnc.example:5900").await?;
    let config = ClientConfig {
        username: Some("alice".into()),
        password: Some("secret".into()),
        encryption: Encryption::Require,
        ..ClientConfig::default()
    };
    let accept = |identity: UntrustedIdentity| async move {
        match identity {
            UntrustedIdentity::Certificate(certificate) => certificate.sha256 == KNOWN,
            // Comes only with the feature `rsa-aes`.
            UntrustedIdentity::ServerKey(key) => key.sha256 == KNOWN,
        }
    };
    let connection = connect_tls(stream, "vnc.example", config, accept).await?;
    assert!(connection.is_encrypted());
    connection.close().await;
    Ok(())
}
```

Your function does not see every certificate. One that the operating system trusts for the server's name is accepted without it, so a stored fingerprint is not compared there. One of X.509 version 1 ends the connection with an error, because the TLS library takes only version 3.

End the session with `close`: in TLS that tells the server that nothing was cut off, which dropping the connection does not. It waits at most 5 seconds for a server that does not read. TLS needs a Tokio runtime with its timer on (`enable_time`), and panics on one without.

No credential is sent before the certificate or the key is accepted. By default (`Encryption::Prefer`) a server that offers no encrypted login this crate can do is still logged in to, unencrypted, and `is_encrypted` says so. TigerVNC's default settings are such a server: its encryption is anonymous, which this crate does not support. `Encryption::Require` makes that an error instead.

With the `rsa-aes` feature, `connect_tls` also logs in to a server that has an RSA key and no certificate, as TigerVNC can be set up (RSA-AES, also known as RA2). `connect_rsa_aes` needs `tokio` instead of `tls`, and takes no certificate. Nothing vouches for a key, so your function is asked about every one. `ServerKey::fingerprint` is the one TigerVNC shows, for a person to compare; store `sha256`.

- Where a server offers both, the RSA-AES types that encrypt the session (RA2 and RA2_256) are taken before the certificate login. A server whose certificate the operating system trusts then has its key put to your function.
- The types RA2ne and RA2ne_256 protect the login alone. They are taken only where the server offers neither of the other two nor, with `connect_tls`, VeNCrypt, and not where you set no password and the server offers a login without one; `is_encrypted` is `false` after them, and `Encryption::Require` refuses them.
- RSA-AES has no forward secrecy: whoever records a session and later gets hold of both private keys, the server's and the client's, can read it. The client makes a new key for each connection and drops it after the login.
- A dev build decrypts at about 4 MB/s, which full-screen updates exceed: use a release build for them.

An UltraVNC server can be set to log people in with their Windows account (MS-Logon), and then takes no VNC password. With the `ms-logon` feature the client role logs in to it, through `connect` as well, where `username` and `password` are set. The user name may hold a domain (`DOMAIN\user`).

- MS-Logon protects the login alone. The session after it is not encrypted and nothing proves which server it is: `is_encrypted` is `false`, and `Encryption::Require` refuses it before a credential is sent.
- There are three versions. IV (UltraVNC 1.8.3.2 and later) protects the password well and III (1.8.2.3 and later) less. Both are used without a setting, IV first, and before a login with a VNC password or without one.
- II, the only one older servers have, hardly protects it: anyone who can read the network traffic can work out the Windows password. It is refused with `HandshakeError::MsLogonIINotAllowed` unless you set `allow_ms_logon_ii: true`, and is used only where the server offers nothing else. Ask your user before you set it.

## Server

```toml
justvnc = { version = "0.0.0", features = ["server", "tokio"] }
```

```rust,no_run
use justvnc::server::tokio::accept;
use justvnc::server::{Framebuffer, PixelFormat, Rect, ServerConfig};
use tokio::net::TcpListener;

/// A grey 320x240 screen that prints the keys it is given.
struct Grey;

impl Framebuffer for Grey {
    fn size(&self) -> (u16, u16) {
        (320, 240)
    }

    fn pixel_format(&self) -> PixelFormat {
        PixelFormat {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        }
    }

    fn read(&self, rect: Rect) -> Vec<u8> {
        vec![0x80; usize::from(rect.width) * usize::from(rect.height) * 4]
    }

    fn key_event(&mut self, down: bool, keysym: u32) {
        println!("key {keysym:#x} down: {down}");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:5900").await?;
    let (stream, _) = listener.accept().await?;
    let mut screen = Grey;
    // With SecurityType::VncAuth in the config, decide with Credentials::matches_password.
    let mut connection =
        accept(stream, ServerConfig::default(), &mut screen, |_| async { true }).await?;
    loop {
        connection.serve(&mut screen).await?;
    }
}
```

Report changed pixels with `Connection::damage`, moved ones with `copy`, and a new size with `resize`; `serve` and these can share a `tokio::select!`.

### Encrypted logins

`ServerConfig::security` is the list of logins the server offers. With the `tls` feature it can hold the ones over TLS, for which `accept_tls` takes your certificate, and with the `rsa-aes` feature the RSA-AES ones, which need only an RSA key:

```toml
justvnc = { version = "0.0.0", features = ["server", "tls", "rsa-aes"] }
```

```rust,no_run
use justvnc::server::tokio::{ServerCertificate, ServeError, accept_tls};
use justvnc::server::{Credentials, Framebuffer, RsaAes, RsaKey, SecurityType, ServerConfig};
use tokio::net::TcpStream;

/// Reads what every connection shares, once.
fn identity() -> Result<(ServerCertificate, RsaKey), Box<dyn std::error::Error>> {
    let certificate = ServerCertificate::from_pem(
        &std::fs::read_to_string("cert.pem")?,
        &std::fs::read_to_string("key.pem")?,
    )?;
    let key = RsaKey::from_pem(&std::fs::read_to_string("rsa.pem")?)?;
    println!("RSA key: {}", key.server_key().fingerprint);
    Ok((certificate, key))
}

async fn serve(
    stream: TcpStream,
    certificate: ServerCertificate,
    key: RsaKey,
    screen: &mut impl Framebuffer,
) -> Result<(), ServeError> {
    let config = ServerConfig {
        security: vec![SecurityType::X509Plain, SecurityType::RsaAes256],
        rsa_aes: Some(RsaAes { key, asks_username: true }),
        ..ServerConfig::default()
    };
    let authenticate = |credentials: Credentials| async move {
        let alice = matches!(
            &credentials,
            Credentials::Password { username: Some(name), .. } if name == "alice"
        );
        alice && credentials.matches_password(b"secret")
    };
    let mut connection = accept_tls(stream, certificate, config, screen, authenticate).await?;
    assert!(connection.is_encrypted());
    let ended = loop {
        if let Err(e) = connection.serve(screen).await {
            break e;
        }
    };
    connection.close().await;
    Err(ended)
}
```

| `SecurityType` | The Viewer gives | The session is encrypted |
|---|---|---|
| `None` | nothing | no |
| `VncAuth` | a password, of which 8 bytes count | no |
| `X509None`, `X509Vnc`, `X509Plain` | nothing, as `VncAuth`, a user name and a password | yes, with TLS |
| `RsaAes128`, `RsaAes256` (RA2, RA2_256) | a password, and a user name where `asks_username` is set | yes |
| `RsaAes128LoginOnly`, `RsaAes256LoginOnly` (RA2ne, RA2ne_256) | the same | no, the login alone |

- The Viewer chooses from the list, so it may take an unencrypted login wherever the list holds one. A list that holds only logins that encrypt the session demands encryption. A Viewer that has none of them, one that speaks RFB 3.3 among them, is then turned away before it is asked for a credential.
- After RA2ne and RA2ne_256 the session is not encrypted: what is typed and what is on the screen can be read on the network. `Connection::is_encrypted` is `false` after them.
- One function decides every login that has credentials. `Credentials::matches_password` checks the password in whichever form it came, but not the user name. The function can wait before it returns `false`, to slow down somebody who guesses passwords.
- End a session of `accept_tls` with `Connection::close`, for the reason given under the client role's encryption. A login that fails is ended that way for you.
- A clone of a `ServerCertificate` or an `RsaKey` shares the one certificate or key. To replace a certificate, make a new one and give it to the connections that follow; those already made go on with theirs. Making and renewing certificates is up to you.
- Nothing vouches for an RSA key: a Viewer shows its fingerprint, `ServerKey::fingerprint`, to its user, who has to know the right one from you. Keep the key, since a new one looks to the user like somebody else's server.
- Without `tls`, `accept` serves the RSA-AES logins. Give it no login over TLS: it panics.

## Proxy

```toml
justvnc = { version = "0.0.0", features = ["proxy", "tokio"] }
```

```rust,no_run
use justvnc::proxy::tokio::{Target, serve};
use justvnc::proxy::{
    ClientMessage, Credentials, ProxyConfig, SecurityType, Tap, TargetMessage, Verdict,
};
use tokio::net::{TcpListener, TcpStream};

/// Drops clipboard text both ways.
struct NoClipboard;

impl Tap for NoClipboard {
    fn viewer_message(&mut self, message: &ClientMessage) -> Verdict<ClientMessage> {
        match message {
            ClientMessage::CutText(_) => Verdict::Drop,
            _ => Verdict::Forward,
        }
    }

    fn target_message(&mut self, message: &TargetMessage) -> Verdict<TargetMessage> {
        match message {
            TargetMessage::CutText(_) => Verdict::Drop,
            _ => Verdict::Forward,
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:5901").await?;
    let (viewer, _) = listener.accept().await?;
    let config = ProxyConfig {
        security: vec![SecurityType::VncAuth],
        ..ProxyConfig::default()
    };
    // The Viewer authenticates with a one-time token; only then is the Target reached, with
    // its real password, which the Viewer never sees.
    let authenticate =
        |credentials: Credentials| async move { credentials.matches_password(b"one-time") };
    let connect = || async {
        let stream = TcpStream::connect("127.0.0.1:5900")
            .await
            .map_err(|e| format!("Target unreachable: {e}"))?;
        Ok(Target {
            password: Some("target-secret".into()),
            ..Target::new(stream, "127.0.0.1")
        })
    };
    let ended = serve(viewer, config, NoClipboard, authenticate, connect).await?;
    println!("{ended:?}");
    Ok(())
}
```

The Proxy frames every message in both directions without decoding pixels, and narrows the Viewer's encodings to the ones it can frame.

### Encryption to the Target

With the `tls` or `rsa-aes` feature the Proxy can log in to its Target encrypted, once you give it a function that says whether this is the right Target:

```toml
justvnc = { version = "0.0.0", features = ["proxy", "tls", "rsa-aes"] }
```

```rust,no_run
use justvnc::proxy::tokio::{Target, TargetIdentity};
use tokio::net::TcpStream;

/// The fingerprint a person compared with the Target's own once.
const KNOWN: [u8; 32] = [0; 32];

async fn connect() -> Result<Target<TcpStream>, String> {
    let stream = TcpStream::connect("vnc.example:5900")
        .await
        .map_err(|e| format!("Target unreachable: {e}"))?;
    let target = Target {
        username: Some("alice".into()),
        password: Some("target-secret".into()),
        require_encryption: true,
        ..Target::new(stream, "vnc.example")
    };
    Ok(target.judged_by(|identity| async move {
        if let TargetIdentity::Certificate(certificate) = &identity {
            println!("trusted by the operating system: {:?}", certificate.system_trust);
        }
        identity.sha256() == &KNOWN
    }))
}
```

- Unlike the client role's, this function is asked about every certificate, one the operating system trusts included, and about every RSA key. No credential is sent before it returns `true`. It may take as long as it needs; a Viewer that leaves meanwhile, or sends more than 64 KiB, ends the session.
- Without the function no encrypted login is chosen.
- By default a Target that offers no encrypted login is still logged in to, and `Event::TargetConnected` tells the Tap whether the connection is `encrypted`. `require_encryption: true` makes that an error instead, before a credential is sent. The RA2ne types protect the login alone, so `encrypted` is `false` after them.
- The Viewer learns only that the connection to the Target failed. Where this function refused the Target, or the connection or its encryption failed, the reason is in the error `serve` returns and in the Tap's `Event::Closed`.
- This says nothing about the connection between the Viewer and the Proxy, which has its own logins.

### Encryption to the Viewer

`ProxyConfig::security` is the same list as the server role's, with the same `rsa_aes` beside it, and what is said there holds here too. `serve_tls` takes a `ServerCertificate` after the Viewer's stream, and otherwise what `serve` takes. Both functions close TLS themselves when the session ends. The two connections are encrypted independently of each other: `Event::ViewerAuthenticated` tells the Tap whether the Viewer's is, and `Event::TargetConnected` whether the Target's is. The Tap sees every message in the clear.

## Development

Gates and interop tests: [`docs/development.md`](docs/development.md). Fixture recording: [`docs/recording-fixtures.md`](docs/recording-fixtures.md).

## License

MIT or Apache-2.0, at your option.
