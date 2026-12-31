//! Serves a moving test pattern to one Viewer at a time and prints the Viewer's input.
//!
//! Usage: cargo run -p justvnc-server --features tls,rsa-aes --example pattern -- [ADDRESS]
//! (default 127.0.0.1:15950). `--features tokio` alone leaves out the encrypted logins.
//!
//! `JUSTVNC_PASSWORD` is the password Viewers give. `JUSTVNC_LOGINS` and the variables that go with
//! it choose the logins: see `logins/mod.rs`.
//!
//! The white square moves by CopyRect where the Viewer offers it. The `r` key switches the
//! desktop between 640x480 and 800x600.

mod logins;

use std::time::Duration;

use justvnc_server::tokio::{Connection, ServeError, accept};
use justvnc_server::{Credentials, CutText, Framebuffer, PixelFormat, Rect, ServerConfig};
use logins::Logins;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

const SIZES: [(u16, u16); 2] = [(640, 480), (800, 600)];
/// The moving square's size, and how far it moves each tick.
const BAR: u16 = 40;
const STEP: u16 = 8;

const XRGB: PixelFormat = PixelFormat {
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
};

/// A colour gradient with a white square that moves one step per tick.
struct Pattern {
    size: usize,
    tick: u32,
    resize_asked: bool,
}

impl Pattern {
    fn width(&self) -> u16 {
        SIZES[self.size].0
    }

    fn height(&self) -> u16 {
        SIZES[self.size].1
    }

    fn bar(&self) -> Rect {
        let travel = u32::from((self.width() - BAR) / STEP);
        Rect {
            x: (self.tick % travel) as u16 * STEP,
            y: self.height() / 2 - BAR / 2,
            width: BAR,
            height: BAR,
        }
    }
}

impl Framebuffer for Pattern {
    fn size(&self) -> (u16, u16) {
        (self.width(), self.height())
    }

    fn pixel_format(&self) -> PixelFormat {
        XRGB
    }

    fn read(&self, rect: Rect) -> Vec<u8> {
        let bar = self.bar();
        let (width, height) = (u32::from(self.width()), u32::from(self.height()));
        let mut out = Vec::with_capacity(usize::from(rect.width) * usize::from(rect.height) * 4);
        for y in rect.y..rect.y + rect.height {
            for x in rect.x..rect.x + rect.width {
                let in_bar = (bar.x..bar.x + bar.width).contains(&x)
                    && (bar.y..bar.y + bar.height).contains(&y);
                let pixel = if in_bar {
                    [0xff, 0xff, 0xff, 0]
                } else {
                    let (x, y) = (u32::from(x), u32::from(y));
                    [
                        (x + y) as u8,
                        (y * 255 / height) as u8,
                        (x * 255 / width) as u8,
                        0,
                    ]
                };
                out.extend_from_slice(&pixel);
            }
        }
        out
    }

    fn key_event(&mut self, down: bool, keysym: u32) {
        println!("key {} {keysym:#x}", if down { "down" } else { "up" });
        if down && keysym == u32::from(b'r') {
            self.resize_asked = true;
        }
    }

    fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) {
        if buttons != 0 {
            println!("pointer ({x}, {y}) buttons {buttons:#010b}");
        }
    }

    fn cut_text(&mut self, text: CutText) {
        println!("clipboard {text}");
    }
}

async fn serve(stream: TcpStream, logins: &Logins) -> ServeError {
    let mut pattern = Pattern {
        size: 0,
        tick: 0,
        resize_asked: false,
    };
    let config = ServerConfig {
        security: logins.security.clone(),
        rsa_aes: logins.rsa_aes.clone(),
        ..ServerConfig::default()
    };
    let authenticate = |credentials: Credentials| async move { logins.allow(&credentials) };
    #[cfg(feature = "tls")]
    if let Some(certificate) = logins.certificate.clone() {
        use justvnc_server::tokio::accept_tls;
        return match accept_tls(stream, certificate, config, &mut pattern, authenticate).await {
            Ok(mut connection) => {
                let ended = show(&mut connection, pattern).await;
                connection.close().await;
                ended
            }
            Err(e) => e,
        };
    }
    match accept(stream, config, &mut pattern, authenticate).await {
        Ok(mut connection) => show(&mut connection, pattern).await,
        Err(e) => e,
    }
}

async fn show<S>(connection: &mut Connection<S>, mut pattern: Pattern) -> ServeError
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    println!("logged in, encrypted: {}", connection.is_encrypted());
    let mut ticks = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            served = connection.serve(&mut pattern) => {
                if let Err(e) = served {
                    return e;
                }
                if std::mem::take(&mut pattern.resize_asked) {
                    pattern.size = 1 - pattern.size;
                    println!("resized to {:?}", pattern.size());
                    if let Err(e) = connection.resize(&pattern).await {
                        return e;
                    }
                }
            }
            _ = ticks.tick() => {
                let before = pattern.bar();
                pattern.tick += 1;
                let after = pattern.bar();
                let sent = if after.x > before.x {
                    // The square moved right: copy it, then redraw the strip it left.
                    let strip = Rect { width: after.x - before.x, ..before };
                    match connection.copy(after, before.x, before.y, &pattern).await {
                        Ok(()) => connection.damage(strip, &pattern).await,
                        e => e,
                    }
                } else {
                    // It wrapped round to the left edge.
                    match connection.damage(before, &pattern).await {
                        Ok(()) => connection.damage(after, &pattern).await,
                        e => e,
                    }
                };
                if let Err(e) = sent {
                    return e;
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:15950".into());
    let logins = Logins::from_env(std::env::var("JUSTVNC_PASSWORD").ok())?;
    let listener = TcpListener::bind(&address).await?;
    println!("listening on {address}, offering {:?}", logins.security);
    loop {
        let (stream, peer) = listener.accept().await?;
        println!("{peer} connected");
        match serve(stream, &logins).await {
            ServeError::Closed => println!("{peer} closed"),
            e => println!("{peer} ended: {e:?}"),
        }
    }
}
