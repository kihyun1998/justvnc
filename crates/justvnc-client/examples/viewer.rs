//! A minimal VNC viewer: shows a Target's screen in a window, draws its cursor at the mouse,
//! forwards keyboard, mouse and clipboard, and asks the Target for the window's size. Updates come
//! without being asked for one by one where the Target has continuous updates.
//!
//! cargo run -p justvnc-client --features tls,rsa-aes --example viewer -- HOST:PORT
//!
//! Set JUSTVNC_PASSWORD for VNC authentication, and JUSTVNC_USERNAME too for a server that asks for
//! both. The session is encrypted where the server has a certificate or, with the feature `rsa-aes`,
//! an RSA key. A certificate that is not trusted and every key are shown on the terminal, and only
//! the answer "yes" goes on.

use std::error::Error;
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use justvnc_client::tokio::{
    Connection, RequestDesktopSizeError, SendCutTextError, UntrustedIdentity, connect_tls,
};
use justvnc_client::{
    ClientConfig, Cursor, DesktopSizeAnswer, Event, Framebuffer, Password, PixelFormat, Rect,
};
use minifb::{InputCallback, Key, MouseButton, MouseMode, ScaleMode, Window, WindowOptions};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// What the window asks the connection to send.
enum Command {
    Key { down: bool, keysym: u32 },
    Pointer { buttons: u8, x: u16, y: u16 },
    CutText(String),
    DesktopSize { width: u16, height: u16 },
}

/// What the connection tells the window.
enum Update {
    FrameWaits,
    Cursor(ServerCursor),
    CutText(String),
    Bell,
    Closed(String),
}

struct Frame {
    width: usize,
    height: usize,
    pixels: Vec<u32>,
}

type NewestFrame = Arc<Mutex<Option<Frame>>>;

enum ServerCursor {
    NotTold,
    Empty,
    Shape(Cursor),
}

const RESIZE_DELAY: Duration = Duration::from_millis(500);
/// How long the program goes on after its window is closed, for the connection to be closed too.
const CLOSE_WAIT: Duration = Duration::from_secs(6);

/// 32 bits per pixel, little-endian, red in bits 16-23: each pixel read as a little-endian u32
/// is 0x00RRGGBB, the layout minifb draws.
const XRGB8888: PixelFormat = PixelFormat {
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

fn main() {
    let addr = std::env::args()
        .nth(1)
        .expect("usage: viewer HOST:PORT (JUSTVNC_PASSWORD for VNC authentication)");
    let password = std::env::var("JUSTVNC_PASSWORD")
        .ok()
        .map(|p| Password::from(p.as_str()));
    let username = std::env::var("JUSTVNC_USERNAME").ok();
    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (update_tx, update_rx) = std_mpsc::channel();
    let newest_frame = NewestFrame::default();
    let frame_slot = newest_frame.clone();
    let (ended_tx, ended_rx) = std_mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _ended = ended_tx;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let reason = match runtime.block_on(run_connection(
            addr,
            username,
            password,
            command_rx,
            update_tx.clone(),
            frame_slot,
        )) {
            Ok(()) => "closed".to_string(),
            Err(e) => e,
        };
        let _ = update_tx.send(Update::Closed(reason));
    });
    run_window(command_tx, update_rx, newest_frame);
    let _ = ended_rx.recv_timeout(CLOSE_WAIT);
}

/// Shows a certificate that is not trusted, or a server's key, on the terminal, and asks.
async fn ask_on_the_terminal(identity: UntrustedIdentity) -> bool {
    let (what, sha256) = match identity {
        UntrustedIdentity::Certificate(certificate) => (
            format!(
                "the server's certificate is not trusted: {}",
                certificate.reason
            ),
            certificate.sha256,
        ),
        UntrustedIdentity::ServerKey(key) => (
            format!(
                "the server has an RSA key, which nothing vouches for\n\
                 its fingerprint: {}",
                key.fingerprint
            ),
            key.sha256,
        ),
    };
    let sha256: Vec<String> = sha256.iter().map(|b| format!("{b:02X}")).collect();
    eprintln!(
        "{what}\n\
         its SHA-256 fingerprint: {}\n\
         type yes to connect all the same:",
        sha256.join(":")
    );
    let answer = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    });
    matches!(answer.await, Ok(Ok(line)) if line.trim() == "yes")
}

fn with_sources(error: impl Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        text = format!("{text}: {e}");
        source = e.source();
    }
    text
}

async fn run_connection(
    addr: String,
    username: Option<String>,
    password: Option<Password>,
    commands: mpsc::UnboundedReceiver<Command>,
    updates: std_mpsc::Sender<Update>,
    newest_frame: NewestFrame,
) -> Result<(), String> {
    let stream = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|e| e.to_string())?;
    let host = addr.rsplit_once(':').map_or(&*addr, |(host, _)| host);
    let host = host.trim_matches(['[', ']']);
    let config = ClientConfig {
        username,
        password,
        pixel_format: Some(XRGB8888),
        desktop_size_requests: true,
        ..ClientConfig::default()
    };
    let mut connection = connect_tls(stream, host, config, ask_on_the_terminal)
        .await
        .map_err(with_sources)?;
    let ended = show(&mut connection, commands, updates, newest_frame).await;
    connection.close().await;
    ended
}

async fn show<S>(
    connection: &mut Connection<S>,
    mut commands: mpsc::UnboundedReceiver<Command>,
    updates: std_mpsc::Sender<Update>,
    newest_frame: NewestFrame,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let desktop = connection.desktop().clone();
    eprintln!(
        "connected to {:?}, {}x{}, {}",
        desktop.name.to_string_lossy(),
        desktop.width,
        desktop.height,
        if connection.is_encrypted() {
            "encrypted"
        } else {
            "not encrypted"
        }
    );
    let mut framebuffer = Framebuffer::new(desktop.width, desktop.height, XRGB8888);
    let whole = |fb: &Framebuffer| Rect {
        x: 0,
        y: 0,
        width: fb.width(),
        height: fb.height(),
    };
    connection
        .request_update(false, whole(&framebuffer))
        .await
        .map_err(|e| e.to_string())?;
    let mut painted = false;
    let mut continuous = false;
    loop {
        tokio::select! {
            event = connection.next_event() => {
                let event = event.map_err(|e| e.to_string())?;
                framebuffer.apply(&event);
                match event {
                    Event::Rectangle(_) | Event::Copy { .. } => painted = true,
                    Event::UpdateComplete => {
                        // An update that tells a size holds no pixels: the picture comes next.
                        if std::mem::take(&mut painted) {
                            let pixels = framebuffer
                                .pixels()
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .map(|p| u32::from_le_bytes(*p))
                                .collect();
                            let frame = Frame {
                                width: usize::from(framebuffer.width()),
                                height: usize::from(framebuffer.height()),
                                pixels,
                            };
                            let replaced = newest_frame.lock().unwrap().replace(frame);
                            if replaced.is_none() && updates.send(Update::FrameWaits).is_err() {
                                return Ok(());
                            }
                        }
                        if !continuous {
                            connection
                                .request_update(true, whole(&framebuffer))
                                .await
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    Event::ServerHasContinuousUpdates => {
                        continuous = true;
                        connection
                            .enable_continuous_updates(whole(&framebuffer))
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Event::DesktopResized { .. } if continuous => {
                        connection
                            .enable_continuous_updates(whole(&framebuffer))
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Event::ContinuousUpdatesEnded => {
                        continuous = false;
                        connection
                            .request_update(true, whole(&framebuffer))
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Event::Cursor(cursor) => {
                        let cursor = cursor.map_or(ServerCursor::Empty, ServerCursor::Shape);
                        let _ = updates.send(Update::Cursor(cursor));
                    }
                    Event::CutText(text) => {
                        let _ = updates.send(Update::CutText(text));
                    }
                    Event::CutTextTooLong => eprintln!("clipboard not taken: too long"),
                    Event::DesktopSizeAnswered(answer) if answer != DesktopSizeAnswer::Done => {
                        eprintln!("desktop size not set: {answer:?}");
                    }
                    Event::Bell => {
                        let _ = updates.send(Update::Bell);
                    }
                    _ => {}
                }
            }
            command = commands.recv() => {
                let Some(command) = command else { return Ok(()) };
                let sent = match command {
                    Command::Key { down, keysym } => connection.key_event(down, keysym).await,
                    Command::Pointer { buttons, x, y } => connection.pointer_event(buttons, x, y).await,
                    Command::CutText(text) => match connection.send_cut_text(&text).await {
                        Err(SendCutTextError::NotSent(e)) => {
                            eprintln!("clipboard not sent: {e}");
                            Ok(())
                        }
                        Err(SendCutTextError::Connection(e)) => Err(e),
                        Ok(()) => Ok(()),
                    },
                    Command::DesktopSize { width, height } => {
                        match connection.request_desktop_size(width, height).await {
                            Err(RequestDesktopSizeError::NotSent(e)) => {
                                eprintln!("desktop size not asked for: {e}");
                                Ok(())
                            }
                            Err(RequestDesktopSizeError::Connection(e)) => Err(e),
                            Ok(()) => Ok(()),
                        }
                    }
                };
                sent.map_err(|e| e.to_string())?;
            }
        }
    }
}

fn run_window(
    commands: mpsc::UnboundedSender<Command>,
    updates: std_mpsc::Receiver<Update>,
    newest_frame: NewestFrame,
) {
    let mut cursor = ServerCursor::NotTold;
    let Frame {
        mut width,
        mut height,
        mut pixels,
    } = loop {
        match updates.recv() {
            Ok(Update::FrameWaits) => {
                if let Some(frame) = newest_frame.lock().unwrap().take() {
                    break frame;
                }
            }
            Ok(Update::Cursor(c)) => cursor = c,
            Ok(Update::Closed(reason)) => return eprintln!("connection ended: {reason}"),
            Ok(_) => continue,
            Err(_) => return,
        }
    };
    let options = WindowOptions {
        resize: true,
        scale_mode: ScaleMode::AspectRatioStretch,
        ..WindowOptions::default()
    };
    let mut window = Window::new("justvnc viewer", width, height, options).unwrap();
    window.set_target_fps(60);
    window.set_input_callback(Box::new(Keyboard::new(commands.clone())));
    let mut clipboard = arboard::Clipboard::new().ok();
    let mut last_clipboard = clipboard.as_mut().and_then(|c| c.get_text().ok());
    let mut last_clipboard_check = Instant::now();
    let mut last_pointer = None;
    let mut system_pointer = true;
    let mut with_cursor = Vec::new();
    let mut window_size = window.get_size();
    let mut resized_at = None;

    while window.is_open() {
        while let Ok(update) = updates.try_recv() {
            match update {
                Update::FrameWaits => {
                    if let Some(frame) = newest_frame.lock().unwrap().take() {
                        Frame {
                            width,
                            height,
                            pixels,
                        } = frame;
                    }
                }
                Update::Cursor(c) => cursor = c,
                Update::CutText(text) => {
                    if let Some(c) = clipboard.as_mut() {
                        let _ = c.set_text(text.clone());
                    }
                    last_clipboard = Some(text);
                }
                Update::Bell => eprintln!("bell"),
                Update::Closed(reason) => return eprintln!("connection ended: {reason}"),
            }
        }

        let pointer = pointer_state(&window, width, height);
        if let Some(pointer) = pointer
            && last_pointer != Some(pointer)
        {
            last_pointer = Some(pointer);
            let (buttons, x, y) = pointer;
            let _ = commands.send(Command::Pointer { buttons, x, y });
        }
        if let Some((_, scroll)) = window.get_scroll_wheel()
            && let Some((buttons, x, y)) = last_pointer
        {
            // A wheel step is a press and release of button 4 (up) or 5 (down).
            let wheel = if scroll > 0.0 { 1 << 3 } else { 1 << 4 };
            let _ = commands.send(Command::Pointer {
                buttons: buttons | wheel,
                x,
                y,
            });
            let _ = commands.send(Command::Pointer { buttons, x, y });
        }

        let size = window.get_size();
        // Windows gives a minimised window the size 0x0.
        let minimised = size.0 == 0 || size.1 == 0;
        if size != window_size && !minimised {
            window_size = size;
            resized_at = Some(Instant::now());
        }
        if resized_at.is_some_and(|at| at.elapsed() >= RESIZE_DELAY) {
            resized_at = None;
            if let (Ok(width), Ok(height)) = (window_size.0.try_into(), window_size.1.try_into()) {
                let _ = commands.send(Command::DesktopSize { width, height });
            }
        }

        if last_clipboard_check.elapsed() > Duration::from_millis(500) {
            last_clipboard_check = Instant::now();
            let current = clipboard.as_mut().and_then(|c| c.get_text().ok());
            if let Some(text) = current
                && last_clipboard.as_ref() != Some(&text)
            {
                last_clipboard = Some(text.clone());
                let _ = commands.send(Command::CutText(text));
            }
        }

        // On Windows each call adds to a count (ShowCursor), so it is made only for a change.
        let wanted = matches!(cursor, ServerCursor::NotTold) || pointer.is_none();
        if system_pointer != wanted {
            system_pointer = wanted;
            window.set_cursor_visibility(wanted);
        }
        let shown = if let (ServerCursor::Shape(cursor), Some((_, x, y))) = (&cursor, pointer) {
            with_cursor.clone_from(&pixels);
            draw_cursor(&mut with_cursor, width, cursor, x, y);
            &with_cursor
        } else {
            &pixels
        };
        window.update_with_buffer(shown, width, height).unwrap();
    }
}

fn draw_cursor(pixels: &mut [u32], width: usize, cursor: &Cursor, x: u16, y: u16) {
    let left = i32::from(x) - i32::from(cursor.hotspot_x);
    let top = i32::from(y) - i32::from(cursor.hotspot_y);
    let (rgba, _) = cursor.rgba.as_chunks::<4>();
    for (row, line) in (top..).zip(rgba.chunks_exact(usize::from(cursor.width))) {
        for (column, &[red, green, blue, alpha]) in (left..).zip(line) {
            let (Ok(column), Ok(row)) = (usize::try_from(column), usize::try_from(row)) else {
                continue;
            };
            if column >= width || row >= pixels.len() / width {
                continue;
            }
            let pixel = &mut pixels[row * width + column];
            let alpha = u32::from(alpha);
            *pixel = [(red, 16), (green, 8), (blue, 0)]
                .iter()
                .map(|&(over, shift)| {
                    let under = (*pixel >> shift) & 0xff;
                    ((u32::from(over) * alpha + under * (255 - alpha) + 127) / 255) << shift
                })
                .sum();
        }
    }
}

/// Buttons held (bits 0-2 for left, middle, right) and the pointer in framebuffer coordinates.
fn pointer_state(window: &Window, width: usize, height: usize) -> Option<(u8, u16, u16)> {
    let (x, y) = window.get_unscaled_mouse_pos(MouseMode::Discard)?;
    let (window_width, window_height) = window.get_size();
    // AspectRatioStretch centres the scaled framebuffer; undo the scale and the margins.
    let scale = (window_width as f32 / width as f32).min(window_height as f32 / height as f32);
    let x = (x - (window_width as f32 - width as f32 * scale) / 2.0) / scale;
    let y = (y - (window_height as f32 - height as f32 * scale) / 2.0) / scale;
    if !(0.0..width as f32).contains(&x) || !(0.0..height as f32).contains(&y) {
        return None;
    }
    let buttons = [MouseButton::Left, MouseButton::Middle, MouseButton::Right]
        .iter()
        .enumerate()
        .filter(|(_, b)| window.get_mouse_down(**b))
        .fold(0u8, |mask, (i, _)| mask | 1 << i);
    Some((buttons, x as u16, y as u16))
}

/// Turns minifb's key callbacks into KeyEvents: text through its characters, everything else
/// through X11 keysyms for the key.
struct Keyboard {
    commands: mpsc::UnboundedSender<Command>,
    /// How many Ctrl and Alt keys are held.
    ctrl_or_alt: u8,
}

impl Keyboard {
    fn new(commands: mpsc::UnboundedSender<Command>) -> Self {
        Self {
            commands,
            ctrl_or_alt: 0,
        }
    }

    fn send(&self, down: bool, keysym: u32) {
        let _ = self.commands.send(Command::Key { down, keysym });
    }
}

impl InputCallback for Keyboard {
    fn add_char(&mut self, c: u32) {
        // With Ctrl or Alt held the letter goes through set_key_state instead.
        if self.ctrl_or_alt > 0 || c < 0x20 || c == 0x7f {
            return;
        }
        // Latin-1 characters are their own keysym; the rest of Unicode is 0x01000000 + code point.
        let keysym = if c < 0x100 { c } else { 0x0100_0000 | c };
        self.send(true, keysym);
        self.send(false, keysym);
    }

    fn set_key_state(&mut self, key: Key, down: bool) {
        if matches!(
            key,
            Key::LeftCtrl | Key::RightCtrl | Key::LeftAlt | Key::RightAlt
        ) {
            self.ctrl_or_alt = if down {
                self.ctrl_or_alt + 1
            } else {
                self.ctrl_or_alt.saturating_sub(1)
            };
        }
        if let Some(keysym) = special_keysym(key) {
            self.send(down, keysym);
        } else if self.ctrl_or_alt > 0
            && let Some(keysym) = letter_or_digit_keysym(key)
        {
            self.send(down, keysym);
        }
    }
}

/// X11 keysyms (keysymdef.h) for keys that do not type text.
fn special_keysym(key: Key) -> Option<u32> {
    Some(match key {
        Key::Backspace => 0xff08,
        Key::Tab => 0xff09,
        Key::Enter | Key::NumPadEnter => 0xff0d,
        Key::Escape => 0xff1b,
        Key::Delete => 0xffff,
        Key::Insert => 0xff63,
        Key::Home => 0xff50,
        Key::End => 0xff57,
        Key::PageUp => 0xff55,
        Key::PageDown => 0xff56,
        Key::Left => 0xff51,
        Key::Up => 0xff52,
        Key::Right => 0xff53,
        Key::Down => 0xff54,
        Key::LeftShift => 0xffe1,
        Key::RightShift => 0xffe2,
        Key::LeftCtrl => 0xffe3,
        Key::RightCtrl => 0xffe4,
        Key::LeftAlt => 0xffe9,
        Key::RightAlt => 0xffea,
        Key::LeftSuper => 0xffeb,
        Key::RightSuper => 0xffec,
        Key::CapsLock => 0xffe5,
        Key::Menu => 0xff67,
        Key::F1 => 0xffbe,
        Key::F2 => 0xffbf,
        Key::F3 => 0xffc0,
        Key::F4 => 0xffc1,
        Key::F5 => 0xffc2,
        Key::F6 => 0xffc3,
        Key::F7 => 0xffc4,
        Key::F8 => 0xffc5,
        Key::F9 => 0xffc6,
        Key::F10 => 0xffc7,
        Key::F11 => 0xffc8,
        Key::F12 => 0xffc9,
        _ => return None,
    })
}

/// The lower-case letter or digit keysym for a key, for shortcuts such as Ctrl+C.
fn letter_or_digit_keysym(key: Key) -> Option<u32> {
    let index = key as u32;
    match index {
        0..=9 => Some(u32::from(b'0') + index),
        10..=35 => Some(u32::from(b'a') + index - 10),
        _ => None,
    }
}
