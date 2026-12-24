//! Connects to a real VNC server. Run with `--features tls -- --ignored --test-threads=1`,
//! JUSTVNC_TIGERVNC_ADDR pointing at the container in `interop/tigervnc` and
//! JUSTVNC_TIGERVNC_EXEC the command that runs a program inside it (e.g. `docker exec tigervnc`).
//! The tests share the server's clipboard and pointer, so they must not run in parallel.
#![cfg(feature = "tokio")]

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use justvnc_client::tokio::{Connection, connect};
use justvnc_client::{
    ClientConfig, Cursor, DesktopSizeAnswer, Encoding, Event, Framebuffer, Limits, Rect,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

async fn connect_to_tigervnc() -> Connection<TcpStream> {
    connect_to_tigervnc_with(ClientConfig::default()).await
}

async fn connect_to_tigervnc_with(config: ClientConfig) -> Connection<TcpStream> {
    let addr = std::env::var("JUSTVNC_TIGERVNC_ADDR").expect("JUSTVNC_TIGERVNC_ADDR is not set");
    let stream = TcpStream::connect(addr).await.unwrap();
    connect(stream, config).await.unwrap()
}

/// Runs `command` with `sh -c` inside the TigerVNC container, on its X display.
fn exec_in_container(command: &str) -> Vec<u8> {
    let exec = std::env::var("JUSTVNC_TIGERVNC_EXEC").expect("JUSTVNC_TIGERVNC_EXEC is not set");
    let mut parts = exec.split_whitespace();
    let output = std::process::Command::new(parts.next().expect("empty JUSTVNC_TIGERVNC_EXEC"))
        .args(parts)
        .args(["sh", "-c", &format!("export DISPLAY=:0; {command}")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{command}: {output:?}");
    output.stdout
}

fn whole_screen(width: u16, height: u16) -> Rect {
    Rect {
        x: 0,
        y: 0,
        width,
        height,
    }
}

async fn next_matching<S: AsyncRead + AsyncWrite + Unpin>(
    connection: &mut Connection<S>,
    wanted: impl Fn(&Event) -> bool,
) -> Event {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = connection.next_event().await.unwrap();
            if wanted(&event) {
                return event;
            }
        }
    })
    .await
    .expect("event did not arrive in time")
}

#[tokio::test]
#[ignore = "needs a running TigerVNC; set JUSTVNC_TIGERVNC_ADDR"]
async fn connects_to_tigervnc_and_reports_its_desktop() {
    let addr = std::env::var("JUSTVNC_TIGERVNC_ADDR").expect("JUSTVNC_TIGERVNC_ADDR is not set");
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();

    let connection = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connect(stream, ClientConfig::default()),
    )
    .await
    .expect("handshake timed out")
    .unwrap();

    let desktop = connection.desktop();
    assert_eq!((desktop.width, desktop.height), (1024, 768));
    assert_eq!(desktop.name.to_string_lossy(), "justvnc-test");
    assert_eq!(desktop.pixel_format.bits_per_pixel, 32);
}

/// The password the `interop/tigervnc` container is started with (VNC_PASSWORD) in CI.
const TIGERVNC_PASSWORD: &str = "justvnc-secret";

#[tokio::test]
#[ignore = "needs a running TigerVNC with VNC_PASSWORD; set JUSTVNC_TIGERVNC_AUTH_ADDR"]
async fn authenticates_to_tigervnc_with_a_password() {
    let addr =
        std::env::var("JUSTVNC_TIGERVNC_AUTH_ADDR").expect("JUSTVNC_TIGERVNC_AUTH_ADDR is not set");
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let config = ClientConfig {
        password: Some(TIGERVNC_PASSWORD.into()),
        ..ClientConfig::default()
    };

    let connection =
        tokio::time::timeout(std::time::Duration::from_secs(10), connect(stream, config))
            .await
            .expect("handshake timed out")
            .unwrap();

    assert_eq!(connection.desktop().name.to_string_lossy(), "justvnc-test");
}

/// Xvnc's `-retro` root window: a 4-pixel diagonal stipple, white where this holds.
fn retro_is_white(x: usize, y: usize) -> bool {
    x % 4 == [3, 1, 2, 0][y % 4]
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn captures_a_frame_from_tigervnc() {
    let addr = std::env::var("JUSTVNC_TIGERVNC_ADDR").expect("JUSTVNC_TIGERVNC_ADDR is not set");
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();

    let frame = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let mut connection = connect(stream, ClientConfig::default()).await.unwrap();
        let desktop = connection.desktop().clone();
        let area = whole_screen(desktop.width, desktop.height);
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
    let (width, bpp) = (usize::from(frame.width()), 4);
    for y in 0..300 {
        for x in 0..width {
            let pixel = &frame.pixels()[(y * width + x) * bpp..][..bpp];
            let white = pixel[..3] == [0xff, 0xff, 0xff];
            assert_eq!(white, retro_is_white(x, y), "pixel ({x}, {y}) = {pixel:?}");
        }
    }
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn sends_clipboard_text_tigervnc_takes() {
    let mut connection = connect_to_tigervnc().await;

    connection
        .send_cut_text("justvnc caf\u{e9}\r\nline2")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // TigerVNC stores the Latin-1 text in the X clipboard as UTF-8.
    assert_eq!(
        exec_in_container("xsel -o -b"),
        "justvnc caf\u{e9}\nline2".as_bytes()
    );
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn receives_clipboard_text_from_tigervnc() {
    let mut connection = connect_to_tigervnc().await;

    // printf's octal escapes are the UTF-8 bytes of é.
    exec_in_container(r"printf 'from X \303\251' | xsel -i -b");

    let event = next_matching(&mut connection, |e| matches!(e, Event::CutText(_))).await;
    let Event::CutText(text) = event else {
        unreachable!()
    };
    assert_eq!(text, "from X \u{e9}");
}

const KOREAN: &str = "안녕하세요, justvnc\n둘째 줄\n셋째 줄";

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn sends_korean_text_tigervnc_takes() {
    let mut connection = connect_to_tigervnc().await;
    next_matching(&mut connection, |e| *e == Event::ServerTakesUtf8).await;

    connection.send_cut_text(KOREAN).await.unwrap();

    // Xvnc asks for the text only once xsel asks for the selection, so the session has to answer
    // while xsel runs.
    let xsel = tokio::task::spawn_blocking(|| {
        std::thread::sleep(Duration::from_millis(500));
        exec_in_container("timeout 5 xsel -o -b")
    });
    let pasted = tokio::select! {
        pasted = xsel => pasted.unwrap(),
        error = async {
            loop {
                if let Err(e) = connection.next_event().await {
                    return e;
                }
            }
        } => panic!("the connection ended: {error}"),
    };
    assert_eq!(String::from_utf8(pasted).unwrap(), KOREAN);
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn receives_korean_text_from_tigervnc() {
    let mut connection = connect_to_tigervnc().await;
    next_matching(&mut connection, |e| *e == Event::ServerTakesUtf8).await;

    let octal: String = KOREAN.bytes().map(|b| format!("\\{b:03o}")).collect();
    exec_in_container(&format!("printf '{octal}' | xsel -i -b"));

    let event = next_matching(&mut connection, |e| matches!(e, Event::CutText(_))).await;
    assert_eq!(event, Event::CutText(KOREAN.into()));
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn reports_tigervncs_bell() {
    let mut connection = connect_to_tigervnc().await;

    exec_in_container("xkbbell");

    next_matching(&mut connection, |e| *e == Event::Bell).await;
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn sends_key_events_x_sees() {
    let mut connection = connect_to_tigervnc().await;
    exec_in_container(
        "rm -f /tmp/justvnc-xev.log; (timeout 5 xev -root -event keyboard > /tmp/justvnc-xev.log 2>&1 &)",
    );
    tokio::time::sleep(Duration::from_millis(700)).await;

    connection.key_event(true, 0x6a).await.unwrap();
    connection.key_event(false, 0x6a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;

    let log = String::from_utf8(exec_in_container("cat /tmp/justvnc-xev.log")).unwrap();
    let j = "keysym 0x6a, j";
    assert!(
        log.contains("KeyPress") && log.contains("KeyRelease"),
        "{log}"
    );
    assert_eq!(log.matches(j).count(), 2, "{log}");
}

/// Xvnc draws its 16x16 cursor into the framebuffer with its top-left 7 pixels above and left
/// of the pointer, for a client that turned `ClientConfig::cursor` off.
fn cursor_box(x: usize, y: usize) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
    (x - 7..x + 9, y - 7..y + 9)
}

fn matches_stipple(
    frame: &Framebuffer,
    xs: std::ops::Range<usize>,
    ys: std::ops::Range<usize>,
) -> bool {
    let width = usize::from(frame.width());
    ys.flat_map(|y| xs.clone().map(move |x| (x, y)))
        .all(|(x, y)| {
            let white = frame.pixels()[(y * width + x) * 4..][..3] == [0xff, 0xff, 0xff];
            white == retro_is_white(x, y)
        })
}

async fn read_update<S: AsyncRead + AsyncWrite + Unpin>(
    connection: &mut Connection<S>,
    frame: &mut Framebuffer,
) {
    loop {
        let event = next_matching(connection, |_| true).await;
        frame.apply(&event);
        if event == Event::UpdateComplete {
            return;
        }
    }
}

async fn full_frame<S: AsyncRead + AsyncWrite + Unpin>(
    connection: &mut Connection<S>,
) -> Framebuffer {
    let (width, height) = (connection.desktop().width, connection.desktop().height);
    let mut frame = Framebuffer::new(width, height, connection.pixel_format());
    let area = whole_screen(width, height);
    connection.request_update(false, area).await.unwrap();
    read_update(connection, &mut frame).await;
    frame
}

/// Moves the pointer to (`x`, `y`) and reads updates until the cursor Xvnc draws is there and
/// nowhere near (`away_x`, `away_y`). Xvnc moves its cursor only once the X server has handled
/// the event, so the first update after a PointerEvent can still show the old position.
async fn move_pointer_until_drawn(
    connection: &mut Connection<TcpStream>,
    frame: &mut Framebuffer,
    (x, y): (u16, u16),
    (away_x, away_y): (u16, u16),
) {
    let area = whole_screen(frame.width(), frame.height());
    let (bx, by) = cursor_box(usize::from(x), usize::from(y));
    let (ax, ay) = cursor_box(usize::from(away_x), usize::from(away_y));
    connection.pointer_event(0, x, y).await.unwrap();
    for _ in 0..50 {
        // A full update, because an incremental one is never answered when nothing changed.
        connection.request_update(false, area).await.unwrap();
        read_update(connection, frame).await;
        if !matches_stipple(frame, bx.clone(), by.clone())
            && matches_stipple(frame, ax.clone(), ay.clone())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the cursor did not move to ({x}, {y})");
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn moves_tigervncs_pointer() {
    let mut connection = connect_to_tigervnc_with(ClientConfig {
        cursor: false,
        ..ClientConfig::default()
    })
    .await;
    let mut frame = full_frame(&mut connection).await;
    let centre = (frame.width() / 2, frame.height() / 2);
    move_pointer_until_drawn(&mut connection, &mut frame, centre, (200, 100)).await;

    move_pointer_until_drawn(&mut connection, &mut frame, (200, 100), centre).await;

    // Leave the pointer where a fresh Xvnc has it, so other tests see the cursor at the centre.
    move_pointer_until_drawn(&mut connection, &mut frame, centre, (200, 100)).await;
}

async fn next_cursor(connection: &mut Connection<TcpStream>, area: Rect) -> Option<Cursor> {
    loop {
        let event = next_matching(connection, |e| {
            matches!(e, Event::Cursor(_) | Event::UpdateComplete)
        })
        .await;
        if let Event::Cursor(cursor) = event {
            return cursor;
        }
        connection.request_update(true, area).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn receives_tigervncs_cursor_while_it_moves_the_pointer() {
    let mut connection = connect_to_tigervnc().await;
    let area = whole_screen(connection.desktop().width, connection.desktop().height);

    // Xvnc draws the pointer itself until the client has sent a PointerEvent.
    connection.request_update(false, area).await.unwrap();
    let first = next_matching(&mut connection, |e| {
        matches!(e, Event::Cursor(_) | Event::UpdateComplete)
    })
    .await;
    assert_eq!(first, Event::Cursor(None));

    connection.pointer_event(0, 200, 100).await.unwrap();
    let cursor = next_cursor(&mut connection, area).await.expect("a cursor");
    assert_eq!((cursor.width, cursor.height), (16, 16));
    assert_eq!((cursor.hotspot_x, cursor.hotspot_y), (7, 7));
    let alphas: Vec<u8> = cursor.rgba.iter().skip(3).step_by(4).copied().collect();
    assert_eq!(alphas.len(), 16 * 16);
    assert_eq!(alphas.iter().filter(|&&a| a == 255).count(), 176);
    assert_eq!(alphas.iter().filter(|&&a| a == 0).count(), 80);

    // Xvnc draws it again once something else moves the pointer more than a second after the
    // client's last PointerEvent. The centre is where a fresh Xvnc has it, for the other tests.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    exec_in_container("xdotool mousemove 512 384");
    assert_eq!(next_cursor(&mut connection, area).await, None);
}

fn desktop_size_config() -> ClientConfig {
    ClientConfig {
        desktop_size_requests: true,
        ..ClientConfig::default()
    }
}

async fn wait_until_it_takes_a_size(connection: &mut Connection<TcpStream>) {
    let area = whole_screen(connection.desktop().width, connection.desktop().height);
    connection.request_update(false, area).await.unwrap();
    next_matching(connection, |e| *e == Event::ServerTakesDesktopSize).await;
    next_matching(connection, |e| *e == Event::UpdateComplete).await;
}

/// Asks for `width` x `height`. Returns the sizes the desktop took up to the answer, and the answer.
async fn ask_for_size(
    connection: &mut Connection<TcpStream>,
    width: u16,
    height: u16,
) -> (Vec<(u16, u16)>, DesktopSizeAnswer) {
    let area = whole_screen(width, height);
    connection
        .request_desktop_size(width, height)
        .await
        .unwrap();
    connection.request_update(true, area).await.unwrap();
    let mut sizes = Vec::new();
    let mut answer = None;
    loop {
        match next_matching(connection, |_| true).await {
            Event::DesktopResized { width, height } => sizes.push((width, height)),
            Event::DesktopSizeAnswered(a) => answer = Some(a),
            Event::UpdateComplete => match answer {
                Some(answer) => return (sizes, answer),
                None => connection.request_update(true, area).await.unwrap(),
            },
            _ => {}
        }
    }
}

/// Runs `test` and then gives the server the size it had before, also where `test` panicked.
async fn with_the_size_put_back(test: impl Future<Output = ()> + Send + 'static) {
    let before = connect_to_tigervnc().await.desktop().clone();

    let outcome = tokio::spawn(test).await;

    let mut connection = connect_to_tigervnc_with(desktop_size_config()).await;
    let after = connection.desktop().clone();
    if (after.width, after.height) != (before.width, before.height) {
        wait_until_it_takes_a_size(&mut connection).await;
        let (_, answer) = ask_for_size(&mut connection, before.width, before.height).await;
        assert_eq!(answer, DesktopSizeAnswer::Done, "the size was not put back");
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn gives_tigervncs_desktop_another_size() {
    with_the_size_put_back(async {
        let mut connection = connect_to_tigervnc_with(desktop_size_config()).await;
        wait_until_it_takes_a_size(&mut connection).await;

        let (sizes, answer) = ask_for_size(&mut connection, 800, 600).await;

        assert_eq!(sizes, [(800, 600)]);
        assert_eq!(answer, DesktopSizeAnswer::Done);
        let mut frame = Framebuffer::new(800, 600, connection.pixel_format());
        let area = whole_screen(800, 600);
        connection.request_update(true, area).await.unwrap();
        read_update(&mut connection, &mut frame).await;
        assert_eq!((frame.width(), frame.height()), (800, 600));
        // Above and below the pointer, which Xvnc draws where it was, at (512, 384).
        let (_, pointer) = cursor_box(512, 384);
        assert!(matches_stipple(&frame, 0..800, 0..pointer.start));
        assert!(matches_stipple(&frame, 0..800, pointer.end..600));
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a running TigerVNC; set JUSTVNC_TIGERVNC_ADDR"]
async fn is_told_that_tigervnc_prohibits_a_size() {
    with_the_size_put_back(async {
        let mut connection = connect_to_tigervnc_with(ClientConfig {
            limits: Limits {
                max_framebuffer_width: 20000,
                ..Limits::default()
            },
            ..desktop_size_config()
        })
        .await;
        let before = connection.desktop().clone();
        wait_until_it_takes_a_size(&mut connection).await;

        let (sizes, answer) = ask_for_size(&mut connection, 20000, 600).await;

        assert_eq!(sizes, []);
        assert_eq!(answer, DesktopSizeAnswer::Prohibited);
        let after = connect_to_tigervnc().await.desktop().clone();
        assert_eq!((after.width, after.height), (before.width, before.height));
    })
    .await;
}

#[derive(Debug)]
struct CountingStream {
    stream: TcpStream,
    received: usize,
    /// What the client sent, readable also after the stream is gone.
    sent: Arc<Mutex<Vec<u8>>>,
}

impl CountingStream {
    async fn connect(addr: String) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            received: 0,
            sent: Arc::default(),
        }
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.received += buf.filled().len() - before;
        result
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.sent.lock().unwrap().extend(&buf[..written]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn receives_a_zrle_frame_from_tigervnc_when_only_zrle_is_chosen() {
    let addr = std::env::var("JUSTVNC_TIGERVNC_ADDR").expect("JUSTVNC_TIGERVNC_ADDR is not set");
    let stream = CountingStream::connect(addr).await;
    let config = ClientConfig {
        encodings: vec![Encoding::Zrle],
        cursor: false,
        ..ClientConfig::default()
    };
    let mut connection = connect(stream, config).await.unwrap();

    let frame = full_frame(&mut connection).await;

    assert_eq!((frame.width(), frame.height()), (1024, 768));
    let (cursor_xs, cursor_ys) = cursor_box(512, 384);
    assert!(matches_stipple(&frame, 0..1024, 0..cursor_ys.start));
    assert!(matches_stipple(&frame, 0..1024, cursor_ys.end..768));
    assert!(matches_stipple(
        &frame,
        0..cursor_xs.start,
        cursor_ys.clone()
    ));
    assert!(matches_stipple(&frame, cursor_xs.end..1024, cursor_ys));
    // RFC 6143 7.5.2: a server may answer in Raw whatever was asked for. Raw pixels alone would
    // take 1024 x 768 x 4 bytes.
    let received = connection.into_parts().0.received;
    assert!(received < 1024 * 768 * 4, "{received} bytes received");
}

/// TLS and VeNCrypt. JUSTVNC_TIGERVNC_TLS_ADDR is a container started with VNC_PASSWORD, TLS_USER
/// and XVNC_ARGS=-retro; its Xvnc offers X509Plain, X509Vnc and X509None, in that order.
/// JUSTVNC_TIGERVNC_AUTH_ADDR is one with TigerVNC's default SecurityTypes, `TLSVnc,VncAuth`.
#[cfg(feature = "tls")]
mod tls {
    use justvnc_client::tokio::{ConnectError, MaybeTls, UntrustedCertificate, connect_tls};
    use justvnc_client::{Encryption, Error, HandshakeError};

    use super::*;

    /// The user the container is started with (TLS_USER) in CI.
    const TIGERVNC_USER: &str = "justvnc";

    fn config(username: Option<&str>, password: Option<&str>) -> ClientConfig {
        ClientConfig {
            username: username.map(Into::into),
            password: password.map(Into::into),
            cursor: false,
            ..ClientConfig::default()
        }
    }

    async fn server_at(variable: &str) -> CountingStream {
        let addr = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
        CountingStream::connect(addr).await
    }

    struct Attempt {
        result: Result<Connection<MaybeTls<CountingStream>>, ConnectError>,
        sent: Vec<u8>,
    }

    /// Connects to the server `variable` names, taking its certificate or not.
    async fn attempt(variable: &str, config: ClientConfig, accept: bool) -> Attempt {
        let stream = server_at(variable).await;
        let sent = stream.sent.clone();
        let answer = |_: UntrustedCertificate| async move { accept };
        let attempt = connect_tls(stream, "127.0.0.1", config, answer);
        let result = tokio::time::timeout(Duration::from_secs(20), attempt)
            .await
            .expect("handshake timed out");
        let sent = sent.lock().unwrap().clone();
        Attempt { result, sent }
    }

    /// The types of the TLS records in `bytes` (RFC 8446 5.1: type, version, length).
    fn record_types(mut bytes: &[u8]) -> Vec<u8> {
        let mut types = Vec::new();
        while let Some((&[kind, _, _, high, low], rest)) = bytes.split_first_chunk() {
            types.push(kind);
            bytes = &rest[usize::from(u16::from_be_bytes([high, low]))..];
        }
        types
    }

    #[tokio::test]
    #[ignore = "needs TigerVNC with TLS_USER and XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_TLS_ADDR"]
    async fn receives_a_picture_over_each_certificate_subtype() {
        let (user, password) = (Some(TIGERVNC_USER), Some(TIGERVNC_PASSWORD));
        for (config, subtype) in [
            (config(None, None), 260u32),
            (config(None, password), 261),
            (config(user, password), 262),
        ] {
            let config = ClientConfig {
                encryption: Encryption::Require,
                ..config
            };

            let Attempt { result, sent } = attempt("JUSTVNC_TIGERVNC_TLS_ADDR", config, true).await;

            let mut connection = result.unwrap();
            assert!(connection.is_encrypted());
            assert_eq!(sent[15..19], subtype.to_be_bytes());
            let frame = full_frame(&mut connection).await;
            assert!(matches_stipple(&frame, 0..1024, 0..300), "{subtype}");
        }
    }

    /// Under TLS 1.3 the client sends ClientHello (22), ChangeCipherSpec (20) and, as application
    /// data (23), Finished. X509Plain's login would be one more record.
    const TLS_HANDSHAKE_ONLY: [u8; 3] = [22, 20, 23];

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with TLS_USER; set JUSTVNC_TIGERVNC_TLS_ADDR"]
    async fn sends_no_credential_where_the_certificate_is_refused() {
        let config = config(Some(TIGERVNC_USER), Some(TIGERVNC_PASSWORD));

        let Attempt { result, sent } = attempt("JUSTVNC_TIGERVNC_TLS_ADDR", config, false).await;

        assert!(
            matches!(result, Err(ConnectError::CertificateRefused)),
            "{result:?}"
        );
        assert_eq!(record_types(&sent[19..]), TLS_HANDSHAKE_ONLY);
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with TLS_USER; set JUSTVNC_TIGERVNC_TLS_ADDR"]
    async fn sends_no_credential_where_the_question_gets_no_answer() {
        let config = config(Some(TIGERVNC_USER), Some(TIGERVNC_PASSWORD));
        let stream = server_at("JUSTVNC_TIGERVNC_TLS_ADDR").await;
        let sent = stream.sent.clone();
        let (asked_tx, asked) = tokio::sync::oneshot::channel();
        let ask = |_| async move {
            asked_tx.send(()).unwrap();
            std::future::pending().await
        };
        let unanswered = async {
            asked.await.expect("not asked");
            tokio::time::sleep(Duration::from_secs(1)).await;
        };

        tokio::select! {
            result = connect_tls(stream, "127.0.0.1", config, ask) => panic!("{result:?}"),
            () = unanswered => {}
        }

        assert_eq!(
            record_types(&sent.lock().unwrap()[19..]),
            TLS_HANDSHAKE_ONLY
        );
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with TLS_USER; set JUSTVNC_TIGERVNC_TLS_ADDR"]
    async fn reports_why_tigervnc_rejected_a_user() {
        let config = config(Some(TIGERVNC_USER), Some("wrong-pw"));

        let Attempt { result, .. } = attempt("JUSTVNC_TIGERVNC_TLS_ADDR", config, true).await;

        let Err(ConnectError::Protocol(Error::Handshake(error))) = result else {
            panic!("expected a handshake error, got {result:?}");
        };
        assert_eq!(
            error,
            HandshakeError::SecurityFailed {
                reason: Some("Authentication failure: invalid password or username".into())
            }
        );
    }

    #[tokio::test]
    #[ignore = "needs TigerVNC with its default SecurityTypes; set JUSTVNC_TIGERVNC_AUTH_ADDR"]
    async fn logs_in_unencrypted_to_tigervncs_default_settings_unless_that_is_refused() {
        let config = config(None, Some(TIGERVNC_PASSWORD));

        let preferring = attempt("JUSTVNC_TIGERVNC_AUTH_ADDR", config.clone(), false).await;

        let connection = preferring.result.unwrap();
        assert!(!connection.is_encrypted());
        assert_eq!(connection.desktop().name.to_string_lossy(), "justvnc-test");
        let took_vncauth_in_vencrypt = b"RFB 003.008\n\x13\x00\x02\x00\x00\x00\x02";
        assert_eq!(preferring.sent[..19], took_vncauth_in_vencrypt[..]);

        let config = ClientConfig {
            encryption: Encryption::Require,
            ..config
        };
        let Attempt { result, sent } = attempt("JUSTVNC_TIGERVNC_AUTH_ADDR", config, false).await;

        let Err(ConnectError::Protocol(Error::Handshake(error))) = result else {
            panic!("expected a handshake error, got {result:?}");
        };
        assert_eq!(
            error,
            HandshakeError::EncryptionUnavailable {
                offered: vec![258, 2]
            }
        );
        assert_eq!(sent, took_vncauth_in_vencrypt[..15]);
    }
}
