//! Connects to a real VNC server. Run with `--features tls,rsa-aes -- --ignored --test-threads=1`,
//! JUSTVNC_TIGERVNC_ADDR pointing at the container in `interop/tigervnc` and
//! JUSTVNC_TIGERVNC_EXEC the command that runs a program inside it (e.g. `docker exec tigervnc`).
//! JUSTVNC_TIGERVNC_RSA_EXEC is that command for the container with an RSA key.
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

async fn server_at(variable: &str) -> TcpStream {
    let addr = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    TcpStream::connect(addr).await.unwrap()
}

async fn connect_to_tigervnc() -> Connection<TcpStream> {
    connect_to_tigervnc_with(ClientConfig::default()).await
}

async fn connect_to_tigervnc_with(config: ClientConfig) -> Connection<TcpStream> {
    let stream = server_at("JUSTVNC_TIGERVNC_ADDR").await;
    connect(stream, config).await.unwrap()
}

/// Runs `command` with `sh -c` inside the TigerVNC container, on its X display.
fn exec_in_container(command: &str) -> Vec<u8> {
    exec_with("JUSTVNC_TIGERVNC_EXEC", command)
}

/// As [`exec_in_container`], in the container that `variable` holds the command for.
fn exec_with(variable: &str, command: &str) -> Vec<u8> {
    let exec = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    let mut parts = exec.split_whitespace();
    let program = parts
        .next()
        .unwrap_or_else(|| panic!("{variable} is empty"));
    let output = std::process::Command::new(program)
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
    matching_within(Duration::from_secs(10), connection, wanted)
        .await
        .expect("event did not arrive in time")
}

async fn matching_within<S: AsyncRead + AsyncWrite + Unpin>(
    limit: Duration,
    connection: &mut Connection<S>,
    wanted: impl Fn(&Event) -> bool,
) -> Option<Event> {
    let matching = async {
        loop {
            let event = connection.next_event().await.unwrap();
            if wanted(&event) {
                return event;
            }
        }
    };
    tokio::time::timeout(limit, matching).await.ok()
}

#[tokio::test]
#[ignore = "needs a running TigerVNC; set JUSTVNC_TIGERVNC_ADDR"]
async fn connects_to_tigervnc_and_reports_its_desktop() {
    let stream = server_at("JUSTVNC_TIGERVNC_ADDR").await;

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
/// The user of the containers that have one (TLS_USER, RSA_USER) in CI.
#[cfg(any(feature = "tls", feature = "rsa-aes"))]
const TIGERVNC_USER: &str = "justvnc";

#[tokio::test]
#[ignore = "needs a running TigerVNC with VNC_PASSWORD; set JUSTVNC_TIGERVNC_AUTH_ADDR"]
async fn authenticates_to_tigervnc_with_a_password() {
    let stream = server_at("JUSTVNC_TIGERVNC_AUTH_ADDR").await;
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
    let stream = server_at("JUSTVNC_TIGERVNC_ADDR").await;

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

async fn keys_x_sees(press: impl Future<Output = ()>) -> String {
    exec_in_container(
        "rm -f /tmp/justvnc-xev.log; (timeout 5 xev -root -event keyboard > /tmp/justvnc-xev.log 2>&1 &)",
    );
    tokio::time::sleep(Duration::from_millis(700)).await;

    press.await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    String::from_utf8(exec_in_container("cat /tmp/justvnc-xev.log")).unwrap()
}

fn assert_pressed_and_released(log: &str, key: &str) {
    assert!(
        log.contains("KeyPress") && log.contains("KeyRelease"),
        "{log}"
    );
    assert_eq!(log.matches(key).count(), 2, "{log}");
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn sends_key_events_x_sees() {
    let mut connection = connect_to_tigervnc().await;

    let log = keys_x_sees(async {
        connection.key_event(true, 0x6a).await.unwrap();
        connection.key_event(false, 0x6a).await.unwrap();
    })
    .await;

    assert_pressed_and_released(&log, "keysym 0x6a, j");
}

#[tokio::test]
#[ignore = "needs TigerVNC started with XVNC_ARGS=-RawKeyboard=1; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn sends_key_positions_x_goes_by() {
    let config = ClientConfig {
        key_positions: true,
        ..ClientConfig::default()
    };
    let mut connection = connect_to_tigervnc_with(config).await;
    // TigerVNC says that it takes positions in the first update.
    full_frame(&mut connection).await;

    let log = keys_x_sees(async {
        for down in [true, false] {
            connection
                .key_event_with_position(down, 0x79, 0x2c)
                .await
                .unwrap();
        }
    })
    .await;

    // 0x79 is the keysym of y. The key at 0x2c is z on Xvnc's US layout, where X's keycode for it is
    // 0x2c + 8.
    assert_pressed_and_released(&log, "keycode 52 (keysym 0x7a, z)");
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

/// Runs `test` and then `clean_up`, also where `test` panicked.
async fn then_clean_up(
    test: impl Future<Output = ()> + Send + 'static,
    clean_up: impl Future<Output = ()>,
) {
    let outcome = tokio::spawn(test).await;
    clean_up.await;
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// Runs `test` and then gives the server the size it had before, also where `test` panicked.
async fn with_the_size_put_back(test: impl Future<Output = ()> + Send + 'static) {
    let before = connect_to_tigervnc().await.desktop().clone();

    then_clean_up(test, async {
        let mut connection = connect_to_tigervnc_with(desktop_size_config()).await;
        let after = connection.desktop().clone();
        if (after.width, after.height) != (before.width, before.height) {
            wait_until_it_takes_a_size(&mut connection).await;
            let (_, answer) = ask_for_size(&mut connection, before.width, before.height).await;
            assert_eq!(answer, DesktopSizeAnswer::Done, "the size was not put back");
        }
    })
    .await;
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

/// Runs `test` with an xlogo window started with `options`, and then closes the window, also where
/// `test` panicked.
async fn with_a_window(options: &str, test: impl Future<Output = ()> + Send + 'static) {
    exec_in_container(&format!(
        "(timeout 60 xlogo {options} >/dev/null 2>&1 &); \
         timeout 10 xdotool search --sync --onlyvisible --class xlogo"
    ));

    then_clean_up(test, async {
        exec_in_container(
            "xdotool search --class xlogo windowkill; \
             for i in $(seq 50); do xdotool search --class xlogo || exit 0; sleep 0.1; done; exit 1",
        );
    })
    .await;
}

fn move_window(x: u16) {
    exec_in_container(&format!(
        "xdotool search --onlyvisible --class xlogo windowmove {x} 8"
    ));
}

async fn no_update_comes(connection: &mut Connection<TcpStream>) {
    let limit = Duration::from_secs(1);
    let update = matching_within(limit, connection, |e| *e == Event::UpdateComplete).await;
    assert_eq!(update, None, "an update nobody asked for");
}

#[tokio::test]
#[ignore = "needs TigerVNC; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn receives_updates_from_tigervnc_without_asking_while_they_are_continuous() {
    with_a_window("-geometry 40x40+8+8", async {
        let mut connection = connect_to_tigervnc().await;
        let area = whole_screen(connection.desktop().width, connection.desktop().height);
        next_matching(&mut connection, |e| *e == Event::ServerHasContinuousUpdates).await;
        full_frame(&mut connection).await;
        move_window(60);
        no_update_comes(&mut connection).await;

        connection.enable_continuous_updates(area).await.unwrap();
        for x in [120, 180, 240] {
            move_window(x);
            next_matching(&mut connection, |e| *e == Event::UpdateComplete).await;
        }

        connection.disable_continuous_updates().await.unwrap();
        next_matching(&mut connection, |e| *e == Event::ContinuousUpdatesEnded).await;
        move_window(300);
        no_update_comes(&mut connection).await;
        connection.request_update(true, area).await.unwrap();
        next_matching(&mut connection, |e| *e == Event::UpdateComplete).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "needs TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR and JUSTVNC_TIGERVNC_EXEC"]
async fn captures_a_frame_with_a_wide_area_of_one_colour() {
    with_the_size_put_back(async {
        let mut connection = connect_to_tigervnc_with(desktop_size_config()).await;
        wait_until_it_takes_a_size(&mut connection).await;
        let (_, answer) = ask_for_size(&mut connection, 3840, 2160).await;
        assert_eq!(answer, DesktopSizeAnswer::Done);

        let window = "-geometry 3000x1000+0+800 -bw 0 -fg navy -bg navy";
        with_a_window(window, async {
            let mut connection = connect_to_tigervnc().await;
            let mut frame = Framebuffer::new(3840, 2160, connection.pixel_format());
            let area = whole_screen(3840, 2160);
            connection.request_update(false, area).await.unwrap();
            let mut widest = 0;
            loop {
                let event = next_matching(&mut connection, |_| true).await;
                frame.apply(&event);
                match event {
                    Event::Rectangle(r) => widest = widest.max(r.rect.width),
                    Event::UpdateComplete => break,
                    _ => {}
                }
            }

            assert!(widest > 2048, "the widest rectangle was {widest}");
            let (rows, _) = frame.pixels().as_chunks::<{ 3840 * 4 }>();
            for row in rows.iter().skip(800).take(1000) {
                let (window, _) = row[..3000 * 4].as_chunks::<4>();
                assert!(window.iter().all(|p| p[..3] == [0x80, 0, 0]));
            }
            assert!(matches_stipple(&frame, 3000..3840, 0..2160));
            assert!(matches_stipple(&frame, 0..3840, 1800..2160));
        })
        .await;
    })
    .await;
}

#[derive(Debug)]
struct ObservedStream<S = TcpStream> {
    stream: S,
    received: usize,
    /// What the client sent, readable also after the stream is gone.
    sent: Arc<Mutex<Vec<u8>>>,
}

impl<S> ObservedStream<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            received: 0,
            sent: Arc::default(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedStream<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedStream<S> {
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

/// What `login` ended with, and what the client had sent over its [`ObservedStream`] by then.
#[cfg(any(feature = "tls", feature = "rsa-aes", feature = "ms-logon"))]
async fn result_and_sent<T>(login: impl Future<Output = T>, sent: &Mutex<Vec<u8>>) -> (T, Vec<u8>) {
    let result = tokio::time::timeout(Duration::from_secs(20), login)
        .await
        .expect("handshake timed out");
    (result, sent.lock().unwrap().clone())
}

#[tokio::test]
#[ignore = "needs a running TigerVNC started with XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_ADDR"]
async fn receives_a_zrle_frame_from_tigervnc_when_only_zrle_is_chosen() {
    let stream = ObservedStream::new(server_at("JUSTVNC_TIGERVNC_ADDR").await);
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
    use justvnc_client::tokio::{ConnectError, MaybeTls, UntrustedIdentity, connect_tls};
    use justvnc_client::{Encryption, Error, HandshakeError};

    use super::*;

    fn config(username: Option<&str>, password: Option<&str>) -> ClientConfig {
        ClientConfig {
            username: username.map(Into::into),
            password: password.map(Into::into),
            cursor: false,
            ..ClientConfig::default()
        }
    }

    struct Attempt {
        result: Result<Connection<MaybeTls<ObservedStream>>, ConnectError>,
        sent: Vec<u8>,
    }

    /// Connects to the server `variable` names, taking its certificate or not.
    async fn attempt(variable: &str, config: ClientConfig, accept: bool) -> Attempt {
        let stream = ObservedStream::new(server_at(variable).await);
        let sent = stream.sent.clone();
        let answer = |_: UntrustedIdentity| async move { accept };
        let attempt = connect_tls(stream, "127.0.0.1", config, answer);
        let (result, sent) = result_and_sent(attempt, &sent).await;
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
        let stream = ObservedStream::new(server_at("JUSTVNC_TIGERVNC_TLS_ADDR").await);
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

/// RSA-AES. JUSTVNC_TIGERVNC_RSA_ADDR is a container started with VNC_PASSWORD, RSA_USER and
/// XVNC_ARGS=-retro; its Xvnc offers types 6, 130, 5 and 129.
#[cfg(feature = "rsa-aes")]
mod rsa_aes {
    use justvnc_client::tokio::{ConnectError, connect_rsa_aes};
    use justvnc_client::{Encryption, Error, HandshakeError, ServerKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, copy_bidirectional, duplex};

    use super::*;

    fn config(password: &str, encryption: Encryption) -> ClientConfig {
        ClientConfig {
            username: Some(TIGERVNC_USER.into()),
            password: Some(password.into()),
            encryption,
            cursor: false,
            ..ClientConfig::default()
        }
    }

    /// TigerVNC as if it offered `security_types` alone, since the client's preference would
    /// otherwise choose 129 every time.
    async fn offering_only(security_types: &'static [u8]) -> DuplexStream {
        let mut server = server_at("JUSTVNC_TIGERVNC_RSA_ADDR").await;
        let (client, mut relay) = duplex(1 << 16);
        tokio::spawn(async move {
            let mut version = [0; 12];
            server.read_exact(&mut version).await.unwrap();
            relay.write_all(&version).await.unwrap();
            relay.read_exact(&mut version).await.unwrap();
            server.write_all(&version).await.unwrap();
            let mut offered = vec![0; usize::from(server.read_u8().await.unwrap())];
            server.read_exact(&mut offered).await.unwrap();
            assert!(
                security_types.iter().all(|t| offered.contains(t)),
                "{offered:?}"
            );
            let count = u8::try_from(security_types.len()).unwrap();
            let list = [&[count], security_types].concat();
            relay.write_all(&list).await.unwrap();
            // Fails where either side closes while the other still sends.
            let _ = copy_bidirectional(&mut relay, &mut server).await;
        });
        client
    }

    struct Attempt<S> {
        result: Result<Connection<ObservedStream<S>>, ConnectError>,
        sent: Vec<u8>,
        asked: bool,
    }

    async fn attempt<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        config: ClientConfig,
        accept: bool,
    ) -> Attempt<S> {
        let stream = ObservedStream::new(stream);
        let sent = stream.sent.clone();
        let mut asked = false;
        let answer = |key: ServerKey| {
            asked = true;
            async move {
                assert_eq!(key.encoded[..4], 2048u32.to_be_bytes());
                accept
            }
        };
        let attempt = connect_rsa_aes(stream, config, answer);
        let (result, sent) = result_and_sent(attempt, &sent).await;
        Attempt {
            result,
            sent,
            asked,
        }
    }

    #[tokio::test]
    #[ignore = "needs TigerVNC with RSA_USER and XVNC_ARGS=-retro; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn receives_a_picture_with_each_type() {
        for (security_type, encryption, encrypted) in [
            (&[5], Encryption::Require, true),
            (&[129], Encryption::Require, true),
            (&[6], Encryption::Prefer, false),
            (&[130], Encryption::Prefer, false),
        ] {
            let stream = offering_only(security_type).await;
            let config = config(TIGERVNC_PASSWORD, encryption);

            let Attempt { result, sent, .. } = attempt(stream, config, true).await;

            let mut connection = result.unwrap();
            assert_eq!(connection.is_encrypted(), encrypted, "{security_type:?}");
            assert_eq!(sent[12..13], *security_type);
            assert_eq!(connection.desktop().name.to_string_lossy(), "justvnc-test");
            let frame = full_frame(&mut connection).await;
            assert!(
                matches_stipple(&frame, 0..1024, 0..300),
                "{security_type:?}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "needs TigerVNC with RSA_USER; set JUSTVNC_TIGERVNC_RSA_ADDR and JUSTVNC_TIGERVNC_RSA_EXEC"]
    async fn sends_clipboard_text_longer_than_one_encrypted_message() {
        for security_type in [&[129], &[5]] {
            let stream = offering_only(security_type).await;
            let config = config(TIGERVNC_PASSWORD, Encryption::Require);
            let mut connection = attempt(stream, config, true).await.result.unwrap();
            let numbers: Vec<String> = (0..4000).map(|n| n.to_string()).collect();
            let text = format!("{security_type:?} {}", numbers.join(" "));

            connection.send_cut_text(&text).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;

            let pasted = exec_with("JUSTVNC_TIGERVNC_RSA_EXEC", "xsel -o -b");
            assert_eq!(String::from_utf8(pasted).unwrap(), text);
            let sent = connection.into_parts().0.sent.lock().unwrap().len();
            assert!(sent > text.len(), "sent compressed, in {sent} bytes");
        }
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with RSA_USER; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn chooses_the_strongest_type_that_encrypts_the_session() {
        let stream = server_at("JUSTVNC_TIGERVNC_RSA_ADDR").await;
        let config = config(TIGERVNC_PASSWORD, Encryption::Prefer);

        let Attempt { result, sent, .. } = attempt(stream, config, true).await;

        assert!(result.unwrap().is_encrypted());
        assert_eq!(sent[12], 129);
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with RSA_USER; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn sends_nothing_after_a_refused_key() {
        let stream = server_at("JUSTVNC_TIGERVNC_RSA_ADDR").await;
        let config = config(TIGERVNC_PASSWORD, Encryption::Prefer);

        let attempt = attempt(stream, config, false).await;

        assert!(
            matches!(attempt.result, Err(ConnectError::ServerKeyRefused)),
            "{:?}",
            attempt.result
        );
        assert!(attempt.asked);
        assert_eq!(attempt.sent, b"RFB 003.008\n\x81");
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with RSA_USER; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn reports_that_tigervnc_rejected_the_password() {
        for security_type in [&[5], &[129], &[6], &[130]] {
            let stream = offering_only(security_type).await;
            let config = config("wrong-pw", Encryption::Prefer);

            let Attempt { result, .. } = attempt(stream, config, true).await;

            let Err(ConnectError::Protocol(Error::Handshake(error))) = result else {
                panic!("expected a handshake error, got {result:?}");
            };
            let HandshakeError::SecurityFailed {
                reason: Some(reason),
            } = error
            else {
                panic!("{error:?}");
            };
            assert!(reason.starts_with("Authentication failure"), "{reason}");
        }
    }

    #[tokio::test]
    #[ignore = "needs a running TigerVNC with RSA_USER; set JUSTVNC_TIGERVNC_RSA_ADDR"]
    async fn refuses_a_server_that_would_not_encrypt_the_session() {
        let stream = offering_only(&[130, 6]).await;
        let config = config(TIGERVNC_PASSWORD, Encryption::Require);

        let attempt = attempt(stream, config, true).await;

        let Err(ConnectError::Protocol(Error::Handshake(error))) = attempt.result else {
            panic!("expected a handshake error, got {:?}", attempt.result);
        };
        let offered = vec![130, 6];
        assert_eq!(error, HandshakeError::EncryptionUnavailable { offered });
        assert!(!attempt.asked);
        assert_eq!(attempt.sent, b"RFB 003.008\n");
    }
}

/// MS-Logon, against UltraVNC servers with `MSLogonRequired=1`: JUSTVNC_ULTRAVNC_IV_ADDR is one of
/// 1.8.3.2 or later, JUSTVNC_ULTRAVNC_III_ADDR one of 1.8.2.3 to 1.8.3.1, and
/// JUSTVNC_ULTRAVNC_II_ADDR an older one. JUSTVNC_ULTRAVNC_USERNAME and JUSTVNC_ULTRAVNC_PASSWORD are
/// a Windows account that may log in to all of them.
#[cfg(feature = "ms-logon")]
mod ultravnc {
    use justvnc_client::tokio::ConnectError;
    use justvnc_client::{Error, HandshakeError};

    use super::*;

    fn account(variable: &str) -> String {
        std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"))
    }

    async fn log_in(
        server: &str,
        password: &str,
    ) -> (Result<Connection<ObservedStream>, ConnectError>, Option<u8>) {
        let stream = ObservedStream::new(server_at(server).await);
        let sent = stream.sent.clone();
        let config = ClientConfig {
            username: Some(account("JUSTVNC_ULTRAVNC_USERNAME")),
            password: Some(password.into()),
            allow_ms_logon_ii: true,
            ..ClientConfig::default()
        };
        let (result, sent) = result_and_sent(connect(stream, config), &sent).await;
        (result, sent.get(12).copied())
    }

    async fn receives_a_picture(server: &str, security_type: u8) {
        let password = account("JUSTVNC_ULTRAVNC_PASSWORD");

        let (result, chosen) = log_in(server, &password).await;

        let mut connection = result.unwrap();
        assert_eq!(chosen, Some(security_type));
        assert!(!connection.is_encrypted());
        let desktop = connection.desktop().clone();
        let (width, height) = (usize::from(desktop.width), usize::from(desktop.height));
        connection
            .request_update(false, whole_screen(desktop.width, desktop.height))
            .await
            .unwrap();
        let mut missing = vec![true; width * height];
        let picture = async {
            while missing.contains(&true) {
                match connection.next_event().await.unwrap() {
                    Event::Rectangle(r) => {
                        let (x, y) = (usize::from(r.rect.x), usize::from(r.rect.y));
                        for row in y..y + usize::from(r.rect.height) {
                            missing[row * width + x..][..usize::from(r.rect.width)].fill(false);
                        }
                    }
                    Event::UpdateComplete => connection
                        .request_update(true, whole_screen(desktop.width, desktop.height))
                        .await
                        .unwrap(),
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), picture)
            .await
            .expect("no full picture in time");
    }

    async fn reports_a_wrong_password(server: &str, security_type: u8) {
        let (result, chosen) = log_in(server, "wrong-pw").await;

        assert_eq!(chosen, Some(security_type));
        let Err(ConnectError::Protocol(Error::Handshake(HandshakeError::SecurityFailed {
            reason: Some(reason),
        }))) = result
        else {
            panic!("expected a refusal with a reason, got {result:?}");
        };
        println!("the server's reason: {reason}");
        assert!(!reason.is_empty());
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC 1.8.3.2 or later; set JUSTVNC_ULTRAVNC_IV_ADDR and the account"]
    async fn receives_a_picture_with_iv() {
        receives_a_picture("JUSTVNC_ULTRAVNC_IV_ADDR", 119).await;
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC 1.8.2.3 to 1.8.3.1; set JUSTVNC_ULTRAVNC_III_ADDR and the account"]
    async fn receives_a_picture_with_iii() {
        receives_a_picture("JUSTVNC_ULTRAVNC_III_ADDR", 118).await;
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC before 1.8.2.3; set JUSTVNC_ULTRAVNC_II_ADDR and the account"]
    async fn receives_a_picture_with_ii() {
        receives_a_picture("JUSTVNC_ULTRAVNC_II_ADDR", 113).await;
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC 1.8.3.2 or later; set JUSTVNC_ULTRAVNC_IV_ADDR and the account"]
    async fn reports_a_wrong_password_with_iv() {
        reports_a_wrong_password("JUSTVNC_ULTRAVNC_IV_ADDR", 119).await;
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC 1.8.2.3 to 1.8.3.1; set JUSTVNC_ULTRAVNC_III_ADDR and the account"]
    async fn reports_a_wrong_password_with_iii() {
        reports_a_wrong_password("JUSTVNC_ULTRAVNC_III_ADDR", 118).await;
    }

    #[tokio::test]
    #[ignore = "needs UltraVNC before 1.8.2.3; set JUSTVNC_ULTRAVNC_II_ADDR and the account"]
    async fn reports_a_wrong_password_with_ii() {
        reports_a_wrong_password("JUSTVNC_ULTRAVNC_II_ADDR", 113).await;
    }
}
