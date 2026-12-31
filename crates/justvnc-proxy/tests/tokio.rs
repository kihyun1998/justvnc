//! justvnc's client role, through the Proxy, to justvnc's server role, all over TCP.
#![cfg(feature = "tokio")]

use std::cell::RefCell;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use justvnc_client::{ClientConfig, Event as ClientEvent};
use justvnc_proxy::tokio::{Ended, ProxyError, Target, serve};
use justvnc_proxy::{
    ClientMessage, CloseReason, Credentials, Error, Event, ForwardAll, HandshakeError, Password,
    PixelFormat, ProxyConfig, SecurityType, Tap, TargetFailure, Verdict,
};
use justvnc_server::{Framebuffer, Rect, ServerConfig};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, join, sink,
};
use tokio::net::{TcpListener, TcpStream};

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

/// A 16x8 pattern behind the Proxy, recording the keys that reach it.
#[derive(Default)]
struct Pattern {
    keys: Vec<(bool, u32)>,
    cut_text: Vec<justvnc_server::CutText>,
}

impl Framebuffer for Pattern {
    fn size(&self) -> (u16, u16) {
        (16, 8)
    }

    fn pixel_format(&self) -> PixelFormat {
        XRGB
    }

    fn read(&self, rect: Rect) -> Vec<u8> {
        (rect.y..rect.y + rect.height)
            .flat_map(|y| (rect.x..rect.x + rect.width).map(move |x| [7, y as u8, x as u8, 0]))
            .flatten()
            .collect()
    }

    fn key_event(&mut self, down: bool, keysym: u32) {
        self.keys.push((down, keysym));
    }

    fn cut_text(&mut self, text: justvnc_server::CutText) {
        self.cut_text.push(text);
    }
}

const WHOLE: Rect = Rect {
    x: 0,
    y: 0,
    width: 16,
    height: 8,
};

/// The Target: justvnc's server with its own password, "target-secret".
async fn target(listener: TcpListener, pattern: &mut Pattern) {
    let (stream, _) = listener.accept().await.unwrap();
    let config = ServerConfig {
        security: vec![SecurityType::VncAuth],
        ..ServerConfig::default()
    };
    let authenticate =
        |credentials: Credentials| async move { credentials.matches_password(b"target-secret") };
    let mut connection = justvnc_server::tokio::accept(stream, config, pattern, authenticate)
        .await
        .unwrap();
    while connection.serve(pattern).await.is_ok() {}
}

/// The Proxy: the Viewer authenticates with the one-time token "token123", and the Proxy logs
/// in to the Target with the Target's real password.
async fn proxy(listener: TcpListener, target: std::net::SocketAddr) -> Result<Ended, ProxyError> {
    proxy_with(listener, target, ForwardAll).await
}

async fn proxy_with(
    listener: TcpListener,
    target: std::net::SocketAddr,
    tap: impl Tap,
) -> Result<Ended, ProxyError> {
    let (stream, _) = listener.accept().await.unwrap();
    let config = ProxyConfig {
        security: vec![SecurityType::VncAuth],
        ..ProxyConfig::default()
    };
    let authenticate =
        |credentials: Credentials| async move { credentials.matches_password(b"token123") };
    let connect = || async move {
        let stream = TcpStream::connect(target)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Target {
            password: Some(Password::new("target-secret")),
            ..Target::new(stream, "127.0.0.1")
        })
    };
    serve(stream, config, tap, authenticate, connect).await
}

#[tokio::test]
async fn a_viewer_reaches_the_target_through_the_proxy() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let mut pattern = Pattern::default();

    let viewer = async {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let config = ClientConfig {
            password: Some(Password::new("token123")),
            ..ClientConfig::default()
        };
        let mut connection = justvnc_client::tokio::connect(stream, config)
            .await
            .unwrap();
        connection.request_update(false, WHOLE).await.unwrap();
        let mut pixels = None;
        loop {
            match connection.next_event().await.unwrap() {
                ClientEvent::Rectangle(r) => pixels = Some(r),
                ClientEvent::UpdateComplete => break,
                _ => {}
            }
        }
        connection.key_event(true, 0x61).await.unwrap();
        // Closing the Viewer ends the relay.
        drop(connection);
        pixels.unwrap()
    };
    // A Proxy that loses bytes leaves the Viewer waiting.
    let (_, proxied, rectangle) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            target(target_listener, &mut pattern),
            proxy(proxy_listener, target_address),
            viewer
        )
    })
    .await
    .expect("the session completes");

    assert_eq!(rectangle.pixels, Pattern::default().read(WHOLE));
    assert_eq!(pattern.keys, [(true, 0x61)]);
    assert_eq!(proxied.unwrap(), Ended::ViewerClosed);
}

#[tokio::test]
async fn a_viewer_is_told_when_the_target_cannot_be_reached() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();

    let proxy = async {
        let (stream, _) = proxy_listener.accept().await.unwrap();
        let connect = || async { Err::<Target<TcpStream>, _>("Target unreachable".into()) };
        serve(
            stream,
            ProxyConfig::default(),
            ForwardAll,
            |_| async { true },
            connect,
        )
        .await
    };
    let viewer = async {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        justvnc_client::tokio::connect(stream, ClientConfig::default())
            .await
            .map(|_| ())
    };
    let (proxied, connected) = tokio::join!(proxy, viewer);

    let refused = HandshakeError::SecurityFailed {
        reason: Some("Target unreachable".into()),
    };
    let Err(ProxyError::Protocol(Error::ViewerHandshake(proxy_saw))) = proxied else {
        panic!("{proxied:?}");
    };
    assert_eq!(proxy_saw, refused);
    let Err(justvnc_client::tokio::ConnectError::Protocol(viewer_saw)) = connected else {
        panic!("{connected:?}");
    };
    assert_eq!(viewer_saw, justvnc_client::Error::Handshake(refused));
}

/// Compiles only if `serve`'s future can go to `tokio::spawn` with closures that capture an
/// owned password, as a host serving many Viewers writes them.
#[allow(dead_code)]
fn serve_can_be_spawned(viewer: TcpStream, token: String, target_password: String) {
    let authenticate = move |credentials: Credentials| {
        let token = token.clone();
        async move { credentials.matches_password(token.as_bytes()) }
    };
    let connect = move || async move {
        let stream = TcpStream::connect("127.0.0.1:1")
            .await
            .map_err(|e| e.to_string())?;
        let target = Target {
            password: Some(Password::new(target_password)),
            ..Target::new(stream, "127.0.0.1")
        };
        Ok(target.judged_by(|identity| async move { identity.sha256() == &[0; 32] }))
    };
    tokio::spawn(serve(
        viewer,
        ProxyConfig::default(),
        ForwardAll,
        authenticate,
        connect,
    ));
}

/// A Tap that blocks clipboard text from the Viewer, ends the session at the second key, and
/// keeps the names of the events it is told.
#[derive(Default)]
struct Guard {
    keys: usize,
    events: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl Tap for Guard {
    fn viewer_message(&mut self, message: &ClientMessage) -> Verdict<ClientMessage> {
        match message {
            ClientMessage::CutText(_) => Verdict::Drop,
            ClientMessage::KeyEvent { .. } => {
                self.keys += 1;
                if self.keys == 2 {
                    Verdict::End("one key only".into())
                } else {
                    Verdict::Forward
                }
            }
            _ => Verdict::Forward,
        }
    }

    fn event(&mut self, event: &justvnc_proxy::Event) {
        let name = format!("{event:?}");
        self.events
            .borrow_mut()
            .push(name.split([' ', '{', '(']).next().unwrap().to_owned());
    }
}

#[tokio::test]
async fn the_tap_filters_and_ends_a_session_served_over_tcp() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let mut pattern = Pattern::default();
    let guard = Guard::default();
    let events = guard.events.clone();

    let viewer = async {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let config = ClientConfig {
            password: Some(Password::new("token123")),
            ..ClientConfig::default()
        };
        let mut connection = justvnc_client::tokio::connect(stream, config)
            .await
            .unwrap();
        connection.send_cut_text("secret").await.unwrap();
        connection.key_event(true, 0x61).await.unwrap();
        connection.key_event(false, 0x61).await.unwrap();
        // The Proxy ends the session and drops the Viewer's connection.
        while connection.next_event().await.is_ok() {}
    };
    let (_, proxied, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            target(target_listener, &mut pattern),
            proxy_with(proxy_listener, target_address, guard),
            viewer
        )
    })
    .await
    .expect("the session completes");

    assert_eq!(proxied.unwrap(), Ended::ByTap("one key only".into()));
    assert_eq!(
        pattern.keys,
        [(true, 0x61)],
        "the second key was never relayed"
    );
    assert_eq!(pattern.cut_text, [], "the clipboard text was dropped");
    assert_eq!(
        *events.borrow(),
        [
            "Authenticate",
            "ViewerAuthenticated",
            "TargetNeeded",
            "TargetConnected",
            "Closed"
        ]
    );
}

#[derive(Clone, Default)]
struct Events(Rc<RefCell<Vec<Event>>>);

impl Tap for Events {
    fn event(&mut self, event: &Event) {
        self.0.borrow_mut().push(event.clone());
    }
}

struct Reset;

impl AsyncRead for Reset {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

struct Outcome {
    result: Result<Ended, ProxyError>,
    events: Vec<Event>,
    viewer_got: Vec<u8>,
}

/// The reason the Tap was given, once and last.
fn closed(events: &[Event]) -> &CloseReason {
    let Some((Event::Closed { reason }, before)) = events.split_last() else {
        panic!("not closed: {events:?}");
    };
    assert!(
        !before.iter().any(|e| matches!(e, Event::Closed { .. })),
        "closed more than once: {events:?}"
    );
    reason
}

/// Version 3.8, security type 1 (None) and ClientInit.
const VIEWER: &[u8] = b"RFB 003.008\n\x01\x01";
/// What the Proxy sends that Viewer before it connects to the Target: its version, and None alone.
const TO_VIEWER: &[u8] = b"RFB 003.008\n\x01\x01";
/// A SecurityResult of 1, and the reason.
const TARGET_FAILED: &[u8] = b"\0\0\0\x01\0\0\0\x1fConnection to the Target failed";

async fn serve_streams(
    viewer: impl AsyncRead + AsyncWrite + Unpin,
    target: Result<impl AsyncRead + AsyncWrite + Unpin, String>,
) -> (Result<Ended, ProxyError>, Vec<Event>) {
    let events = Events::default();
    let served = serve(
        viewer,
        ProxyConfig::default(),
        events.clone(),
        |_| async { false },
        || async { target.map(|stream| Target::new(stream, "127.0.0.1")) },
    );
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), served)
        .await
        .expect("the session ends");
    (result, events.0.take())
}

async fn serve_one(viewer: &[u8], target: impl AsyncRead + AsyncWrite + Unpin) -> Outcome {
    let (mut stream, proxy) = duplex(4096);
    let viewer = async {
        let _ = stream.write_all(viewer).await;
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        got
    };
    let ((result, events), viewer_got) = tokio::join!(serve_streams(proxy, Ok(target)), viewer);
    Outcome {
        result,
        events,
        viewer_got,
    }
}

#[tokio::test]
async fn an_error_of_the_targets_stream_ends_the_login_as_any_other_failure() {
    let reading = join((&b"RFB 003.008\n"[..]).chain(Reset), sink());
    let (mut server, writing) = duplex(4096);
    server.write_all(b"RFB 003.008\n").await.unwrap();
    drop(server);

    for (outcome, kind) in [
        (
            serve_one(VIEWER, reading).await,
            std::io::ErrorKind::ConnectionReset,
        ),
        (
            serve_one(VIEWER, writing).await,
            std::io::ErrorKind::BrokenPipe,
        ),
    ] {
        let reason = std::io::Error::from(kind).to_string();
        let failure = Error::TargetLogin(TargetFailure::Io(reason));
        assert!(
            matches!(&outcome.result, Err(ProxyError::Protocol(e)) if *e == failure),
            "{:?}",
            outcome.result
        );
        assert_eq!(closed(&outcome.events), &CloseReason::Failed(failure));
        assert_eq!(outcome.viewer_got, [TO_VIEWER, TARGET_FAILED].concat());
    }
}

#[tokio::test]
async fn a_viewer_is_told_when_the_target_closes_during_the_login() {
    let target = join(&b"RFB 003.008\n"[..], sink());

    let outcome = serve_one(VIEWER, target).await;

    assert_eq!(outcome.result.unwrap(), Ended::TargetClosed);
    assert_eq!(closed(&outcome.events), &CloseReason::TargetClosed);
    assert_eq!(outcome.viewer_got, [TO_VIEWER, TARGET_FAILED].concat());
}

#[tokio::test]
async fn a_viewer_that_floods_a_proxy_waiting_for_the_target_is_cut_off() {
    let (_silent_target, target) = duplex(4096);
    let flood = [VIEWER, &[0; 128 * 1024]].concat();

    let outcome = serve_one(&flood, target).await;

    assert!(
        matches!(
            outcome.result,
            Err(ProxyError::Protocol(Error::TooMuchFromViewer))
        ),
        "{:?}",
        outcome.result
    );
    assert_eq!(
        closed(&outcome.events),
        &CloseReason::Failed(Error::TooMuchFromViewer)
    );
}

#[tokio::test]
async fn the_tap_is_told_why_a_viewer_that_breaks_the_handshake_is_cut_off() {
    let (_silent_target, target) = duplex(4096);

    // Security type 9, which was not offered.
    let outcome = serve_one(b"RFB 003.008\n\x09", target).await;

    let Err(ProxyError::Protocol(error @ Error::ViewerHandshake(_))) = outcome.result else {
        panic!("{:?}", outcome.result);
    };
    assert_eq!(closed(&outcome.events), &CloseReason::Failed(error));
}

/// ServerInit of a 1x1 desktop named "t".
const SERVER_INIT: &[u8] =
    b"\0\x01\0\x01\x20\x18\0\x01\0\xff\0\xff\0\xff\x10\x08\0\0\0\0\0\0\0\x01t";

/// The Target's version, None alone, a SecurityResult of 0 and ServerInit.
fn login() -> Vec<u8> {
    [&b"RFB 003.008\n\x01\x01\0\0\0\0"[..], SERVER_INIT].concat()
}

/// The names of the events, without what they carry.
fn names(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|event| {
            let shown = format!("{event:?}");
            shown.split([' ', '{', '(']).next().unwrap().to_owned()
        })
        .collect()
}

#[tokio::test]
async fn the_tap_is_told_of_an_error_of_the_viewers_stream() {
    let (silent, _open) = duplex(1);
    let (silent_target, _open_target) = duplex(4096);
    let (gone, _) = duplex(1);
    let mut room = [0; TO_VIEWER.len()];
    let login = login();
    let until_login = ["ViewerAuthenticated", "TargetNeeded", "Closed"];
    let after_login = [
        "ViewerAuthenticated",
        "TargetNeeded",
        "TargetConnected",
        "Closed",
    ];

    // The first write, the first read, the wait for the Target, and the SecurityResult after the
    // Target's login.
    let first_write = serve_streams(gone, Ok(duplex(1).0)).await;
    let first_read = serve_streams(join(Reset, sink()), Ok(duplex(1).0)).await;
    let waiting = serve_streams(join(VIEWER.chain(Reset), sink()), Ok(silent_target)).await;
    let connected = serve_streams(
        join(VIEWER.chain(silent), std::io::Cursor::new(&mut room[..])),
        Ok(join(&login[..], sink())),
    )
    .await;

    for ((result, events), kind, told) in [
        (
            first_write,
            std::io::ErrorKind::BrokenPipe,
            &until_login[2..],
        ),
        (
            first_read,
            std::io::ErrorKind::ConnectionReset,
            &until_login[2..],
        ),
        (
            waiting,
            std::io::ErrorKind::ConnectionReset,
            &until_login[..],
        ),
        (connected, std::io::ErrorKind::WriteZero, &after_login[..]),
    ] {
        let Err(ProxyError::Io(error)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(error.kind(), kind);
        assert_eq!(closed(&events), &CloseReason::ViewerLost(error.to_string()));
        assert_eq!(names(&events), told);
    }
}

#[tokio::test]
async fn the_tap_is_told_the_first_reason_where_the_viewers_stream_fails_too() {
    let mut room = [0; TO_VIEWER.len()];
    let viewer = join(VIEWER, std::io::Cursor::new(&mut room[..]));

    let refused = Err::<DuplexStream, _>("Target unreachable".into());
    let (result, events) = serve_streams(viewer, refused).await;

    let Err(ProxyError::Io(error)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
    assert_eq!(
        closed(&events),
        &CloseReason::Refused("Target unreachable".into())
    );
}

#[tokio::test]
async fn the_tap_is_told_of_an_error_of_the_targets_stream_after_the_login() {
    let login = login();
    let (before_client_init, _) = VIEWER.split_at(VIEWER.len() - 1);
    for (viewer, desktop) in [(VIEWER, SERVER_INIT), (before_client_init, &[])] {
        let target = join((&login[..]).chain(Reset), sink());

        let outcome = serve_one(viewer, target).await;

        let Err(ProxyError::Io(error)) = outcome.result else {
            panic!("{:?}", outcome.result);
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            closed(&outcome.events),
            &CloseReason::TargetLost(error.to_string())
        );
        // A SecurityResult of 0, and ServerInit for a Viewer that has sent ClientInit.
        assert_eq!(outcome.viewer_got, [TO_VIEWER, &[0; 4], desktop].concat());
    }
}

#[tokio::test]
async fn the_tap_is_told_of_a_target_that_takes_no_more_messages() {
    let (silent, _open) = duplex(1);
    let login = login();
    // Room for the login: the version, the security type and ClientInit.
    let mut room = [0; 12 + 1 + 1];
    let target = join(
        (&login[..]).chain(silent),
        std::io::Cursor::new(&mut room[..]),
    );
    // A KeyEvent.
    let viewer = [VIEWER, &[4, 1, 0, 0, 0, 0, 0, 0x61]].concat();

    let outcome = serve_one(&viewer, target).await;

    let Err(ProxyError::Io(error)) = outcome.result else {
        panic!("{:?}", outcome.result);
    };
    assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
    assert_eq!(
        closed(&outcome.events),
        &CloseReason::TargetLost(error.to_string())
    );
}
