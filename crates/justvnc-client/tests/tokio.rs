//! The client role's tokio adapter over an in-memory stream.
#![cfg(feature = "tokio")]

mod common;

use std::time::Duration;

use common::{
    EXTENDED_CLIPBOARD, ONE_PIXEL, SERVER_CAPS, UNDECODABLE, UNSUPPORTED, encodings_in, in_time,
    one_pixel_events, undecodable, unsupported,
};
use justvnc_client::tokio::{
    ConnectError, Connection, RequestDesktopSizeError, SendCutTextError, SetContinuousUpdatesError,
    connect,
};
use justvnc_client::{
    ClientConfig, ContinuousUpdatesError, CutTextError, DesktopSizeError, Error, Event, Rect,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const TIGERVNC: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none.server.bin");

const CLIENT_CAPS: [u8; 16] = [
    6, 0, 0, 0, 0xff, 0xff, 0xff, 0xf8, 0x1f, 0, 0, 1, 0, 0, 0, 0,
];

const IN_FLIGHT: usize = CLIENT_CAPS.len() - 6;

async fn connected(capacity: usize) -> (Connection<DuplexStream>, DuplexStream) {
    connected_with(capacity, ClientConfig::default()).await
}

async fn connected_with(
    capacity: usize,
    config: ClientConfig,
) -> (Connection<DuplexStream>, DuplexStream) {
    let (client, mut server) = duplex(capacity);
    let handshake = async {
        let (mut from_client, mut to_client) = tokio::io::split(&mut server);
        let write = async { to_client.write_all(TIGERVNC).await.unwrap() };
        let read = async {
            // Version, security type and ClientInit, then SetEncodings with its count.
            let mut head = [0; 14 + 4];
            from_client.read_exact(&mut head).await.unwrap();
            let count = usize::from(u16::from_be_bytes([head[16], head[17]]));
            from_client
                .read_exact(&mut vec![0; 4 * count])
                .await
                .unwrap();
        };
        tokio::join!(write, read);
    };
    let (connection, ()) = tokio::join!(connect(client, config), handshake);
    (connection.unwrap(), server)
}

async fn cut_short_while_answering() -> (Connection<DuplexStream>, DuplexStream) {
    let (mut connection, mut server) = connected(IN_FLIGHT).await;
    let caps_sent = async {
        server.write_all(&SERVER_CAPS).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tokio::select! {
        event = connection.next_event() => panic!("the answer was not cut short: {event:?}"),
        () = caps_sent => {}
    }
    (connection, server)
}

async fn read<const N: usize>(server: &mut DuplexStream) -> [u8; N] {
    let mut bytes = [0; N];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut bytes))
        .await
        .expect("the bytes did not arrive")
        .unwrap();
    bytes
}

#[tokio::test]
async fn a_cancelled_next_event_loses_no_bytes_of_its_answer() {
    let (mut connection, mut server) = cut_short_while_answering().await;

    let (event, sent) = tokio::join!(connection.next_event(), read(&mut server));

    assert_eq!(sent, CLIENT_CAPS);
    assert_eq!(event.unwrap(), Event::ServerTakesUtf8);
}

#[tokio::test]
async fn the_rest_of_a_cut_answer_goes_before_the_next_message() {
    let (mut connection, mut server) = cut_short_while_answering().await;

    let (sent_key, sent) = tokio::join!(connection.key_event(true, 0x61), read::<24>(&mut server));

    sent_key.unwrap();
    assert_eq!(sent[..16], CLIENT_CAPS);
    assert_eq!(sent[16..], [4, 1, 0, 0, 0, 0, 0, 0x61]);
}

#[tokio::test]
async fn the_parts_of_a_connection_keep_the_rest_of_a_cut_answer() {
    let (connection, mut server) = cut_short_while_answering().await;

    let (_stream, mut session) = connection.into_parts();

    let written: [u8; IN_FLIGHT] = read(&mut server).await;
    let rest = session.poll_transmit().unwrap();
    assert_eq!([&written[..], &rest].concat(), CLIENT_CAPS);
}

#[tokio::test]
async fn text_too_long_for_the_server_is_not_sent_and_the_connection_goes_on() {
    let (mut connection, mut server) = connected(1024).await;
    // The caps of libvncserver 0.9.14, with a size of 4 instead of 1 MiB.
    let caps = [
        3, 0, 0, 0, 0xff, 0xff, 0xff, 0xf8, 0x17, 0, 0, 1, 0, 0, 0, 4,
    ];
    server.write_all(&caps).await.unwrap();
    assert_eq!(
        connection.next_event().await.unwrap(),
        Event::ServerTakesUtf8
    );
    assert_eq!(read(&mut server).await, CLIENT_CAPS);

    let refused = connection.send_cut_text("12345").await;

    assert!(
        matches!(
            refused,
            Err(SendCutTextError::NotSent(CutTextError::TooLong { max: 4 }))
        ),
        "{refused:?}"
    );
    connection.key_event(true, 0x61).await.unwrap();
    assert_eq!(read(&mut server).await, [4, 1, 0, 0, 0, 0, 0, 0x61]);
}

#[tokio::test]
async fn a_desktop_size_is_sent_once_the_server_takes_one() {
    let config = ClientConfig {
        desktop_size_requests: true,
        ..ClientConfig::default()
    };
    let (mut connection, mut server) = connected_with(1024, config).await;

    let refused = connection.request_desktop_size(800, 600).await;

    assert!(
        matches!(
            refused,
            Err(RequestDesktopSizeError::NotSent(
                DesktopSizeError::Unsupported
            ))
        ),
        "{refused:?}"
    );
    // One ExtendedDesktopSize rectangle (-308): the server's 1024x768, and no screens.
    let update = [
        0, 0, 0, 1, 0, 0, 0, 0, 4, 0, 3, 0, 0xff, 0xff, 0xfe, 0xcc, 0, 0, 0, 0,
    ];
    server.write_all(&update).await.unwrap();
    for event in [Event::UpdateStarted, Event::ServerTakesDesktopSize] {
        assert_eq!(connection.next_event().await.unwrap(), event);
    }

    connection.request_desktop_size(800, 600).await.unwrap();

    // Nothing was sent for the refused request, so these are the first bytes.
    assert_eq!(
        read(&mut server).await,
        [
            251, 0, 0x03, 0x20, 0x02, 0x58, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58,
            0, 0, 0, 0
        ]
    );
}

#[tokio::test]
async fn a_key_is_sent_with_its_position_once_the_server_takes_positions() {
    let config = ClientConfig {
        key_positions: true,
        ..ClientConfig::default()
    };
    let (mut connection, mut server) = connected_with(1024, config).await;

    connection
        .key_event_with_position(true, 0x79, 0x2c)
        .await
        .unwrap();
    assert_eq!(read(&mut server).await, [4, 1, 0, 0, 0, 0, 0, 0x79]);
    // One QEMU Extended Key Event rectangle (-258), which has no data.
    let update = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xfe, 0xfe];
    server.write_all(&update).await.unwrap();
    for event in [Event::UpdateStarted, Event::UpdateComplete] {
        assert_eq!(in_time(connection.next_event()).await.unwrap(), event);
    }

    connection
        .key_event_with_position(true, 0xff31, 0x72)
        .await
        .unwrap();
    // rfbproto: type 255, submessage 0, the down flag, the keysym and the position.
    assert_eq!(
        read(&mut server).await,
        [255, 0, 0, 1, 0, 0, 0xff, 0x31, 0, 0, 0, 0x72]
    );
}

/// rfbproto ServerFence with Request and BlockBefore set and an 8-byte payload, and its answer.
const SERVER_FENCE: [u8; 17] = [248, 0, 0, 0, 0x80, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8];
const CLIENT_FENCE: [u8; 17] = [248, 0, 0, 0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8];
const BELL: [u8; 1] = [2];

#[tokio::test]
async fn waiting_for_the_next_event_sends_a_fences_answer() {
    let (mut connection, mut server) = connected(1024).await;
    let server = async {
        for _ in 0..2 {
            // Nothing more comes until the answer is there.
            server.write_all(&BELL).await.unwrap();
            server.write_all(&SERVER_FENCE).await.unwrap();
            assert_eq!(read(&mut server).await, CLIENT_FENCE);
        }
        server.write_all(&SERVER_FENCE).await.unwrap();
        assert_eq!(read(&mut server).await, CLIENT_FENCE);
        server.write_all(&BELL).await.unwrap();
    };
    let host = async {
        for _ in 0..3 {
            assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
        }
    };

    tokio::join!(server, host);
}

#[tokio::test]
async fn a_fence_waits_until_the_host_waits_for_the_event_after_it() {
    let (mut connection, mut server) = connected(1024).await;
    server
        .write_all(&[&BELL[..], &BELL, &SERVER_FENCE].concat())
        .await
        .unwrap();

    let mut unanswered = [0; 1];
    for _ in 0..2 {
        assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
        let early = tokio::time::timeout(Duration::from_millis(50), server.read(&mut unanswered));
        assert!(early.await.is_err(), "answered early: {unanswered:?}");
    }

    let waiting = tokio::time::timeout(Duration::from_millis(50), connection.next_event());
    assert!(waiting.await.is_err(), "an event nobody sent");
    assert_eq!(read(&mut server).await, CLIENT_FENCE);
}

#[tokio::test]
async fn a_cancelled_wait_loses_no_byte_of_a_fences_answer() {
    let (mut connection, mut server) = connected(IN_FLIGHT).await;
    let send = async {
        server
            .write_all(&[&BELL[..], &SERVER_FENCE].concat())
            .await
            .unwrap();
    };
    let take = async {
        assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
        // More of the fence than fits in the stream at once may still be on its way.
        let cut = tokio::time::timeout(Duration::from_millis(50), connection.next_event());
        assert!(cut.await.is_err(), "the answer was not cut short");
    };
    tokio::join!(send, take);

    let answered = async {
        assert_eq!(read(&mut server).await, CLIENT_FENCE);
        server.write_all(&BELL).await.unwrap();
    };
    let (event, ()) = tokio::join!(in_time(connection.next_event()), answered);

    assert_eq!(event.unwrap(), Event::Bell);
}

#[tokio::test]
async fn continuous_updates_are_switched_once_the_server_has_them() {
    let (mut connection, mut server) = connected(1024).await;
    let area = Rect {
        x: 1,
        y: 2,
        width: 300,
        height: 400,
    };

    for refused in [
        connection.enable_continuous_updates(area).await,
        connection.disable_continuous_updates().await,
    ] {
        assert!(
            matches!(
                refused,
                Err(SetContinuousUpdatesError::NotSent(
                    ContinuousUpdatesError::Unsupported
                ))
            ),
            "{refused:?}"
        );
    }
    // EndOfContinuousUpdates.
    server.write_all(&[150]).await.unwrap();
    assert_eq!(
        in_time(connection.next_event()).await.unwrap(),
        Event::ServerHasContinuousUpdates
    );

    connection.enable_continuous_updates(area).await.unwrap();
    // Nothing was sent for the refused calls, so these are the first bytes.
    assert_eq!(
        read(&mut server).await,
        [150, 1, 0, 1, 0, 2, 0x01, 0x2c, 0x01, 0x90]
    );
    connection.disable_continuous_updates().await.unwrap();
    assert_eq!(read(&mut server).await, [150, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

/// Reads one SetEncodings (RFC 6143 7.5.2) and gives its list.
async fn read_encodings(server: &mut DuplexStream) -> Vec<i32> {
    let header: [u8; 4] = read(server).await;
    let mut message = header.to_vec();
    for _ in 0..u16::from_be_bytes([header[2], header[3]]) {
        message.extend(read::<4>(server).await);
    }
    encodings_in(&message)
}

#[tokio::test]
async fn the_clipboard_is_turned_on_and_off_while_connected() {
    let config = ClientConfig {
        clipboard: false,
        ..ClientConfig::default()
    };
    let (mut connection, mut server) = connected_with(1024, config).await;

    let refused = connection.send_cut_text("text").await;
    assert!(
        matches!(
            refused,
            Err(SendCutTextError::NotSent(CutTextError::ClipboardOff))
        ),
        "{refused:?}"
    );
    connection.set_clipboard(true).await.unwrap();
    // Nothing was sent for the refused text, so these are the first bytes.
    assert!(
        read_encodings(&mut server)
            .await
            .contains(&EXTENDED_CLIPBOARD)
    );
    server.write_all(&SERVER_CAPS).await.unwrap();
    assert_eq!(
        in_time(connection.next_event()).await.unwrap(),
        Event::ServerTakesUtf8
    );
    assert_eq!(read(&mut server).await, CLIENT_CAPS);

    connection.set_clipboard(false).await.unwrap();
    server
        .write_all(&[&SERVER_CAPS[..], &BELL].concat())
        .await
        .unwrap();
    assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
    connection.key_event(true, 0x61).await.unwrap();
    // Nothing was sent for the caps, so these are the first bytes.
    assert_eq!(read(&mut server).await, [4, 1, 0, 0, 0, 0, 0, 0x61]);
}

#[tokio::test]
async fn turning_the_clipboard_off_sends_the_answer_of_a_fence_that_waited_for_its_events() {
    let (mut connection, mut server) = connected(1024).await;
    // RFC 6143 7.6.4: ServerCutText "a", and then "b".
    let texts = [3, 0, 0, 0, 0, 0, 0, 1, b'a', 3, 0, 0, 0, 0, 0, 0, 1, b'b'];
    server
        .write_all(&[&texts[..], &SERVER_FENCE].concat())
        .await
        .unwrap();
    assert_eq!(
        in_time(connection.next_event()).await.unwrap(),
        Event::CutText("a".into())
    );

    connection.set_clipboard(false).await.unwrap();

    assert_eq!(read(&mut server).await, CLIENT_FENCE);
}

#[cfg(feature = "jpeg")]
#[tokio::test]
async fn another_jpeg_quality_is_asked_for_while_connected() {
    let (mut connection, mut server) = connected(1024).await;

    connection.set_jpeg_quality(Some(3)).await.unwrap();

    // rfbproto: quality levels run from -32 (0) to -23 (9).
    assert_eq!(read_encodings(&mut server).await.last(), Some(&-29));
}

#[tokio::test]
async fn the_start_of_an_update_is_reported_while_only_its_header_has_come() {
    let (mut connection, mut server) = connected(1024).await;
    let (header, rest) = ONE_PIXEL.split_at(4);
    let [started, pixel, complete] = one_pixel_events();

    server.write_all(header).await.unwrap();
    assert_eq!(in_time(connection.next_event()).await.unwrap(), started);

    server.write_all(rest).await.unwrap();
    for event in [pixel, complete] {
        assert_eq!(in_time(connection.next_event()).await.unwrap(), event);
    }
}

fn bad_data() -> [(&'static [u8], Vec<Event>, Error); 2] {
    [
        (UNDECODABLE, vec![Event::UpdateStarted], undecodable()),
        (UNSUPPORTED, vec![], unsupported()),
    ]
}

async fn assert_fails_for_good(connection: &mut Connection<DuplexStream>, expected: &Error) {
    for _ in 0..2 {
        let failed = in_time(connection.next_event()).await;
        assert!(
            matches!(&failed, Err(ConnectError::Protocol(e)) if e == expected),
            "{failed:?}"
        );
    }
}

#[tokio::test]
async fn an_error_comes_after_the_events_before_it_and_then_every_time() {
    for (bad, reported, expected) in bad_data() {
        let (mut connection, mut server) = connected(1024).await;
        server.write_all(&[ONE_PIXEL, bad].concat()).await.unwrap();

        for event in one_pixel_events().into_iter().chain(reported) {
            assert_eq!(in_time(connection.next_event()).await.unwrap(), event);
        }
        assert_fails_for_good(&mut connection, &expected).await;
    }
}

#[tokio::test]
async fn an_answer_a_closed_server_does_not_take_hides_no_event_and_no_error() {
    for (bad, reported, expected) in bad_data() {
        let (mut connection, mut server) = connected(1024).await;
        let sent = [&BELL[..], &SERVER_FENCE, &BELL, bad].concat();
        server.write_all(&sent).await.unwrap();
        drop(server);

        for event in [Event::Bell, Event::Bell].into_iter().chain(reported) {
            assert_eq!(in_time(connection.next_event()).await.unwrap(), event);
        }
        assert_fails_for_good(&mut connection, &expected).await;
    }
}

#[tokio::test]
async fn an_answer_a_closed_server_does_not_take_is_an_error_once_the_events_are_taken() {
    let (mut connection, mut server) = connected(1024).await;
    let sent = [&BELL[..], &SERVER_FENCE, &BELL].concat();
    server.write_all(&sent).await.unwrap();
    drop(server);

    for _ in 0..2 {
        assert_eq!(in_time(connection.next_event()).await.unwrap(), Event::Bell);
    }
    let failed = in_time(connection.next_event()).await;
    assert!(matches!(failed, Err(ConnectError::Io(_))), "{failed:?}");
}
