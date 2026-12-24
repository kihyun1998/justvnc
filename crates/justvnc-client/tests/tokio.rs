//! The client role's tokio adapter over an in-memory stream.
#![cfg(feature = "tokio")]

use std::time::Duration;

use justvnc_client::tokio::{Connection, connect};
use justvnc_client::{ClientConfig, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const TIGERVNC: &[u8] = include_bytes!("fixtures/tigervnc-3.8-none.server.bin");

/// rfbproto Extended Clipboard *caps*: text, every action, and no text unasked.
const SERVER_CAPS: [u8; 16] = [
    3, 0, 0, 0, 0xff, 0xff, 0xff, 0xf8, 0x1f, 0, 0, 1, 0, 0, 0, 0,
];
const CLIENT_CAPS: [u8; 16] = [
    6, 0, 0, 0, 0xff, 0xff, 0xff, 0xf8, 0x1f, 0, 0, 1, 0, 0, 0, 0,
];

const IN_FLIGHT: usize = CLIENT_CAPS.len() - 6;

async fn cut_short_while_answering() -> (Connection<DuplexStream>, DuplexStream) {
    let (client, mut server) = duplex(IN_FLIGHT);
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
    let (connection, ()) = tokio::join!(connect(client, ClientConfig::default()), handshake);
    let mut connection = connection.unwrap();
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
