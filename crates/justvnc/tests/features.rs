//! What each umbrella feature turns on in the role crates.

#[cfg(all(feature = "client", feature = "jpeg"))]
#[test]
fn jpeg_reaches_the_client_role() {
    let config = justvnc::client::ClientConfig::default();

    assert_eq!(config.jpeg_quality, Some(8));
}

#[cfg(all(feature = "decode", feature = "jpeg"))]
#[test]
fn jpeg_reaches_the_decoder() {
    use justvnc::decode::{DecodeError, Decoder};
    use justvnc::proto::{PixelFormat, Rect, encoding};

    let format = PixelFormat {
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
    let rect = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    // A Tight JPEG rectangle (control 0x90) holding 4 bytes that are not a JPEG: without the
    // feature it is refused as unsupported, with it the JPEG decoder rejects it as corrupt.
    let result = Decoder::new().decode(rect, encoding::TIGHT, &[0x90, 4, 1, 2, 3, 4], &format);

    assert!(matches!(result, Err(DecodeError::Corrupt(_))), "{result:?}");
}

#[cfg(all(feature = "record", feature = "client"))]
#[test]
fn client_with_record_turns_on_replay() {
    let recording = b"not a recording".as_slice();

    assert!(justvnc::record::Replay::new(recording).is_err());
}

#[cfg(feature = "frames")]
#[test]
fn frames_turns_on_the_exporter() {
    let config = justvnc::record::FramesConfig::default();

    assert_eq!(config.keyframe_interval, std::time::Duration::from_secs(60));
}

#[cfg(all(feature = "client", feature = "rsa-aes"))]
#[test]
fn rsa_aes_reaches_the_client_role() {
    use justvnc::client::{ClientConfig, ClientSession, Host};

    let host = Host {
        server_keys: true,
        ..Host::default()
    };
    let mut session = ClientSession::with_host(ClientConfig::default(), host);
    // A server that offers security types 1 (None) and 129.
    session.receive(b"RFB 003.008\n\x02\x01\x81").unwrap();

    assert_eq!(session.poll_transmit().unwrap(), b"RFB 003.008\n\x81");
}

#[cfg(all(feature = "client", feature = "ms-logon"))]
#[test]
fn ms_logon_reaches_the_client_role() {
    use justvnc::client::{ClientConfig, ClientSession};

    let mut session = ClientSession::new(ClientConfig {
        username: Some("justvnc".into()),
        password: Some("justvnc-secret".into()),
        ..ClientConfig::default()
    });
    // A server that offers security types 2 (VNC authentication) and 119.
    session.receive(b"RFB 003.008\n\x02\x02\x77").unwrap();

    assert_eq!(session.poll_transmit().unwrap(), b"RFB 003.008\n\x77");
}

#[cfg(all(feature = "client", feature = "tls"))]
#[tokio::test]
async fn tls_reaches_the_client_roles_tokio_driver() {
    use justvnc::client::ClientConfig;
    use justvnc::client::tokio::{ConnectError, connect_tls};

    let refuse = |_| async { false };
    let result = connect_tls(tokio::io::empty(), "", ClientConfig::default(), refuse).await;

    assert!(matches!(result, Err(ConnectError::InvalidServerName)));
}
