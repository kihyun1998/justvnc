//! Every public error type is a `std::error::Error` with a readable message.
#![cfg(all(
    feature = "client",
    feature = "server",
    feature = "proxy",
    feature = "decode",
    feature = "tokio"
))]

use std::error::Error;

use justvnc::client::tokio::{
    ConnectError, RequestDesktopSizeError, SendCutTextError, SetContinuousUpdatesError,
};
use justvnc::client::{ContinuousUpdatesError, CutTextError, DesktopSizeError};
use justvnc::decode::DecodeError;
use justvnc::proto::{CutText, HandshakeError, MessageError, PixelFormat, ProtocolVersion, Rect};
use justvnc::proxy::TargetFailure;
use justvnc::proxy::tokio::ProxyError;
use justvnc::server::tokio::ServeError;

fn is_error<E: Error + Send + Sync + 'static>() {}

#[test]
fn every_error_type_is_a_std_error_that_can_cross_threads() {
    is_error::<HandshakeError>();
    is_error::<MessageError>();
    is_error::<justvnc::proto::NotLatin1>();
    is_error::<justvnc::proto::AlteredMessage>();
    is_error::<DecodeError>();
    is_error::<justvnc::client::Error>();
    is_error::<ConnectError>();
    is_error::<CutTextError>();
    is_error::<SendCutTextError>();
    is_error::<DesktopSizeError>();
    is_error::<RequestDesktopSizeError>();
    is_error::<ContinuousUpdatesError>();
    is_error::<SetContinuousUpdatesError>();
    is_error::<justvnc::server::Error>();
    is_error::<ServeError>();
    is_error::<justvnc::proxy::Error>();
    is_error::<TargetFailure>();
    is_error::<ProxyError>();
    is_error::<justvnc::proto::InvalidRsaKey>();
}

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

#[test]
fn says_what_happened() {
    let cases: Vec<(Box<dyn Error>, &str)> = vec![
        (
            Box::new(HandshakeError::MalformedVersion),
            "the peer's ProtocolVersion message is malformed",
        ),
        (
            Box::new(HandshakeError::UnsupportedClientVersion {
                client: ProtocolVersion { major: 5, minor: 0 },
            }),
            "the client asked for RFB 5.0, which is not supported",
        ),
        (
            Box::new(HandshakeError::PasswordRequired),
            "the server requires a password and none is set",
        ),
        (
            Box::new(HandshakeError::UnexpectedSecurityType { value: 9 }),
            "unexpected security type 9",
        ),
        (
            Box::new(HandshakeError::NoSupportedSecurityType {
                offered: vec![16, 19],
            }),
            "none of the security types the server offered ([16, 19]) is supported",
        ),
        (
            Box::new(HandshakeError::CredentialsRequired {
                username: true,
                password: true,
            }),
            "the server requires a user name and a password, and neither is set",
        ),
        (
            Box::new(HandshakeError::CredentialsRequired {
                username: true,
                password: false,
            }),
            "the server requires a user name and a password, and no user name is set",
        ),
        (
            Box::new(HandshakeError::CredentialsRequired {
                username: false,
                password: true,
            }),
            "the server requires a user name and a password, and no password is set",
        ),
        (
            Box::new(HandshakeError::EncryptionUnavailable {
                offered: vec![258, 2],
            }),
            "encryption is required, and no login the server offered ([258, 2]) is encrypted in a \
             way that is supported",
        ),
        (
            Box::new(HandshakeError::UnsupportedVeNCryptVersion { major: 0, minor: 1 }),
            "the peer speaks VeNCrypt 0.1, which is not supported",
        ),
        (
            Box::new(HandshakeError::VeNCryptVersionRefused),
            "the server refused VeNCrypt 0.2",
        ),
        (
            Box::new(HandshakeError::NoVeNCryptSubtypes),
            "the server offered no VeNCrypt subtype",
        ),
        (
            Box::new(HandshakeError::NoSupportedVeNCryptSubtype {
                offered: vec![257, 258],
            }),
            "none of the VeNCrypt subtypes the server offered ([257, 258]) is supported",
        ),
        (
            Box::new(HandshakeError::VeNCryptSubtypeRefused { subtype: 261 }),
            "the server refused its VeNCrypt subtype 261",
        ),
        (
            Box::new(HandshakeError::DataBeforeTls),
            "the peer sent data before TLS was started",
        ),
        (
            Box::new(HandshakeError::NoSecurityTypeForVersion {
                version: ProtocolVersion::V3_3,
            }),
            "RFB 3.3 has none of the logins this server offers",
        ),
        (
            Box::new(HandshakeError::UnexpectedVeNCryptSubtype { value: 257 }),
            "the client chose VeNCrypt subtype 257, which was not offered",
        ),
        (
            Box::new(HandshakeError::UnsupportedClientKeySize { bits: 512 }),
            "the client's RSA key has 512 bits, and only 1024 to 8192 are supported",
        ),
        (
            Box::new(HandshakeError::InvalidClientKey),
            "the client's RSA key is not valid",
        ),
        (
            Box::new(HandshakeError::ClientHashMismatch),
            "the client saw other RSA keys than the ones exchanged here",
        ),
        (
            Box::new(justvnc::proto::InvalidRsaKey),
            "not an RSA private key of 1024 to 8192 bits in PKCS#8 or PKCS#1 without a passphrase",
        ),
        (
            Box::new(HandshakeError::CredentialsTooLong {
                username: true,
                password: false,
            }),
            "the user name is longer than the 255 bytes the login takes",
        ),
        (
            Box::new(HandshakeError::CredentialsTooLong {
                username: false,
                password: true,
            }),
            "the password is longer than the login takes: 255 bytes in RSA-AES, 63 in MS-Logon",
        ),
        (
            Box::new(HandshakeError::CredentialsTooLong {
                username: true,
                password: true,
            }),
            "the user name and the password are longer than the login takes: 255 bytes of a user \
             name, and of a password 255 in RSA-AES and 63 in MS-Logon",
        ),
        (
            Box::new(HandshakeError::MsLogonIINotAllowed),
            "the only login the server offers that is supported is MS-Logon II, from which anyone \
             who can read the network traffic can work out the password, and it is not allowed",
        ),
        (
            Box::new(HandshakeError::InvalidMsLogonKey),
            "the server's numbers for MS-Logon give no key to encrypt with",
        ),
        (
            Box::new(HandshakeError::UnsupportedServerKeySize { bits: 512 }),
            "the server's RSA key has 512 bits, and only 1024 to 8192 are supported",
        ),
        (
            Box::new(HandshakeError::InvalidServerKey),
            "the server's RSA key is not valid",
        ),
        (
            Box::new(HandshakeError::DataBeforeClientKey),
            "the server sent data before it had the client's RSA key",
        ),
        (
            Box::new(HandshakeError::AlteredMessage),
            "an encrypted message was changed on its way",
        ),
        (
            Box::new(HandshakeError::ServerHashMismatch),
            "the server saw other RSA keys than the ones exchanged here",
        ),
        (
            Box::new(HandshakeError::UnexpectedCredentialsAsked { value: 3 }),
            "the server asked for unknown credentials (3)",
        ),
        (
            Box::new(MessageError::AlteredMessage),
            "an encrypted message was changed on its way",
        ),
        (
            Box::new(HandshakeError::SecurityFailed { reason: None }),
            "authentication failed",
        ),
        (
            Box::new(HandshakeError::LimitExceeded {
                field: "name-length",
                length: 5000,
                max: 4096,
            }),
            "name-length 5000 is above the limit of 4096",
        ),
        (
            Box::new(MessageError::UnsupportedMessage { message_type: 1 }),
            "message type 1 is not supported",
        ),
        (
            Box::new(MessageError::UnsupportedEncoding { encoding: 5 }),
            "encoding 5 cannot be framed",
        ),
        (
            Box::new(MessageError::RectangleOutOfBounds {
                rect: Rect {
                    x: 10,
                    y: 20,
                    width: 30,
                    height: 40,
                },
            }),
            "rectangle 30x40 at (10, 20) reaches outside the framebuffer",
        ),
        (
            Box::new(MessageError::Malformed("Tight filter-id is not valid")),
            "malformed message: Tight filter-id is not valid",
        ),
        (
            Box::new(CutText::from_text("caf\u{20ac}").unwrap_err()),
            "'\u{20ac}' cannot be sent as Latin-1 clipboard text",
        ),
        (
            Box::new(CutTextError::TooLong { max: 1 << 20 }),
            "the clipboard text is longer than the 1048576 bytes the server takes",
        ),
        (
            Box::new(CutTextError::ClipboardOff),
            "the clipboard is turned off",
        ),
        (
            Box::new(DesktopSizeError::Unsupported),
            "the server has not said that it takes a desktop size",
        ),
        (
            Box::new(DesktopSizeError::Empty),
            "a desktop size of 0 cannot be asked for",
        ),
        (
            Box::new(DesktopSizeError::TooLarge {
                max_width: 8192,
                max_height: 4096,
            }),
            "the desktop size is above the limit of 8192x4096",
        ),
        (
            Box::new(ContinuousUpdatesError::Unsupported),
            "the server has not said that it has continuous updates",
        ),
        (
            Box::new(DecodeError::UnsupportedEncoding { encoding: 2 }),
            "no decoder for encoding 2",
        ),
        (
            Box::new(DecodeError::WrongLength {
                expected: 16,
                actual: 12,
            }),
            "rectangle data is 12 bytes, expected 16",
        ),
        (
            Box::new(DecodeError::Corrupt("ZRLE zlib stream is invalid")),
            "corrupt rectangle data: ZRLE zlib stream is invalid",
        ),
        (
            Box::new(DecodeError::Unsupported("pixel format is not valid")),
            "not supported: pixel format is not valid",
        ),
        (
            Box::new(justvnc::client::Error::UnsupportedPixelFormat(XRGB)),
            "pixel format not supported: 32 bpp, depth 24, true colour, max 255/255/255, \
             shifts 16/8/0, little-endian",
        ),
        (
            Box::new(justvnc::server::Error::ViewerCannotResize),
            "the framebuffer changed size and the Viewer did not offer DesktopSize",
        ),
        (
            Box::new(ConnectError::Closed),
            "the server closed the connection",
        ),
        (
            Box::new(ConnectError::ServerKeyRefused),
            "the server's RSA key was not accepted",
        ),
        (
            Box::new(ServeError::Closed),
            "the Viewer closed the connection",
        ),
        (
            Box::new(ProxyError::ViewerClosed),
            "the Viewer closed the connection before the relay started",
        ),
        (
            Box::new(justvnc::proxy::Error::TooMuchFromViewer),
            "the Viewer sent more than 64 KiB before the Target was connected",
        ),
        (
            Box::new(TargetFailure::Io("connection reset".into())),
            "the connection to the Target failed: \"connection reset\"",
        ),
        (
            Box::new(TargetFailure::InvalidName),
            "the Target's name is neither a DNS name nor an IP address",
        ),
        (
            Box::new(TargetFailure::CertificateRefused),
            "the Target's certificate was not accepted",
        ),
        (
            Box::new(TargetFailure::KeyRefused),
            "the Target's RSA key was not accepted",
        ),
        (
            Box::new(TargetFailure::NoClientKey("task was cancelled".into())),
            "the Proxy could not make its RSA key: \"task was cancelled\"",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn quotes_and_escapes_what_a_peer_wrote() {
    // A hostile server's reason, with a terminal escape sequence and a line break in it.
    let refused = HandshakeError::ConnectionRefused {
        reason: "no\u{1b}[31m\nway".into(),
    };
    let failed = HandshakeError::SecurityFailed {
        reason: Some("bad \"password\"".into()),
    };
    let ended = justvnc::proxy::Error::Ended("policy\u{7}".into());
    let tls = TargetFailure::Tls("alert\u{1b}[2J".into());

    assert_eq!(
        refused.to_string(),
        r#"the server refused the connection: "no\u{1b}[31m\nway""#
    );
    assert_eq!(
        failed.to_string(),
        r#"authentication failed: "bad \"password\"""#
    );
    assert_eq!(
        ended.to_string(),
        r#"the Tap ended the session: "policy\u{7}""#
    );
    assert_eq!(
        tls.to_string(),
        r#"TLS with the Target failed: "alert\u{1b}[2J""#
    );
}

#[test]
fn a_wrapper_that_adds_nothing_shows_the_error_it_wraps() {
    let inner = HandshakeError::PasswordRequired;
    let wrapped = ConnectError::Protocol(justvnc::client::Error::Handshake(inner.clone()));
    assert_eq!(wrapped.to_string(), inner.to_string());
    assert!(wrapped.source().is_none(), "the message is already there");

    let refused = CutText::from_text("\u{20ac}").unwrap_err();
    let sent = SendCutTextError::NotSent(CutTextError::NotLatin1(refused));
    assert_eq!(sent.to_string(), refused.to_string());
    assert_eq!(
        SendCutTextError::Connection(ConnectError::Closed).to_string(),
        "the server closed the connection"
    );
    let empty = RequestDesktopSizeError::NotSent(DesktopSizeError::Empty);
    assert_eq!(empty.to_string(), DesktopSizeError::Empty.to_string());
    assert_eq!(
        RequestDesktopSizeError::Connection(ConnectError::Closed).to_string(),
        "the server closed the connection"
    );

    let unsupported = SetContinuousUpdatesError::NotSent(ContinuousUpdatesError::Unsupported);
    assert_eq!(
        unsupported.to_string(),
        ContinuousUpdatesError::Unsupported.to_string()
    );
    assert_eq!(
        SetContinuousUpdatesError::Connection(ConnectError::Closed).to_string(),
        "the server closed the connection"
    );

    let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer");
    let served = ServeError::Io(io);
    assert_eq!(served.to_string(), "reset by peer");

    let message = MessageError::UnsupportedEncoding { encoding: 5 };
    let server = justvnc::server::Error::Message(message.clone());
    assert_eq!(server.to_string(), message.to_string());
    let decode = justvnc::client::Error::Decode(DecodeError::Corrupt("x"));
    assert_eq!(decode.to_string(), "corrupt rectangle data: x");
}

#[test]
fn says_which_proxy_leg_failed_and_keeps_why_as_its_source() {
    let why = HandshakeError::SecurityFailed { reason: None };
    let cases = [
        (
            justvnc::proxy::Error::ViewerHandshake(why.clone()),
            "the Viewer's handshake failed",
        ),
        (
            justvnc::proxy::Error::TargetHandshake(why.clone()),
            "the Target's handshake failed",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.source().unwrap().to_string(), why.to_string());
    }

    let refused = justvnc::proxy::Error::TargetLogin(TargetFailure::KeyRefused);
    assert_eq!(refused.to_string(), "the login to the Target was ended");
    assert_eq!(
        refused.source().unwrap().to_string(),
        TargetFailure::KeyRefused.to_string()
    );

    let unframable = MessageError::UnsupportedMessage { message_type: 9 };
    let target = ProxyError::Protocol(justvnc::proxy::Error::Target(unframable.clone()));
    assert_eq!(
        target.to_string(),
        "the Target sent a message that cannot be framed"
    );
    assert_eq!(target.source().unwrap().to_string(), unframable.to_string());
    let viewer = justvnc::proxy::Error::Viewer(unframable.clone());
    assert_eq!(
        viewer.to_string(),
        "the Viewer sent a message that cannot be framed"
    );
    assert_eq!(viewer.source().unwrap().to_string(), unframable.to_string());
}

#[test]
fn goes_into_a_boxed_error_with_the_question_mark() {
    fn connect() -> Result<(), Box<dyn Error>> {
        Err(ConnectError::Closed)?;
        Ok(())
    }

    assert_eq!(
        connect().unwrap_err().to_string(),
        "the server closed the connection"
    );
}

#[test]
fn says_what_went_wrong_with_tls() {
    let why = std::io::Error::other("received fatal alert: HandshakeFailure");
    let failed = ConnectError::Tls(why);
    assert_eq!(failed.to_string(), "the TLS handshake failed");
    assert_eq!(
        failed.source().unwrap().to_string(),
        "received fatal alert: HandshakeFailure"
    );
    assert_eq!(
        ConnectError::InvalidServerName.to_string(),
        "the server's name is neither a DNS name nor an IP address"
    );
    assert_eq!(
        ConnectError::CertificateRefused.to_string(),
        "the server's certificate is not trusted and was not accepted"
    );
}

#[test]
fn says_what_went_wrong_with_a_viewers_tls() {
    let why = || std::io::Error::other("received fatal alert: UnknownCA");
    let cases: [(Box<dyn Error>, &str); 2] = [
        (Box::new(ServeError::Tls(why())), "the TLS handshake failed"),
        (
            Box::new(ProxyError::ViewerTls(why())),
            "the TLS handshake with the Viewer failed",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
        assert_eq!(
            error.source().unwrap().to_string(),
            "received fatal alert: UnknownCA"
        );
    }
}

#[cfg(feature = "tls")]
#[test]
fn says_what_is_wrong_with_a_certificate() {
    use justvnc::server::tokio::InvalidCertificate;

    is_error::<InvalidCertificate>();
    assert_eq!(
        InvalidCertificate::NoCertificate.to_string(),
        "no certificate was found"
    );
    assert_eq!(
        InvalidCertificate::NoKey.to_string(),
        "no private key was found in PKCS#8, PKCS#1 or SEC1 without a passphrase"
    );
    assert_eq!(
        InvalidCertificate::Unusable("keys may not be consistent".into()).to_string(),
        "the certificate cannot be used with the key: keys may not be consistent"
    );
}
