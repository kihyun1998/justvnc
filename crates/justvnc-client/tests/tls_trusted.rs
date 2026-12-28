//! A certificate the operating system trusts. Linux only: SSL_CERT_FILE gives rustls-native-certs
//! other certificates to trust there, where Windows and macOS would need one installed. The
//! variable is read by the whole process, so the file holds one test.
#![cfg(all(feature = "tls", target_os = "linux"))]

mod common;

use common::tls::{Identity, certificate_authority, serve_tls};
use justvnc_client::ClientConfig;
use justvnc_client::tokio::{ConnectError, UntrustedIdentity, connect_tls};
use rcgen::SanType;
use rcgen::string::Ia5String;
use tokio::io::{AsyncWriteExt, duplex};

const IN_TLS: &[u8] = include_bytes!("fixtures/tigervnc-3.8-vencrypt-x509none.tls.server.bin");

fn dns(name: &str) -> SanType {
    SanType::DnsName(Ia5String::try_from(name).unwrap())
}

/// Connects to a server with `identity` by the name `name`, refusing its certificate where asked. Returns why it was asked, if it was.
async fn connect_to(name: &str, identity: Identity) -> (Result<(), ConnectError>, Option<String>) {
    let (client, server) = duplex(4096);
    let server = async {
        let mut tls = serve_tls(server, identity).await.unwrap();
        // Refused, the client is gone by now.
        let _ = tls.write_all(IN_TLS).await;
        let _ = tls.flush().await;
        tls
    };
    let mut reason = None;
    let ask = |identity: UntrustedIdentity| {
        let UntrustedIdentity::Certificate(untrusted) = identity else {
            panic!("asked about {identity:?}");
        };
        reason = Some(untrusted.reason);
        async { false }
    };
    let config = ClientConfig::default();
    let (result, _tls) = tokio::join!(connect_tls(client, name, config, ask), server);
    (result.map(|c| assert!(c.is_encrypted())), reason)
}

#[test]
fn asks_only_about_a_certificate_that_is_not_trusted_for_the_servers_name() {
    let ca = certificate_authority();
    let trusted = std::env::temp_dir().join(format!("justvnc-ca-{}.pem", std::process::id()));
    std::fs::write(&trusted, ca.pem()).unwrap();
    // SAFETY: this is the only test of the process, and it has started no thread yet.
    unsafe { std::env::set_var("SSL_CERT_FILE", &trusted) };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    for name in ["localhost", "vnc.example"] {
        let identity = Identity::signed_by(&ca, vec![dns(name)]);
        let (result, asked) = runtime.block_on(connect_to(name, identity));
        result.unwrap();
        assert_eq!(asked, None);
    }

    let other_name = Identity::signed_by(&ca, vec![dns("other.example"), dns("a\u{1b}[2Jb")]);
    let (result, asked) = runtime.block_on(connect_to("localhost", other_name));
    assert!(matches!(result, Err(ConnectError::CertificateRefused)));
    let reason = asked.expect("not asked");
    assert!(reason.contains("other.example"), "{reason}");
    assert!(reason.contains(r"a\u{1b}[2Jb"), "{reason:?}");
    assert!(!reason.contains('\u{1b}'), "{reason:?}");

    let (result, asked) = runtime.block_on(connect_to("localhost", Identity::self_signed()));
    assert!(matches!(result, Err(ConnectError::CertificateRefused)));
    assert!(asked.is_some());

    std::fs::remove_file(trusted).unwrap();
}
