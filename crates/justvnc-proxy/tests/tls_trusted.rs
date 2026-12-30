//! A Target's certificate the operating system trusts. Linux only: SSL_CERT_FILE gives
//! rustls-native-certs other certificates to trust there, where Windows and macOS would need one
//! installed. The variable is read by the whole process, so the file holds one test.
#![cfg(all(feature = "tls", target_os = "linux"))]

#[path = "../../justvnc-client/tests/common/mod.rs"]
mod common;

use std::sync::{Arc, Mutex};

use common::tls::{Identity, certificate_authority, serve_tls};
use justvnc_client::ClientConfig;
use justvnc_client::tokio::connect;
use justvnc_proxy::tokio::{Target, TargetIdentity, serve};
use justvnc_proxy::{ForwardAll, ProxyConfig};
use rcgen::SanType;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const IN_TLS: &[u8] = include_bytes!(
    "../../justvnc-client/tests/fixtures/tigervnc-3.8-vencrypt-x509none.tls.server.bin"
);

/// Connects a Viewer through the Proxy to a Target reached as `localhost`, whose certificate the
/// program accepts or not. Returns whether the Viewer got through, what the program was told of
/// the system's trust, and what the Target received in TLS.
async fn relay_to(identity: Identity, accept: bool) -> (bool, Result<(), String>, Vec<u8>) {
    let (target, server) = duplex(4096);
    let told = Arc::new(Mutex::new(None));
    let asked = told.clone();
    let target = Target::new(target, "localhost").judged_by(move |identity| async move {
        let TargetIdentity::Certificate(certificate) = identity else {
            panic!("asked about {identity:?}");
        };
        *asked.lock().unwrap() = Some(certificate.system_trust);
        accept
    });
    let (viewer, proxy) = duplex(4096);
    let served = serve(
        proxy,
        ProxyConfig::default(),
        ForwardAll,
        |_, _| async { false },
        || async { Ok(target) },
    );
    let server = async {
        let mut tls = serve_tls(server, identity).await.unwrap();
        let mut received = Vec::new();
        let _ = tls.write_all(IN_TLS).await;
        let _ = tls.flush().await;
        let _ = tls.read_to_end(&mut received).await;
        received
    };
    let viewer = async { connect(viewer, ClientConfig::default()).await.is_ok() };
    let (_, received, connected) =
        common::in_time(async { tokio::join!(served, server, viewer) }).await;
    let told = told.lock().unwrap().take().expect("not asked");
    (connected, told, received)
}

#[test]
fn asks_about_a_certificate_the_system_trusts_too() {
    let ca = certificate_authority();
    let trusted = std::env::temp_dir().join(format!("justvnc-proxy-ca-{}.pem", std::process::id()));
    std::fs::write(&trusted, ca.pem()).unwrap();
    // SAFETY: this is the only test of the process, and it has started no thread yet.
    unsafe { std::env::set_var("SSL_CERT_FILE", &trusted) };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let signed_for = |name: &str| {
        Identity::signed_by(
            &ca,
            vec![SanType::DnsName(name.to_owned().try_into().unwrap())],
        )
    };

    let (connected, trust, _) = runtime.block_on(relay_to(signed_for("localhost"), true));
    assert_eq!((connected, trust), (true, Ok(())));

    let (connected, trust, received) = runtime.block_on(relay_to(signed_for("localhost"), false));
    assert_eq!((connected, trust), (false, Ok(())));
    assert_eq!(received, []);

    let (connected, trust, _) = runtime.block_on(relay_to(signed_for("other.example"), true));
    assert!(connected);
    let reason = trust.unwrap_err();
    assert!(reason.contains("other.example"), "{reason}");

    std::fs::remove_file(trusted).unwrap();
}
