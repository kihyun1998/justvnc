//! The logins the examples `pattern` and `proxy` offer Viewers, from environment variables:
//!
//! - `JUSTVNC_LOGINS`: a list with commas, most preferred first, of `None`, `VncAuth`, `X509None`,
//!   `X509Vnc` and `X509Plain` (feature `tls`), and `RA2`, `RA2_256`, `RA2ne` and `RA2ne_256` (feature
//!   `rsa-aes`). Without it Viewers get VncAuth where there is a password, and None otherwise.
//! - `JUSTVNC_USERNAME`: the user name a login that asks for one has to give. Without it any is taken,
//!   and RSA-AES asks for a password alone.
//! - `JUSTVNC_CERTIFICATE` and `JUSTVNC_CERTIFICATE_KEY`: PEM files, for the logins that start with
//!   X509.
//! - `JUSTVNC_RSA_KEY`: a PEM file, for the logins that start with RA2.

use std::error::Error;

use justvnc_proto::RsaAes;
use justvnc_proto::server::{Credentials, SecurityType};
#[cfg(feature = "tls")]
use justvnc_tls::ServerCertificate;

#[derive(Clone)]
pub struct Logins {
    pub security: Vec<SecurityType>,
    pub rsa_aes: Option<RsaAes>,
    #[cfg(feature = "tls")]
    pub certificate: Option<ServerCertificate>,
    username: Option<String>,
    password: Option<String>,
}

impl Logins {
    pub fn from_env(password: Option<String>) -> Result<Self, Box<dyn Error>> {
        let username = std::env::var("JUSTVNC_USERNAME").ok();
        let security = match std::env::var("JUSTVNC_LOGINS") {
            Ok(names) => names.split(',').map(login).collect::<Result<_, _>>()?,
            Err(_) if password.is_some() => vec![SecurityType::VncAuth],
            Err(_) => vec![SecurityType::None],
        };
        let logins = Self {
            rsa_aes: rsa_aes(username.is_some())?,
            #[cfg(feature = "tls")]
            certificate: certificate()?,
            security,
            username,
            password,
        };
        #[cfg(feature = "tls")]
        let has_certificate = logins.certificate.is_some();
        #[cfg(not(feature = "tls"))]
        let has_certificate = false;
        for login in &logins.security {
            let ready = match login {
                SecurityType::None | SecurityType::VncAuth => true,
                login if login.uses_tls() => has_certificate,
                _ => logins.rsa_aes.is_some(),
            };
            if !ready {
                return Err(format!("{login:?} needs its feature and its key files").into());
            }
        }
        Ok(logins)
    }

    pub fn allow(&self, credentials: &Credentials) -> bool {
        let right_user = match (credentials, &self.username) {
            (Credentials::Password { username, .. }, Some(expected)) => {
                username.as_ref() == Some(expected)
            }
            _ => true,
        };
        let right_password = self
            .password
            .as_ref()
            .is_some_and(|password| credentials.matches_password(password.as_bytes()));
        right_user && right_password
    }
}

fn login(name: &str) -> Result<SecurityType, String> {
    Ok(match name {
        "None" => SecurityType::None,
        "VncAuth" => SecurityType::VncAuth,
        "X509None" => SecurityType::X509None,
        "X509Vnc" => SecurityType::X509Vnc,
        "X509Plain" => SecurityType::X509Plain,
        "RA2" => SecurityType::RsaAes128,
        "RA2_256" => SecurityType::RsaAes256,
        "RA2ne" => SecurityType::RsaAes128LoginOnly,
        "RA2ne_256" => SecurityType::RsaAes256LoginOnly,
        _ => return Err(format!("no login is called {name:?}")),
    })
}

#[cfg(feature = "tls")]
fn certificate() -> Result<Option<ServerCertificate>, Box<dyn Error>> {
    let Ok(chain) = std::env::var("JUSTVNC_CERTIFICATE") else {
        return Ok(None);
    };
    let key = std::env::var("JUSTVNC_CERTIFICATE_KEY")?;
    let (chain, key) = (
        std::fs::read_to_string(chain)?,
        std::fs::read_to_string(key)?,
    );
    Ok(Some(ServerCertificate::from_pem(&chain, &key)?))
}

#[cfg(feature = "rsa-aes")]
fn rsa_aes(asks_username: bool) -> Result<Option<RsaAes>, Box<dyn Error>> {
    let Ok(key) = std::env::var("JUSTVNC_RSA_KEY") else {
        return Ok(None);
    };
    let key = justvnc_proto::RsaKey::from_pem(&std::fs::read_to_string(key)?)?;
    println!("RSA key fingerprint: {}", key.server_key().fingerprint);
    Ok(Some(RsaAes { key, asks_username }))
}

#[cfg(not(feature = "rsa-aes"))]
fn rsa_aes(_: bool) -> Result<Option<RsaAes>, Box<dyn Error>> {
    Ok(None)
}
