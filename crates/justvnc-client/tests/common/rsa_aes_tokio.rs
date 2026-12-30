//! The server's side of an RSA-AES login, played over an in-memory stream.

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::rsa_aes::{
    ASKS_USERNAME_AND_PASSWORD, CLIENT_KEY_LEN, CLIENT_RANDOM_LEN, ScriptedServer,
};
use super::{VERSION_3_8, server_init};

/// Plays a server that offers `security_types`, up to its key, after the client took `chosen`.
pub async fn up_to_key(
    stream: &mut DuplexStream,
    security_types: &[u8],
    chosen: u8,
) -> ScriptedServer {
    let server = ScriptedServer::new(chosen);
    stream.write_all(VERSION_3_8).await.unwrap();
    stream.read_exact(&mut [0; 12]).await.unwrap();
    let count = u8::try_from(security_types.len()).unwrap();
    let list = [&[count], security_types].concat();
    stream.write_all(&list).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), chosen);
    stream.write_all(&server.key()).await.unwrap();
    server
}

/// Plays the rest of the login, up to ServerInit. Returns the credentials it was given.
pub async fn finish_login(stream: &mut DuplexStream, server: &mut ScriptedServer) -> Vec<u8> {
    let mut sent = vec![0; CLIENT_KEY_LEN + CLIENT_RANDOM_LEN];
    stream.read_exact(&mut sent).await.unwrap();
    let (_, random, hash) = server.exchange(&sent);
    stream.write_all(&[random, hash].concat()).await.unwrap();
    read_message(stream, server).await;
    let asks = server.seal(&[ASKS_USERNAME_AND_PASSWORD]);
    stream.write_all(&asks).await.unwrap();
    let credentials = read_message(stream, server).await;
    let accepted = server.after_login(&[&[0; 4], server_init()].concat());
    stream.write_all(&accepted).await.unwrap();
    credentials
}

pub async fn read_message(stream: &mut DuplexStream, server: &mut ScriptedServer) -> Vec<u8> {
    let length = stream.read_u16().await.unwrap();
    let mut message = length.to_be_bytes().to_vec();
    message.resize(2 + usize::from(length) + 16, 0);
    stream.read_exact(&mut message[2..]).await.unwrap();
    server.open(&message).remove(0)
}
