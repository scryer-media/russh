use std::net::SocketAddr;
use std::sync::Arc;

use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{self, Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelMsg, client};
use ssh_key::PrivateKey;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;

const PAYLOAD: usize = 64 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
/// Small, so a session that stops reading soon stops its peer writing.
const SOCKET_BUFFER: u32 = 16 * 1024;

/// A server that writes back every byte it is sent, and a client that sends
/// a large stream while it reads the answer. Both directions are busy at
/// once, so each session has output waiting while its peer has more to say.
/// Connects a client to a server that writes back every byte it is sent.
/// Both ends have small socket buffers.
async fn connect() -> Result<client::Handle<Client>, anyhow::Error> {
    let socket = TcpSocket::new_v4()?;
    socket.set_send_buffer_size(SOCKET_BUFFER)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER)?;
    socket.bind("127.0.0.1:0".parse()?)?;
    let listener = socket.listen(8)?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let config = Arc::new(server::Config {
            keys: vec![PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap()],
            ..Default::default()
        });
        let mut server = EchoServer;
        server.run_on_socket(config, &listener).await.unwrap();
    });

    let config = Arc::new(client::Config::default());
    let key = Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let socket = TcpSocket::new_v4()?;
    socket.set_send_buffer_size(SOCKET_BUFFER)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER)?;
    let stream = socket.connect(addr).await?;
    let mut session = russh::client::connect_stream(config, stream, Client).await?;
    let hash = session.best_supported_rsa_hash().await?.flatten();
    let authenticated = session
        .authenticate_publickey("user", PrivateKeyWithHashAlg::new(key, hash))
        .await?
        .success();
    assert!(authenticated);
    Ok(session)
}

/// Sends `PAYLOAD` bytes down the channel's write half, then end-of-file.
async fn send_payload(write: russh::ChannelWriteHalf<client::Msg>) {
    let mut stream = write.make_writer();
    let chunk = vec![0x5au8; CHUNK];
    let mut sent = 0;
    while sent < PAYLOAD {
        stream.write_all(&chunk).await.expect("write");
        sent += CHUNK;
    }
    write.eof().await.expect("eof");
}

/// Reads the channel to its end and returns how many data bytes came.
async fn receive_all(read: &mut russh::ChannelReadHalf) -> usize {
    let mut received = 0;
    while let Some(message) = read.wait().await {
        match message {
            ChannelMsg::Data { data } => received += data.len(),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    received
}

/// A client sends a large stream while it reads the answer. Both directions
/// are busy at once, so each session has output waiting while its peer has
/// more to say, and neither may stop reading to finish its own write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_echo_completes_in_both_directions() -> Result<(), anyhow::Error> {
    let session = connect().await?;
    let (mut read, write) = session.channel_open_session().await?.split();
    let writer = tokio::spawn(send_payload(write));
    let received = receive_all(&mut read).await;
    writer.await?;
    assert_eq!(received, PAYLOAD);
    Ok(())
}

/// One channel's answer is never read. Its data fills what the channel may
/// hold and stops there; a second channel on the same session still carries
/// a whole stream both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_nobody_reads_does_not_stop_another() -> Result<(), anyhow::Error> {
    let session = connect().await?;
    let (_unread, stalled_write) = session.channel_open_session().await?.split();
    let stalled = tokio::spawn(send_payload(stalled_write));

    let (mut read, write) = session.channel_open_session().await?.split();
    let writer = tokio::spawn(send_payload(write));
    let received = receive_all(&mut read).await;
    writer.await?;
    assert_eq!(received, PAYLOAD);

    stalled.abort();
    Ok(())
}

#[derive(Clone)]
struct EchoServer;

impl russh::server::Server for EchoServer {
    type Handler = Self;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl russh::server::Handler for EchoServer {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let (mut read, write) = channel.split();
            let mut stream = write.make_writer();
            while let Some(message) = read.wait().await {
                match message {
                    ChannelMsg::Data { data } => {
                        if stream.write_all(&data).await.is_err() {
                            return;
                        }
                    }
                    ChannelMsg::Eof => {
                        let _ = write.eof().await;
                        let _ = write.close().await;
                        return;
                    }
                    ChannelMsg::Close => return,
                    _ => {}
                }
            }
        });
        Ok(())
    }
}

struct Client;

impl russh::client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}
