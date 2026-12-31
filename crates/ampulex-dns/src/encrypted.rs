//! Listeners for clients that encrypt their queries: DNS over TLS (RFC 7858)
//! and, in builds with `https`, DNS over HTTPS (RFC 8484).

use crate::{
    resolver::{Channel, Resolver},
    server::{TCP_IDLE, TcpSlots, accept, serve_halves},
};
use arc_swap::ArcSwapOption;
use rustls::{ServerConfig, server::ServerSessionMemoryCache};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// A client has this long for its handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// TLS sessions kept for resumption, which saves a returning client the
/// signature. A full TLS 1.3 handshake stores two, each well below 1 KiB.
const SESSIONS: usize = 256;

/// The certificate of the encrypted listeners, replaced when it changes. Without
/// one, they close every connection.
#[derive(Default)]
pub struct Certificate {
    tls: ArcSwapOption<ServerConfig>,
    https: ArcSwapOption<ServerConfig>,
}

impl Certificate {
    /// What the next DNS over TLS connection gets.
    pub fn current(&self) -> Option<Arc<ServerConfig>> {
        self.tls.load_full()
    }

    /// Takes the certificate and versions of `server`; the protocols and the
    /// store of sessions are set here. Open connections keep the old one.
    pub fn set(&self, server: Option<ServerConfig>) {
        let variant = |protocols: &[&[u8]], server: &ServerConfig| {
            let mut server = server.clone();
            server.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
            Arc::new(server)
        };
        let server = server.map(|mut server| {
            server.session_storage = ServerSessionMemoryCache::new(SESSIONS);
            server
        });
        // A client that names no protocol is accepted, too.
        self.tls.store(server.as_ref().map(|s| variant(&[b"dot"], s)));
        self.https.store(server.as_ref().map(|s| variant(&[b"h2", b"http/1.1"], s)));
    }
}

/// Serves DNS over TLS on one address until the task is aborted.
pub fn serve_tls(
    resolver: Arc<Resolver>,
    slots: Arc<TcpSlots>,
    certificate: Arc<Certificate>,
    address: SocketAddr,
) -> io::Result<JoinHandle<()>> {
    accept(resolver, slots, address, true, move |resolver, stream, peer| {
        serve_dot(resolver, certificate.tls.load_full(), nodelay(stream), peer.ip())
    })
}

/// Serves DNS over HTTPS on one address until the task is aborted.
#[cfg(feature = "https")]
pub fn serve_https(
    resolver: Arc<Resolver>,
    slots: Arc<TcpSlots>,
    certificate: Arc<Certificate>,
    address: SocketAddr,
) -> io::Result<JoinHandle<()>> {
    accept(resolver, slots, address, true, move |resolver, stream, peer| {
        serve_doh(resolver, certificate.https.load_full(), nodelay(stream), peer.ip())
    })
}

fn nodelay(stream: TcpStream) -> TcpStream {
    let _ = stream.set_nodelay(true);
    stream
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    server: Arc<ServerConfig>,
    stream: S,
) -> io::Result<TlsStream<S>> {
    timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(server).accept(stream)).await?
}

async fn serve_dot(
    resolver: Arc<Resolver>,
    server: Option<Arc<ServerConfig>>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    client: IpAddr,
) -> io::Result<()> {
    let Some(server) = server else { return Ok(()) };
    let (reader, mut writer) = tokio::io::split(handshake(server, stream).await?);
    let served = serve_halves(resolver, reader, &mut writer, client, Channel::Encrypted).await;
    // Says that nothing was cut off.
    let _ = timeout(TCP_IDLE, writer.shutdown()).await;
    served
}

#[cfg(feature = "https")]
async fn serve_doh(
    resolver: Arc<Resolver>,
    server: Option<Arc<ServerConfig>>,
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    client: IpAddr,
) -> io::Result<()> {
    let Some(server) = server else { return Ok(()) };
    let stream = handshake(server, stream).await?;
    let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    crate::https::serve(resolver, stream, client, is_h2).await
}

#[cfg(test)]
mod tests;
