//! DNS over QUIC (RFC 9250): one stream per query.

use super::{
    CONNECT_TIMEOUT, Connector, IDLE, TransportError,
    connect::staggered,
    silence::{Owed, Silence},
};
use crate::wire::{HEADER, MAX_MESSAGE, Query, framed};
use quinn::{ClientConfig, Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::RootCertStore;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
};
use tokio::{sync::Mutex, time::timeout};

/// An endpoint, its connection, and what that connection still owes.
type Current = Mutex<Option<(Endpoint, Connection, Arc<Silence>)>>;

#[derive(Default)]
pub struct Shared {
    /// The endpoint owns the socket, so it lives as long as its connection.
    current: Arc<Current>,
}

impl Shared {
    /// No while someone else connects, too: that takes just as long.
    pub fn is_open(&self) -> bool {
        self.current.try_lock().is_ok_and(|current| current.as_ref().is_some_and(is_usable))
    }
}

/// Whether a connection may get new queries: it has not closed, and it has not
/// left queries without any answer for too long.
fn is_usable((_, connection, silence): &(Endpoint, Connection, Arc<Silence>)) -> bool {
    connection.close_reason().is_none() && !silence.is_silent()
}

pub fn client_config(roots: Arc<RootCertStore>) -> ClientConfig {
    let mut tls = super::client_tls(roots, &[b"doq"]);
    // Early data could be replayed.
    tls.enable_early_data = false;
    let crypto =
        QuicClientConfig::try_from(tls).unwrap_or_else(|_| unreachable!("aws-lc-rs supports TLS 1.3"));
    let mut config = ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(IDLE.try_into().ok())
        .max_concurrent_bidi_streams(0u8.into())
        .max_concurrent_uni_streams(0u8.into())
        .stream_receive_window((MAX_MESSAGE as u32 + 2).into())
        .receive_window((1u32 << 20).into())
        .send_window(256 << 10)
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    config
}

/// Connects to whichever address answers first, each attempt with an endpoint
/// of its own, so that the others leave nothing behind.
async fn connect(connector: &Connector) -> Result<(Endpoint, Connection), TransportError> {
    let addresses = connector.addresses().await?;
    let attempts = staggered(&addresses, |address| {
        let config = connector.quic_config();
        let host = connector.url.host.clone();
        async move {
            let failed = |e: &dyn std::fmt::Display| TransportError::new(&format!("QUIC {address}"), e);
            let local: SocketAddr = if address.is_ipv4() {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let mut endpoint = Endpoint::client(local).map_err(|e| failed(&e))?;
            endpoint.set_default_client_config(config);
            let connecting = endpoint.connect(address, &host).map_err(|e| failed(&e))?;
            let connection = connecting.await.map_err(|e| failed(&e))?;
            Ok((endpoint, connection))
        }
    });
    timeout(CONNECT_TIMEOUT, attempts).await.map_err(|_| TransportError("QUIC handshake timed out".into()))?
}

/// Frees the buffers of a closed connection; they would stay until the next
/// query. Holds no handle to the connection itself, because that would keep
/// the connection of a removed upstream open.
async fn drop_when_closed(endpoint: Endpoint, current: Weak<Current>) {
    endpoint.wait_idle().await;
    if let Some(current) = current.upgrade() {
        // Another query may have replaced it already.
        current.lock().await.take_if(|(_, connection, _)| connection.close_reason().is_some());
    }
}

pub async fn exchange(
    connector: &Connector,
    shared: &Shared,
    query: &Query,
) -> Result<Vec<u8>, TransportError> {
    for _ in 0..2 {
        let (connection, silence, reused) = {
            let mut current = shared.current.lock().await;
            match current.as_ref().filter(|current| is_usable(current)) {
                Some((_, connection, silence)) => (connection.clone(), silence.clone(), true),
                None => {
                    let (endpoint, connection) = Box::pin(connector.measured(connect(connector))).await?;
                    tokio::spawn(drop_when_closed(endpoint.clone(), Arc::downgrade(&shared.current)));
                    let silence = Arc::new(Silence::default());
                    *current = Some((endpoint, connection.clone(), silence.clone()));
                    (connection, silence, false)
                }
            }
        };
        match request(&connection, query, silence.send()).await {
            Err(_) if reused && connection.close_reason().is_some() => {}
            result => return result,
        }
    }
    Err(TransportError("connection closed".into()))
}

async fn request(connection: &Connection, query: &Query, owed: Owed<'_>) -> Result<Vec<u8>, TransportError> {
    let (mut send, mut receive) = connection.open_bi().await.map_err(|e| TransportError::new("QUIC", e))?;
    // The stream identifies the query, so its id must be 0.
    let frame = framed(&query.encode(0, true));
    send.write_all(&frame).await.map_err(|e| TransportError::new("QUIC", e))?;
    let _ = send.finish();
    let answer = receive.read_to_end(MAX_MESSAGE + 2).await;
    // Also an error is news from the server, or the connection is closed anyway.
    owed.answered();
    let answer = answer.map_err(|e| TransportError::new("QUIC", e))?;
    match answer.split_first_chunk::<2>() {
        Some((length, body))
            if usize::from(u16::from_be_bytes(*length)) == body.len() && body.len() >= HEADER =>
        {
            Ok(body.to_vec())
        }
        _ => Err(TransportError("answer has the wrong length".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MAX_SILENCE;
    use std::time::Duration;

    /// A server that accepts every connection, and its address.
    fn fake_server(certified: &rcgen::CertifiedKey<rcgen::KeyPair>) -> (Endpoint, SocketAddr) {
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key.into())
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let server = Endpoint::server(config, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let address = server.local_addr().unwrap();
        (server, address)
    }

    /// Connects, and returns both ends.
    async fn connected(server: &Endpoint, connector: &Connector) -> ((Endpoint, Connection), Connection) {
        let accept = async { server.accept().await.unwrap().await.unwrap() };
        let (near, far) = tokio::join!(connect(connector), accept);
        (near.unwrap(), far)
    }

    #[tokio::test]
    async fn a_connection_that_stopped_answering_is_replaced() {
        let certified = rcgen::generate_simple_self_signed(vec!["dns.test".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let resources = super::super::Resources::new(vec![], roots);
        let (server, address) = fake_server(&certified);
        // The first connection stays open and never answers, like a path that
        // loses what the server sends. The next one answers.
        tokio::spawn(async move {
            let _lost = server.accept().await.unwrap().await.unwrap();
            let connection = server.accept().await.unwrap().await.unwrap();
            while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                receive.read_to_end(MAX_MESSAGE).await.unwrap();
                send.write_all(&framed(&[0; HEADER])).await.unwrap();
                send.finish().unwrap();
            }
        });
        let url = format!("quic://dns.test:{}", address.port()).parse().unwrap();
        let connector = Connector::new(url, vec![address.ip()], &resources);
        let shared = Shared::default();
        let query = Query::new("example.com".parse().unwrap(), crate::wire::qtype::A);
        let ask = |patience| timeout(patience, exchange(&connector, &shared, &query));

        assert!(ask(Duration::from_secs(1)).await.is_err(), "the first connection never answers");
        assert!(shared.is_open(), "too early to tell");
        tokio::time::pause();
        tokio::time::advance(MAX_SILENCE).await;
        tokio::time::resume();
        assert!(!shared.is_open(), "still in use after {MAX_SILENCE:?} without an answer");
        let answer = ask(Duration::from_secs(5)).await;
        assert!(matches!(&answer, Ok(Ok(raw)) if raw.len() == HEADER), "{answer:?} | expected: an answer");
    }

    #[tokio::test]
    async fn a_silent_address_does_not_hold_up_the_next() {
        let certified = rcgen::generate_simple_self_signed(vec!["dns.test".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let resources = super::super::Resources::new(vec![], roots);
        let (server, address) = fake_server(&certified);
        // Takes every packet and never answers, like a path without a route.
        let silent = std::net::UdpSocket::bind(("127.0.0.2", address.port())).unwrap();
        let url = format!("quic://dns.test:{}", address.port()).parse().unwrap();
        let addresses = vec![silent.local_addr().unwrap().ip(), address.ip()];
        let connector = Connector::new(url, addresses, &resources);

        let started = std::time::Instant::now();
        let ((_endpoint, connection), _far) = connected(&server, &connector).await;
        let waited = started.elapsed();
        assert_eq!(connection.remote_address(), address);
        let limit = CONNECT_TIMEOUT / 2;
        assert!(waited < limit, "connected after {waited:?} | expected: less than {limit:?}");
    }

    #[tokio::test]
    async fn a_closed_connection_is_dropped_but_not_its_successor() {
        const PATIENCE: Duration = Duration::from_secs(10);
        let certified = rcgen::generate_simple_self_signed(vec!["dns.test".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let resources = super::super::Resources::new(vec![], roots);
        let (server, address) = fake_server(&certified);
        let url = format!("quic://dns.test:{}", address.port()).parse().unwrap();
        let connector = Connector::new(url, vec![address.ip()], &resources);
        let current = Arc::new(Current::default());

        let ((endpoint, connection), far) = connected(&server, &connector).await;
        let watcher = tokio::spawn(drop_when_closed(endpoint.clone(), Arc::downgrade(&current)));
        *current.lock().await = Some((endpoint, connection, Arc::default()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(current.lock().await.is_some(), "dropped while it was open");
        far.close(0u8.into(), b"");
        timeout(PATIENCE, watcher).await.expect("the connection closes").unwrap();
        assert!(current.lock().await.is_none(), "kept after the server closed it");

        let ((endpoint, _old), far) = connected(&server, &connector).await;
        let watcher = tokio::spawn(drop_when_closed(endpoint, Arc::downgrade(&current)));
        let ((endpoint, successor), _far) = connected(&server, &connector).await;
        *current.lock().await = Some((endpoint, successor, Arc::default()));
        far.close(0u8.into(), b"");
        timeout(PATIENCE, watcher).await.expect("the old connection closes").unwrap();
        assert!(current.lock().await.is_some(), "the end of the old connection dropped the new one");

        // The upstream is removed from the settings.
        let (endpoint, connection, silence) = current.lock().await.take().unwrap();
        let watcher = tokio::spawn(drop_when_closed(endpoint.clone(), Arc::downgrade(&current)));
        *current.lock().await = Some((endpoint, connection, silence));
        drop(current);
        timeout(PATIENCE, watcher).await.expect("a removed upstream closes its connection").unwrap();
    }
}
