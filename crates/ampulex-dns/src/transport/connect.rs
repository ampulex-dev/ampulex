use super::{CONNECT_TIMEOUT, TransportError, clock::IssuedMeansStarted, udp};
use crate::wire::{Answer, Name, Query, TtlLimits, qtype};
use ampulex_protocol::config::UpstreamUrl;
use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier, pki_types::ServerName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::watch,
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Next address when the previous one has not connected yet.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(250);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest wait for new addresses while old ones are at hand.
const REFRESH_WAIT: Duration = Duration::from_millis(500);
/// How long old addresses serve again after no new ones were found.
const REFRESH_AGAIN_AFTER: Duration = Duration::from_secs(300);

/// Shared by all transports of a configuration.
#[derive(Clone)]
pub struct Resources {
    pub bootstrap: Arc<[SocketAddr]>,
    pub tls: Arc<ClientConfig>,
    /// QUIC needs TLS 1.3 only, so it has its own configuration.
    #[cfg(feature = "quic")]
    pub quic: quinn::ClientConfig,
}

impl Resources {
    pub fn new(bootstrap: Vec<SocketAddr>, roots: RootCertStore) -> Self {
        let roots = Arc::new(roots);
        Self {
            bootstrap: bootstrap.into(),
            #[cfg(feature = "quic")]
            quic: super::quic::client_config(roots.clone()),
            tls: Arc::new(client_tls(roots, &[])),
        }
    }

    /// Certificate authorities trusted by Mozilla, built into the binary so
    /// that routers without a certificate store work too.
    pub fn public_roots() -> RootCertStore {
        RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
    }
}

/// TLS client settings with a small session cache. They also work while the
/// clock is behind.
pub fn client_tls(roots: Arc<RootCertStore>, alpn: &[&[u8]]) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| unreachable!("aws-lc-rs supports the default TLS versions"));
    let builder = match WebPkiServerVerifier::builder_with_provider(roots.clone(), provider).build() {
        Ok(verifier) => {
            builder.dangerous().with_custom_certificate_verifier(Arc::new(IssuedMeansStarted(verifier)))
        }
        // Without any authority, no certificate is valid at any time.
        Err(_) => builder.with_root_certificates(roots),
    };
    let mut config = builder.with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.resumption = rustls::client::Resumption::in_memory_sessions(16);
    config
}

struct Resolved {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

fn store(resolved: &watch::Sender<Option<Resolved>>, addresses: Vec<IpAddr>, ttl: u32) {
    let expires = Instant::now() + Duration::from_secs(ttl.clamp(300, 86_400).into());
    resolved.send_replace(Some(Resolved { addresses, expires }));
}

/// Asks the bootstrap servers in turn. The answer is only a hint: TLS still
/// proves that the server is the right one.
async fn bootstrap(host: &str, servers: &[SocketAddr]) -> Result<(Vec<IpAddr>, u32), TransportError> {
    let name: Name = host.parse().map_err(|e| TransportError::new("bootstrap", e))?;
    let limits = TtlLimits { min: 0, max: 86_400, negative: 60 };
    let ask = |server: SocketAddr, qtype: u16| async move {
        let query = Query::new(name, qtype);
        let raw = timeout(BOOTSTRAP_TIMEOUT, udp::exchange_with(&[server], &query)).await.ok()?.ok()?;
        Answer::parse(&raw, &query, limits).ok()
    };
    for &server in servers {
        let (v4, v6) = tokio::join!(ask(server, qtype::A), ask(server, qtype::AAAA));
        let ttl = [&v4, &v6].into_iter().flatten().filter(|a| a.ttl > 0).map(|a| a.ttl).min().unwrap_or(0);
        let addresses: Vec<_> = [v4, v6].into_iter().flatten().flat_map(|a| a.addresses()).collect();
        if !addresses.is_empty() {
            return Ok((addresses, ttl));
        }
    }
    Err(TransportError(format!("bootstrap found no address for {host:?}")))
}

/// Finds the addresses of an upstream and connects to them.
pub struct Connector {
    pub url: UpstreamUrl,
    pinned: Vec<IpAddr>,
    /// Shared with the lookup in the background, which announces its result.
    resolved: Arc<watch::Sender<Option<Resolved>>>,
    /// At most one lookup, which ends when the upstream is removed.
    refresh: Mutex<JoinSet<()>>,
    /// Microseconds that the last handshake took; 0 before the first.
    handshake_us: AtomicU32,
    resources: Resources,
}

impl Connector {
    pub fn new(url: UpstreamUrl, mut pinned: Vec<IpAddr>, resources: &Resources) -> Self {
        if let Ok(ip) = url.host.parse() {
            pinned = vec![ip];
        }
        let resources = resources.clone();
        Self {
            url,
            pinned,
            resolved: Arc::default(),
            refresh: Mutex::default(),
            handshake_us: AtomicU32::new(0),
            resources,
        }
    }

    /// How long the last handshake took.
    pub fn handshake(&self) -> Option<Duration> {
        match self.handshake_us.load(Ordering::Relaxed) {
            0 => None,
            micros => Some(Duration::from_micros(micros.into())),
        }
    }

    /// Runs `connect` and remembers how long it took. Finding the address is
    /// rare and may be slow, so it happens before.
    pub async fn measured<T>(
        &self,
        connect: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.addresses().await?;
        let started = Instant::now();
        let connection = connect.await?;
        let micros = started.elapsed().as_micros().clamp(1, u32::MAX.into()) as u32;
        self.handshake_us.store(micros, Ordering::Relaxed);
        Ok(connection)
    }

    #[cfg(feature = "quic")]
    pub fn quic_config(&self) -> quinn::ClientConfig {
        self.resources.quic.clone()
    }

    pub async fn addresses(&self) -> Result<Vec<SocketAddr>, TransportError> {
        let port = self.url.port;
        let with_port = |list: &[IpAddr]| list.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
        if !self.pinned.is_empty() {
            return Ok(with_port(&self.pinned));
        }
        let known = match &*self.resolved.borrow() {
            Some(r) if r.expires > Instant::now() => return Ok(with_port(&r.addresses)),
            known => known.is_some(),
        };
        // Rare, and large: every waiting query would reserve the space.
        if known {
            // Addresses of DNS providers rarely change, so old ones do after a
            // short wait. The lookup goes on and its result serves later.
            return Ok(with_port(&Box::pin(self.refreshed()).await));
        }
        let (addresses, ttl) = Box::pin(bootstrap(&self.url.host, &self.resources.bootstrap)).await?;
        let found = with_port(&addresses);
        store(&self.resolved, addresses, ttl);
        Ok(found)
    }

    /// The addresses after a lookup in the background, or the expired ones when
    /// it takes long.
    async fn refreshed(&self) -> Vec<IpAddr> {
        let mut changes = self.resolved.subscribe();
        // Another lookup may have ended just before.
        let is_expired = changes.borrow().as_ref().is_none_or(|r| r.expires <= Instant::now());
        if is_expired {
            self.start_refresh();
            let _ = timeout(REFRESH_WAIT, changes.changed()).await;
        }
        changes.borrow().as_ref().map(|r| r.addresses.clone()).unwrap_or_default()
    }

    fn start_refresh(&self) {
        let mut refresh = self.refresh.lock().unwrap_or_else(PoisonError::into_inner);
        while refresh.try_join_next().is_some() {}
        if !refresh.is_empty() {
            return;
        }
        // It holds nothing of the upstream but what it writes to.
        let (host, servers) = (self.url.host.clone(), self.resources.bootstrap.clone());
        let resolved = self.resolved.clone();
        refresh.spawn(async move {
            match bootstrap(&host, &servers).await {
                Ok((addresses, ttl)) => store(&resolved, addresses, ttl),
                // The old ones beat none, unless newer ones arrived meanwhile.
                Err(_) => {
                    resolved.send_if_modified(|known| {
                        let now = Instant::now();
                        let expired = known.as_mut().filter(|r| r.expires <= now);
                        expired.map(|r| r.expires = now + REFRESH_AGAIN_AFTER).is_some()
                    });
                }
            }
        });
    }

    pub fn server_name(&self) -> Result<ServerName<'static>, TransportError> {
        ServerName::try_from(self.url.host.clone()).map_err(|e| TransportError::new("server name", e))
    }

    pub async fn tcp(&self) -> Result<TcpStream, TransportError> {
        let addresses = self.addresses().await?;
        let stream = timeout(CONNECT_TIMEOUT, connect_any(&addresses))
            .await
            .map_err(|_| TransportError("connection timed out".into()))??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    pub async fn tls(&self, alpn: &[&[u8]]) -> Result<TlsStream<TcpStream>, TransportError> {
        let stream = self.tcp().await?;
        let mut config = ClientConfig::clone(&self.resources.tls);
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let handshake = TlsConnector::from(Arc::new(config)).connect(self.server_name()?, stream);
        timeout(CONNECT_TIMEOUT, handshake)
            .await
            .map_err(|_| TransportError("TLS handshake timed out".into()))?
            .map_err(|e| TransportError::new("TLS", e))
    }
}

/// Tries addresses in order, starting the next one early when one is slow.
pub async fn connect_any(addresses: &[SocketAddr]) -> Result<TcpStream, TransportError> {
    staggered(addresses, |address| async move {
        TcpStream::connect(address).await.map_err(|e| TransportError::new(&address.to_string(), e))
    })
    .await
}

/// The first `attempt` that succeeds. The next address does not wait for a slow
/// one to fail, because a path without a route may never report that. The
/// attempts still running end with the winner, or when the caller gives up.
pub(super) async fn staggered<T: Send + 'static, F>(
    addresses: &[SocketAddr],
    mut attempt: impl FnMut(SocketAddr) -> F,
) -> Result<T, TransportError>
where
    F: Future<Output = Result<T, TransportError>> + Send + 'static,
{
    let mut attempts = JoinSet::new();
    let mut remaining = addresses.iter().copied();
    let mut last_error = TransportError("no address to connect to".into());
    loop {
        if let Some(address) = remaining.next() {
            attempts.spawn(attempt(address));
        }
        let waiting = remaining.len() > 0;
        tokio::select! {
            joined = attempts.join_next() => match joined {
                Some(Ok(Ok(connection))) => return Ok(connection),
                Some(Ok(Err(error))) => last_error = error,
                Some(Err(error)) => last_error = TransportError::new("connect", error),
                None => return Err(last_error),
            },
            () = tokio::time::sleep(NEXT_ADDRESS_AFTER), if waiting => {}
        }
        if attempts.is_empty() && !waiting {
            return Err(last_error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{LocalData, write_local};
    use std::net::UdpSocket;

    /// A bootstrap server that receives and never answers.
    struct SilentServer(UdpSocket);

    impl SilentServer {
        fn new() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            Self(socket)
        }

        fn address(&self) -> SocketAddr {
            self.0.local_addr().unwrap()
        }

        /// How many queries arrived since the last call.
        fn received(&self) -> usize {
            std::iter::from_fn(|| self.0.recv(&mut [0; 512]).ok()).count()
        }
    }

    const KNOWN: [u8; 4] = [192, 0, 2, 1];

    /// A connector whose address from the bootstrap servers has expired.
    fn expired(bootstrap: Vec<SocketAddr>) -> Connector {
        let resources = Resources::new(bootstrap, RootCertStore::empty());
        let connector = Connector::new("https://dns.example/".parse().unwrap(), vec![], &resources);
        set_known(&connector, KNOWN, Duration::ZERO);
        connector
    }

    fn set_known(connector: &Connector, address: [u8; 4], lifetime: Duration) {
        let resolved = Resolved { addresses: vec![address.into()], expires: Instant::now() + lifetime };
        connector.resolved.send_replace(Some(resolved));
    }

    /// The address that a connection would go to, and how long it waited.
    async fn address(connector: &Connector) -> (IpAddr, Duration) {
        let started = Instant::now();
        let address = connector.addresses().await.unwrap()[0].ip();
        (address, started.elapsed())
    }

    /// A bootstrap server that answers after this long with 192.0.2.2.
    async fn slow_server(after: Duration) -> SocketAddr {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            while let Ok((length, client)) = socket.recv_from(&mut buffer).await {
                let request = buffer[..length].to_vec();
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let query = Query::parse(&request).unwrap();
                    let data = [IpAddr::from([192, 0, 2, 2])];
                    let mut out = Vec::new();
                    write_local(&mut out, &request, &query, 0, LocalData::Addresses(&data), 600, 512);
                    socket.send_to(&out, client).await.unwrap();
                });
            }
        });
        server
    }

    /// An attempt at one address, which tells when it has ended or was dropped.
    struct FakeAttempt(tokio::sync::mpsc::UnboundedSender<u16>, u16);

    impl Drop for FakeAttempt {
        fn drop(&mut self) {
            let _ = self.0.send(self.1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_overlap_and_end_with_the_winner() {
        let addresses = [1, 2, 3].map(|port| SocketAddr::from(([192, 0, 2, 1], port)));
        let (ended, mut ends) = tokio::sync::mpsc::unbounded_channel();
        let started = Instant::now();
        // The first two addresses take every packet and never answer.
        let winner = staggered(&addresses, |address| {
            let attempt = FakeAttempt(ended.clone(), address.port());
            async move {
                if attempt.1 < 3 {
                    std::future::pending::<()>().await;
                }
                Ok(attempt.1)
            }
        });
        assert_eq!(winner.await.unwrap(), 3);
        assert_eq!(started.elapsed(), NEXT_ADDRESS_AFTER * 2);
        drop(ended);
        let mut over = Vec::new();
        while let Some(port) = ends.recv().await {
            over.push(port);
        }
        over.sort_unstable();
        assert_eq!(over, [1, 2, 3], "an attempt outlived the winner");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_attempt_does_not_wait_and_the_last_error_is_reported() {
        let addresses = [1, 2].map(|port| SocketAddr::from(([192, 0, 2, 1], port)));
        let started = Instant::now();
        let result: Result<(), _> = staggered(&addresses, |address| async move {
            Err(TransportError(format!("refused by port {}", address.port())))
        })
        .await;
        assert_eq!(result.unwrap_err().0, "refused by port 2");
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_bootstrap_servers_barely_delay_connections_to_known_addresses() {
        let servers = [SilentServer::new(), SilentServer::new()];
        let connector = expired(servers.iter().map(SilentServer::address).collect());
        let (old, waited) = address(&connector).await;
        assert_eq!(old, IpAddr::from(KNOWN));
        assert!(waited <= Duration::from_millis(500), "waited {waited:?} | expected: at most 500 ms");

        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(servers.iter().all(|server| server.received() > 0), "a server was not asked");
        assert_eq!(address(&connector).await, (KNOWN.into(), Duration::ZERO), "after the failure");
        assert_eq!(servers.each_ref().map(SilentServer::received), [0, 0]);

        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(address(&connector).await.0, IpAddr::from(KNOWN));
        assert!(servers[0].received() > 0, "not asked again after five minutes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_bootstrap_server_still_tells_a_changed_address() {
        let connector = expired(vec![slow_server(Duration::from_millis(800)).await]);
        assert_eq!(address(&connector).await.0, IpAddr::from(KNOWN), "before the answer is there");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(address(&connector).await, ([192, 0, 2, 2].into(), Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn one_lookup_serves_all_connections_and_ends_with_the_upstream() {
        let servers = [SilentServer::new(), SilentServer::new()];
        let connector = expired(servers.iter().map(SilentServer::address).collect());
        tokio::join!(address(&connector), address(&connector));
        assert_eq!(servers[0].received(), 2, "queries, one for A and one for AAAA");
        drop(connector);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(servers[1].received(), 0, "queries for an upstream that was removed");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_does_not_replace_a_newer_address() {
        let server = SilentServer::new();
        let connector = expired(vec![server.address()]);
        address(&connector).await;
        set_known(&connector, [192, 0, 2, 3], Duration::from_secs(3_600));
        // Past the five minutes for which a failure would keep an old address.
        tokio::time::sleep(Duration::from_secs(400)).await;
        server.received();
        assert_eq!(address(&connector).await, ([192, 0, 2, 3].into(), Duration::ZERO));
        assert_eq!(server.received(), 0, "the newer address expired early");
    }
}
