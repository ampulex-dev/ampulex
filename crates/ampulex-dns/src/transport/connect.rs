use super::{CONNECT_TIMEOUT, TransportError, clock::IssuedMeansStarted, udp};
use crate::wire::{Answer, Name, Query, TtlLimits, qtype};
use ampulex_platform::lock;
use ampulex_protocol::config::UpstreamUrl;
use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier, pki_types::ServerName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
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
    /// The authorities that `tls` and `quic` trust.
    pub roots: Arc<RootCertStore>,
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
            tls: Arc::new(client_tls(roots.clone(), &[])),
            roots,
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

/// What a lookup ended with, for everyone who waits for it; `None` while it runs.
type LookedUp = Option<Result<Vec<IpAddr>, TransportError>>;

/// What the bootstrap servers have told about an upstream.
#[derive(Default)]
struct Known {
    resolved: Option<Resolved>,
    /// The lookup that runs, or the last one.
    lookup: Option<watch::Receiver<LookedUp>>,
}

impl Known {
    fn store(&mut self, addresses: Vec<IpAddr>, ttl: u32) {
        let expires = Instant::now() + Duration::from_secs(ttl.clamp(300, 86_400).into());
        self.resolved = Some(Resolved { addresses, expires });
    }
}

/// Asks the bootstrap servers, each next one while the ones before may still
/// answer, so that silent ones do not use up the time of a query. The answer is
/// only a hint: TLS still proves that the server is the right one.
async fn bootstrap(host: &str, servers: &[SocketAddr]) -> Result<(Vec<IpAddr>, u32), TransportError> {
    let name: Name = host.parse().map_err(|e| TransportError::new("bootstrap", e))?;
    let limits = TtlLimits { min: 0, max: 86_400, negative: 60 };
    let found = staggered(servers, move |server| async move {
        let ask = |qtype: u16| async move {
            let query = Query::new(name, qtype);
            let raw = timeout(BOOTSTRAP_TIMEOUT, udp::exchange_with(&[server], &query)).await.ok()?.ok()?;
            Answer::parse(&raw, &query, limits).ok()
        };
        let (v4, v6) = tokio::join!(ask(qtype::A), ask(qtype::AAAA));
        let ttl = [&v4, &v6].into_iter().flatten().filter(|a| a.ttl > 0).map(|a| a.ttl).min().unwrap_or(0);
        let addresses: Vec<_> = [v4, v6].into_iter().flatten().flat_map(|a| a.addresses()).collect();
        if addresses.is_empty() {
            return Err(TransportError("no address".into()));
        }
        Ok((addresses, ttl))
    });
    found.await.map_err(|_| TransportError(format!("bootstrap found no address for {host:?}")))
}

/// Finds the addresses of an upstream and connects to them.
pub struct Connector {
    pub url: UpstreamUrl,
    pinned: Vec<IpAddr>,
    /// Shared with the lookup in the background.
    known: Arc<Mutex<Known>>,
    /// Holds that lookup, which goes on when a query that waits for it is
    /// dropped, and ends when the upstream is removed.
    lookups: Mutex<JoinSet<()>>,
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
            known: Arc::default(),
            lookups: Mutex::default(),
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
        let (mut lookup, old) = {
            let mut known = lock(&self.known);
            let old = match &known.resolved {
                Some(r) if r.expires > Instant::now() => return Ok(with_port(&r.addresses)),
                old => old.as_ref().map(|r| r.addresses.clone()),
            };
            (self.join_lookup(&mut known), old)
        };
        // Rare, and large: every waiting query would reserve the space.
        let found = Box::pin(async move { lookup.wait_for(Option::is_some).await.ok()?.clone() });
        match old {
            // Addresses of DNS providers rarely change, so old ones do after a
            // short wait. The lookup goes on and its result serves later.
            Some(old) => {
                let new = timeout(REFRESH_WAIT, found).await.ok().flatten().and_then(Result::ok);
                Ok(with_port(&new.unwrap_or(old)))
            }
            None => {
                let ended = || Err(TransportError("bootstrap ended without a result".into()));
                Ok(with_port(&found.await.unwrap_or_else(ended)?))
            }
        }
    }

    /// The lookup in the background that runs now, or a new one.
    fn join_lookup(&self, known: &mut Known) -> watch::Receiver<LookedUp> {
        // One whose sender is gone without a result was ended by a defect.
        if let Some(running) = &known.lookup
            && running.borrow().is_none()
            && running.has_changed().is_ok()
        {
            return running.clone();
        }
        let (result, lookup) = watch::channel(None);
        known.lookup = Some(lookup.clone());
        // It holds nothing of the upstream but what it writes to.
        let (host, servers) = (self.url.host.clone(), self.resources.bootstrap.clone());
        let known = self.known.clone();
        let mut lookups = lock(&self.lookups);
        while lookups.try_join_next().is_some() {}
        lookups.spawn(async move {
            let found = bootstrap(&host, &servers).await;
            {
                let mut known = lock(&known);
                match &found {
                    Ok((addresses, ttl)) => known.store(addresses.clone(), *ttl),
                    // The old ones beat none, unless newer ones arrived meanwhile.
                    Err(_) => {
                        let now = Instant::now();
                        if let Some(old) = known.resolved.as_mut().filter(|r| r.expires <= now) {
                            old.expires = now + REFRESH_AGAIN_AFTER;
                        }
                    }
                }
            }
            result.send_replace(Some(found.map(|(addresses, _)| addresses)));
        });
        lookup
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
        lock(&connector.known).resolved = Some(resolved);
    }

    /// A connector that has not looked up its address yet.
    fn unknown(bootstrap: Vec<SocketAddr>) -> Connector {
        let resources = Resources::new(bootstrap, RootCertStore::empty());
        Connector::new("https://dns.example/".parse().unwrap(), vec![], &resources)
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
        // More than are asked in the time that the connections wait.
        let servers = [(); 4].map(|()| SilentServer::new());
        let connector = expired(servers.iter().map(SilentServer::address).collect());
        tokio::join!(address(&connector), address(&connector));
        assert_eq!(servers[0].received(), 2, "queries, one for A and one for AAAA");
        drop(connector);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(servers[3].received(), 0, "queries for an upstream that was removed");
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_lookup_goes_on_when_a_query_is_dropped() {
        let connector = unknown(vec![slow_server(Duration::from_millis(800)).await]);
        let patience = Duration::from_millis(250);
        let mut dropped = 0;
        while timeout(patience, connector.addresses()).await.is_err() {
            dropped += 1;
            assert!(dropped < 10, "{dropped} queries of {patience:?} found no address: each started over");
        }
        assert_eq!(address(&connector).await, ([192, 0, 2, 2].into(), Duration::ZERO));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_bootstrap_servers_do_not_use_up_the_time_of_the_next() {
        let silent = [SilentServer::new(), SilentServer::new()];
        let mut servers: Vec<_> = silent.iter().map(SilentServer::address).collect();
        servers.push(slow_server(Duration::from_millis(10)).await);
        let connector = unknown(servers);
        let (found, waited) = address(&connector).await;
        assert_eq!(found, IpAddr::from([192, 0, 2, 2]));
        assert!(waited < Duration::from_secs(1), "waited {waited:?} | expected: less than 1 s");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_first_lookup_tells_all_who_wait_and_the_next_one_asks_again() {
        let server = SilentServer::new();
        let connector = unknown(vec![server.address()]);
        let expected = "bootstrap found no address for \"dns.example\"";
        let (first, second) = tokio::join!(connector.addresses(), connector.addresses());
        for result in [first, second] {
            assert_eq!(result.map_err(|e| e.0), Err(expected.to_owned()));
        }
        let asked = server.received();
        assert!((2..=4).contains(&asked), "{asked} datagrams | expected: A and AAAA of one lookup");
        assert!(connector.addresses().await.is_err());
        assert!(server.received() > 0, "no new lookup after a failure");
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
