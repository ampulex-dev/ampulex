//! UDP and TCP listeners in front of the resolver. Those for clients that
//! encrypt their queries are in [`crate::encrypted`].

use crate::{
    limiter,
    resolver::{Resolver, Step},
    wire::{self, HEADER, framed},
};
use ampulex_platform::{
    listen,
    udp::{Batch, ServerSocket},
};
use ampulex_protocol::net::canonical;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

/// Idle TCP clients are disconnected after this long.
pub(crate) const TCP_IDLE: Duration = Duration::from_secs(10);
/// Answers one TCP client may have outstanding.
pub(crate) const TCP_PIPELINE: usize = 32;
/// Connections every client may have, whatever the limit for all is.
const MIN_PER_CLIENT: u32 = 8;

/// Connections in use, shared by all TCP listeners.
#[derive(Default)]
pub struct TcpSlots {
    used: AtomicU32,
    limit: AtomicU32,
    clients: Mutex<HashMap<Holder, u32>>,
}

/// Who holds slots: one address, or all addresses of one IPv6 /64 together.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Holder {
    Address(IpAddr),
    Network(IpAddr),
}

impl TcpSlots {
    pub fn set_limit(&self, limit: u32) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    fn take(self: &Arc<Self>, client: IpAddr) -> Option<TcpSlot> {
        // One device can use many addresses of its /64, but all devices of a
        // home share one too, so the network gets more than one address.
        let network = client.is_ipv6().then(|| Holder::Network(limiter::key(client)));
        let slot = TcpSlot(self.clone(), [Some(Holder::Address(client)), network]);
        let (of_client, of_network) = {
            let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            let mut count = |holder| {
                let count = clients.entry(holder).or_default();
                *count += 1;
                *count
            };
            (count(Holder::Address(client)), network.map_or(0, count))
        };
        let before = self.used.fetch_add(1, Ordering::Relaxed);
        let limit = self.limit.load(Ordering::Relaxed);
        // One client must not keep the others out. A forwarder on this
        // machine asks for everyone.
        let share = |part: u32| if client.is_loopback() { limit } else { (limit / part).max(MIN_PER_CLIENT) };
        (before < limit && of_client <= share(4) && of_network <= share(2)).then_some(slot)
    }
}

/// One used connection; dropping it frees the slot.
struct TcpSlot(Arc<TcpSlots>, [Option<Holder>; 2]);

impl Drop for TcpSlot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Relaxed);
        let mut clients = self.0.clients.lock().unwrap_or_else(PoisonError::into_inner);
        for holder in self.1.into_iter().flatten() {
            if let Some(count) = clients.get_mut(&holder) {
                *count -= 1;
                if *count == 0 {
                    clients.remove(&holder);
                }
            }
        }
    }
}

/// Where a UDP listener gets its queries from.
trait BatchSource {
    fn receive_batch(&self, batch: &mut Batch) -> impl Future<Output = io::Result<()>> + Send;
}

impl BatchSource for ServerSocket {
    fn receive_batch(&self, batch: &mut Batch) -> impl Future<Output = io::Result<()>> + Send {
        self.receive(batch)
    }
}

/// Waits for the next queries. An error must not end the listener, so it is
/// printed, and after a pause the socket is tried again.
async fn next_batch(source: &impl BatchSource, batch: &mut Batch) {
    while let Err(error) = source.receive_batch(batch).await {
        eprintln!("ampulexd: cannot receive DNS queries over UDP: {error}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Serves UDP on one address until the task is aborted.
pub fn serve_udp(resolver: Arc<Resolver>, address: SocketAddr) -> io::Result<JoinHandle<()>> {
    let socket = Arc::new(ServerSocket::bind(address)?);
    Ok(tokio::spawn(async move {
        let mut batch = Batch::default();
        let mut out = Vec::with_capacity(1232);
        loop {
            next_batch(&*socket, &mut batch).await;
            for (peer, request) in batch.iter() {
                match resolver.begin(request, peer.address.ip(), true, &mut out) {
                    Step::Reply => {
                        let _ = socket.try_reply(peer, &out);
                    }
                    Step::Silent => {}
                    Step::Wait(pending) => {
                        let (resolver, socket) = (resolver.clone(), socket.clone());
                        tokio::spawn(async move {
                            let mut out = Vec::new();
                            resolver.finish(pending, &mut out).await;
                            let _ = socket.reply(peer, &out).await;
                        });
                    }
                }
            }
        }
    }))
}

/// Serves TCP on one address until the task is aborted.
pub fn serve_tcp(
    resolver: Arc<Resolver>,
    slots: Arc<TcpSlots>,
    address: SocketAddr,
) -> io::Result<JoinHandle<()>> {
    accept(resolver, slots, address, false, serve_stream)
}

/// The slot of a new connection, or `None` when it has to close at once.
fn admit(resolver: &Resolver, slots: &Arc<TcpSlots>, client: IpAddr, encrypted: bool) -> Option<TcpSlot> {
    // Strangers would only hold a slot.
    if !resolver.allows(client) {
        return None;
    }
    let slot = slots.take(client)?;
    // A TLS handshake can cost a signature, so the rate limit is asked before.
    (!encrypted || resolver.take_token(client)).then_some(slot)
}

/// Accepts the connections of clients that may ask, as far as the limits allow,
/// and serves each one in a task of its own. With `encrypted`, a connection
/// costs as much of the rate limit as a query, and it ends with the listener,
/// so that turning the service off closes it.
pub(crate) fn accept<F>(
    resolver: Arc<Resolver>,
    slots: Arc<TcpSlots>,
    address: SocketAddr,
    encrypted: bool,
    serve: impl Fn(Arc<Resolver>, TcpStream, SocketAddr) -> F + Send + 'static,
) -> io::Result<JoinHandle<()>>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let listener = listen::tcp(address)?;
    Ok(tokio::spawn(async move {
        // The connections that end with this task.
        let mut owned = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                // Forgets those that are finished.
                Some(_) = owned.join_next() => continue,
            };
            match accepted {
                Ok((stream, peer)) => {
                    let client = canonical(peer.ip());
                    let Some(slot) = admit(&resolver, &slots, client, encrypted) else { continue };
                    let served = serve(resolver.clone(), stream, peer);
                    let connection = async move {
                        let _ = served.await;
                        drop(slot);
                    };
                    if encrypted {
                        owned.spawn(connection);
                    } else {
                        tokio::spawn(connection);
                    }
                }
                // Usually out of descriptors; give other tasks time to free some.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }))
}

async fn serve_stream(resolver: Arc<Resolver>, stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let (reader, writer) = stream.into_split();
    serve_halves(resolver, reader, writer, peer.ip(), false).await
}

/// Answers the queries of one stream. `encrypted` says that others cannot read
/// it, so that the size of an answer is all they can learn from it.
pub(crate) async fn serve_halves(
    resolver: Arc<Resolver>,
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    client: IpAddr,
    encrypted: bool,
) -> io::Result<()> {
    let (replies, mut queue) = mpsc::channel::<Vec<u8>>(TCP_PIPELINE);
    let write = async move {
        while let Some(reply) = queue.recv().await {
            // TLS keeps what the socket did not take until it is flushed.
            let sent = async {
                writer.write_all(&reply).await?;
                writer.flush().await
            };
            timeout(TCP_IDLE, sent).await??;
        }
        io::Result::Ok(())
    };
    let read = async move {
        let mut request = Vec::new();
        let mut out = Vec::new();
        loop {
            let length = match timeout(TCP_IDLE, reader.read_u16()).await {
                Ok(Ok(length)) => usize::from(length),
                // Closed or idle: outstanding answers are still written.
                _ => return io::Result::Ok(()),
            };
            if length < HEADER {
                return Ok(());
            }
            request.resize(length, 0);
            timeout(TCP_IDLE, reader.read_exact(&mut request)).await??;
            // Reserving first bounds both answers and tasks of this client.
            let Ok(permit) = replies.clone().reserve_owned().await else { return Ok(()) };
            let padded = encrypted && wire::wants_padding(&request);
            match resolver.begin(&request, client, false, &mut out) {
                Step::Reply => {
                    if padded {
                        wire::pad(&mut out);
                    }
                    drop(permit.send(framed(&out)));
                }
                Step::Silent => return Ok(()),
                Step::Wait(pending) => {
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        let mut out = Vec::new();
                        resolver.finish(pending, &mut out).await;
                        if padded {
                            wire::pad(&mut out);
                        }
                        permit.send(framed(&out));
                    });
                }
            }
        }
    };
    let (mut read, mut write) = (pin!(read), pin!(write));
    tokio::select! {
        // No more queries, but the answers to earlier ones may still come.
        read = &mut read => read.and(write.await),
        // Nobody can get an answer any more. Reading must end now: on Windows
        // it could go on without an end and keep the processor busy.
        written = &mut write => written,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        resolver::{Event, Filter, Observer},
        transport::Resources,
        wire::{LocalData, Query, qtype, write_local},
    };
    use ampulex_filter::Compiler;
    use ampulex_policy::PolicyEngine;
    use ampulex_protocol::{Config, config::RecordConfig};
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{duplex, split},
        net::UdpSocket,
        time::Instant,
    };

    struct IgnoringObserver;

    impl Observer for IgnoringObserver {
        fn query(&self, _: &Event<'_>) {}
        fn refused(&self) {}
    }

    /// Answers `nas.lan` itself and asks `upstream` for everything else.
    pub(crate) fn resolver(upstream: SocketAddr) -> Arc<Resolver> {
        resolver_with(upstream, |_| {})
    }

    pub(crate) fn resolver_with(upstream: SocketAddr, change: impl FnOnce(&mut Config)) -> Arc<Resolver> {
        let mut config = Config::default();
        config.dns.record =
            vec![RecordConfig { name: "nas.lan".into(), value: "192.168.1.2".into(), ttl: 60 }];
        config.dns.pool.truncate(1);
        config.dns.pool[0].fallback = None;
        config.dns.pool[0].upstreams =
            vec![ampulex_protocol::config::UpstreamConfig::Url(format!("udp://{upstream}"))];
        change(&mut config);
        let policy = PolicyEngine::new(&config);
        let rules = policy.domain_rules(Arc::new(Compiler::new(1, vec![]).build().unwrap()));
        let filter = Filter { policy, rules, enabled: true };
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        Resolver::new(&config, &resources, filter, Arc::new(IgnoringObserver)).unwrap()
    }

    fn framed_query(name: &str) -> Vec<u8> {
        framed(&Query::new(name.parse().unwrap(), qtype::A).encode(7, false))
    }

    /// The writing half of a connection whose client is gone.
    struct LostConnection;

    impl AsyncWrite for LostConnection {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reading_ends_when_an_answer_cannot_be_written() {
        let (mut client, server) = duplex(1 << 10);
        // The reading half stays open and silent, as it can on Windows.
        let (reader, _writer) = split(server);
        client.write_all(&framed_query("nas.lan")).await.unwrap();
        let started = Instant::now();
        let resolver = resolver("127.0.0.1:9".parse().unwrap());
        let served =
            serve_halves(resolver, reader, LostConnection, IpAddr::from([127, 0, 0, 1]), false).await;
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(started.elapsed(), Duration::ZERO, "time from the lost answer to the end of reading");
    }

    #[tokio::test]
    async fn a_client_that_only_stops_asking_gets_its_answers() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(upstream.local_addr().unwrap());
        // Programs that intercept local connections close a half-closed one, so no real socket.
        let (mut client, server) = duplex(1 << 10);
        let (reader, writer) = split(server);
        let server =
            tokio::spawn(serve_halves(resolver, reader, writer, IpAddr::from([127, 0, 0, 1]), false));

        client.write_all(&framed_query("example.com")).await.unwrap();
        client.write_all(&framed_query("example.org")).await.unwrap();
        client.shutdown().await.unwrap();
        let mut buffer = [0; 1500];
        let mut waiting = Vec::new();
        for _ in 0..2 {
            let (length, from) = upstream.recv_from(&mut buffer).await.unwrap();
            waiting.push((buffer[..length].to_vec(), from));
        }
        // The server has seen the end of the queries before the answers come.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_finished(), "connection: closed | expected: open, two answers are outstanding");
        for (request, from) in waiting {
            let query = Query::parse(&request).unwrap();
            let mut answer = Vec::new();
            write_local(&mut answer, &request, &query, 0, LocalData::Empty, 60, 1232);
            upstream.send_to(&answer, from).await.unwrap();
        }
        let mut answers = Vec::new();
        client.read_to_end(&mut answers).await.unwrap();
        let first = usize::from(u16::from_be_bytes([answers[0], answers[1]])) + 2;
        let second = usize::from(u16::from_be_bytes([answers[first], answers[first + 1]])) + 2;
        assert_eq!(answers.len(), first + second, "two whole answers");
        server.await.unwrap().unwrap();
    }

    /// Fails three times before it receives. Counts the calls.
    struct FailingSocket(AtomicU32);

    impl BatchSource for FailingSocket {
        async fn receive_batch(&self, _: &mut Batch) -> io::Result<()> {
            let calls = self.0.fetch_add(1, Ordering::Relaxed);
            if calls < 3 { Err(io::ErrorKind::OutOfMemory.into()) } else { Ok(()) }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_udp_listener_goes_on_after_a_receive_error() {
        let socket = FailingSocket(AtomicU32::new(0));
        let started = Instant::now();
        next_batch(&socket, &mut Batch::default()).await;
        assert_eq!(socket.0.load(Ordering::Relaxed), 4, "calls: three errors and one batch");
        assert_eq!(started.elapsed(), Duration::from_millis(300), "a pause after each error");
    }

    #[tokio::test]
    async fn a_padded_query_without_encryption_gets_no_padding() {
        let resolver = resolver("127.0.0.1:9".parse().unwrap());
        let (mut client, server) = duplex(1 << 12);
        let (reader, writer) = split(server);
        tokio::spawn(serve_halves(resolver, reader, writer, IpAddr::from([127, 0, 0, 1]), false));
        let query = Query::new("nas.lan".parse().unwrap(), qtype::A).encode(7, true);
        client.write_all(&framed(&query)).await.unwrap();
        let length = client.read_u16().await.unwrap();
        assert!(length < 100, "answer of {length} bytes | expected: no padding over plain TCP");
    }

    #[tokio::test]
    async fn an_encrypted_connection_costs_a_token_before_its_handshake() {
        let resolver = resolver_with("127.0.0.1:9".parse().unwrap(), |config| {
            config.dns.rate_limit = 1;
            config.dns.rate_limit_exempt = vec!["192.168.1.7".into()];
        });
        let slots = Arc::new(TcpSlots::default());
        slots.set_limit(64);
        let client = IpAddr::from([192, 168, 1, 9]);
        let admitted = |client, encrypted| admit(&resolver, &slots, client, encrypted).is_some();
        // A normal client with a low limit: a burst of two is a connection and
        // its query.
        assert!(admitted(client, true));
        let query = Query::new("nas.lan".parse().unwrap(), qtype::A).encode(7, false);
        assert!(matches!(resolver.begin(&query, client, false, &mut Vec::new()), Step::Reply));
        assert!(!admitted(client, true), "expected: no handshake without a token");
        assert!(admitted(client, false), "plain TCP pays with its queries");
        for exempt in [IpAddr::from([192, 168, 1, 7]), IpAddr::from([127, 0, 0, 1])] {
            assert!((0..8).all(|_| admitted(exempt, true)), "{exempt} has no limit");
        }
    }

    #[test]
    fn one_ipv6_network_takes_at_most_half_of_the_slots() {
        let slots = Arc::new(TcpSlots::default());
        slots.set_limit(64);
        let device = |n: u16| IpAddr::from([0xfd00, 0, 0, 1, 0, 0, 0, n]);
        let mut held: Vec<_> = (0..16).map(|_| slots.take(device(1)).unwrap()).collect();
        assert!(slots.take(device(1)).is_none(), "a quarter for one address");
        held.push(slots.take(device(2)).expect("a neighbour in the same /64"));
        held.extend((3..18).map(|n| slots.take(device(n)).unwrap()));
        assert!(slots.take(device(99)).is_none(), "many addresses of one /64 above half of all slots");
        assert!(slots.take(IpAddr::from([0xfd00, 0, 0, 2, 0, 0, 0, 1])).is_some(), "another network");
        drop(held);
        assert!(slots.take(device(99)).is_some(), "freed slots can be used again");
        // Loopback has no share of its own, over IPv6 too.
        let local: Vec<_> = (0..64).map(|_| slots.take("::1".parse().unwrap()).unwrap()).collect();
        drop(local);
        assert_eq!((slots.used(), slots.clients.lock().unwrap().len()), (0, 0));
    }

    #[test]
    fn one_client_cannot_take_all_slots() {
        let slots = Arc::new(TcpSlots::default());
        slots.set_limit(64);
        let (greedy, other) = (IpAddr::from([192, 168, 1, 2]), IpAddr::from([192, 168, 1, 3]));
        let mut held: Vec<_> = (0..16).map(|_| slots.take(greedy).unwrap()).collect();
        assert!(slots.take(greedy).is_none(), "a quarter of the limit");
        assert!(slots.take(other).is_some());
        held.pop();
        assert!(slots.take(greedy).is_some(), "a freed slot can be used again");
        drop(held);
        let local: Vec<_> = (0..64).map(|_| slots.take(IpAddr::from([127, 0, 0, 1])).unwrap()).collect();
        assert!(slots.take(other).is_none(), "the limit for all");
        drop(local);
        assert_eq!((slots.used(), slots.clients.lock().unwrap().len()), (0, 0));
    }
}
