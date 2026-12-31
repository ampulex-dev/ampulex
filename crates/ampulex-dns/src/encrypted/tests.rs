use super::*;
use crate::{
    server::{
        TCP_PIPELINE,
        tests::{resolver, resolver_with},
    },
    wire::{Answer, Query, TtlLimits, qtype},
};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::{AsyncReadExt, duplex},
    time::Instant,
};
use tokio_rustls::{TlsConnector, client};

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// An upstream that is never asked: the names of these tests are local.
fn unused() -> SocketAddr {
    "127.0.0.1:9".parse().unwrap()
}

/// A certificate for `localhost` and the client settings that trust it.
struct Authority {
    certificate: Arc<Certificate>,
    roots: RootCertStore,
}

impl Authority {
    fn new() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let chain = vec![CertificateDer::from(made.cert.der().to_vec())];
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.into())
            .unwrap();
        let certificate = Arc::new(Certificate::default());
        certificate.set(Some(server));
        let mut roots = RootCertStore::empty();
        roots.add(chain[0].clone()).unwrap();
        Self { certificate, roots }
    }

    /// A client, which keeps its sessions for later connections.
    fn client(&self, protocols: &[&[u8]]) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        client.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        Arc::new(client)
    }
}

async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    client: &Arc<ClientConfig>,
    stream: S,
) -> io::Result<client::TlsStream<S>> {
    let name = ServerName::try_from("localhost").unwrap();
    TlsConnector::from(client.clone()).connect(name, stream).await
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

fn slots(limit: u32) -> Arc<TcpSlots> {
    let slots = Arc::new(TcpSlots::default());
    slots.set_limit(limit);
    slots
}

fn query(name: &str, padded: bool) -> Vec<u8> {
    Query::new(name.parse().unwrap(), qtype::A).encode(7, padded)
}

fn answer(reply: &[u8], name: &str) -> Answer {
    let limits = TtlLimits { min: 0, max: 86_400, negative: 3600 };
    let mut asked = Query::new(name.parse().unwrap(), qtype::A);
    asked.id = 7;
    Answer::parse(reply, &asked, limits).unwrap()
}

/// Sends one query over DNS over TLS and returns the reply.
async fn ask(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), query: &[u8]) -> Vec<u8> {
    let mut frame = (query.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(query);
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = vec![0; usize::from(stream.read_u16().await.unwrap())];
    stream.read_exact(&mut reply).await.unwrap();
    reply
}

/// A DNS over TLS listener for `resolver`.
async fn dot(resolver: Arc<Resolver>, authority: &Authority, limit: u32) -> (SocketAddr, JoinHandle<()>) {
    let address = free_address();
    let task = serve_tls(resolver, slots(limit), authority.certificate.clone(), address).unwrap();
    (address, task)
}

#[tokio::test]
async fn answers_over_tls_and_pads_only_for_a_client_that_pads() {
    let authority = Authority::new();
    let (address, _task) = dot(resolver(unused()), &authority, 8).await;
    // With the protocol of DNS over TLS, and with none, as older clients do.
    for protocols in [&[&b"dot"[..]][..], &[]] {
        let client = authority.client(protocols);
        let mut stream = connect(&client, TcpStream::connect(address).await.unwrap()).await.unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), protocols.first().copied());
        let reply = ask(&mut stream, &query("nas.lan", false)).await;
        assert_eq!(answer(&reply, "nas.lan").addresses(), ["192.168.1.2".parse::<IpAddr>().unwrap()]);
        assert!(reply.len() < 100, "{} bytes without padding in the query", reply.len());
        let reply = ask(&mut stream, &query("nas.lan", true)).await;
        assert_eq!(reply.len(), 468, "a padded answer");
    }
}

#[tokio::test]
async fn a_returning_client_resumes_its_session() {
    let authority = Authority::new();
    let (address, _task) = dot(resolver(unused()), &authority, 8).await;
    let client = authority.client(&[b"dot"]);
    for expected in [HandshakeKind::Full, HandshakeKind::Resumed, HandshakeKind::Resumed] {
        let mut stream = connect(&client, TcpStream::connect(address).await.unwrap()).await.unwrap();
        // The tickets come before the first answer.
        ask(&mut stream, &query("nas.lan", false)).await;
        assert_eq!(stream.get_ref().1.handshake_kind(), Some(expected));
    }
}

#[tokio::test]
async fn a_refused_client_is_closed_before_the_handshake() {
    let authority = Authority::new();
    let resolver = resolver_with(unused(), |config| config.dns.allow = vec!["192.0.2.0/24".into()]);
    let (address, _task) = dot(resolver, &authority, 8).await;
    let stream = TcpStream::connect(address).await.unwrap();
    assert!(connect(&authority.client(&[]), stream).await.is_err());
}

#[tokio::test]
async fn connections_over_the_limit_are_closed() {
    let authority = Authority::new();
    let (address, _task) = dot(resolver(unused()), &authority, 1).await;
    let client = authority.client(&[]);
    let mut first = connect(&client, TcpStream::connect(address).await.unwrap()).await.unwrap();
    ask(&mut first, &query("nas.lan", false)).await;
    assert!(connect(&client, TcpStream::connect(address).await.unwrap()).await.is_err());
}

#[tokio::test]
async fn stopping_a_listener_ends_its_connections() {
    let authority = Authority::new();
    let slots = slots(8);
    let address = free_address();
    let task = serve_tls(resolver(unused()), slots.clone(), authority.certificate.clone(), address).unwrap();
    let mut stream =
        connect(&authority.client(&[]), TcpStream::connect(address).await.unwrap()).await.unwrap();
    ask(&mut stream, &query("nas.lan", false)).await;
    task.abort();
    let end = timeout(Duration::from_secs(5), stream.read_u8()).await;
    assert!(matches!(end, Ok(Err(_))), "expected: a closed connection | received: {end:?}");
    assert_eq!(slots.used(), 0, "slots of closed connections");
}

#[tokio::test]
async fn without_a_certificate_connections_are_closed() {
    let authority = Authority::new();
    let (address, _task) = dot(resolver(unused()), &authority, 8).await;
    authority.certificate.set(None);
    let stream = TcpStream::connect(address).await.unwrap();
    assert!(connect(&authority.client(&[]), stream).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_slow_handshake_is_cut_off() {
    let authority = Authority::new();
    let server = authority.certificate.tls.load_full();
    let (mut client, stream) = duplex(1 << 10);
    // The start of a record, and then nothing.
    client.write_all(&[0x16, 3, 1]).await.unwrap();
    let started = Instant::now();
    let served = serve_dot(resolver(unused()), server, stream, LOCAL).await;
    assert_eq!(served.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(started.elapsed(), HANDSHAKE_TIMEOUT);
}

#[cfg(feature = "https")]
mod https {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode, body::Bytes, client::conn};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    enum Client {
        Http1(conn::http1::SendRequest<Full<Bytes>>),
        Http2(conn::http2::SendRequest<Full<Bytes>>),
    }

    struct Reply {
        status: StatusCode,
        headers: hyper::HeaderMap,
        body: Bytes,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.get(name).and_then(|value| value.to_str().ok())
        }
    }

    impl Client {
        async fn over(stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static, is_h2: bool) -> Self {
            let stream = TokioIo::new(stream);
            if is_h2 {
                let (sender, connection) =
                    conn::http2::handshake(TokioExecutor::new(), stream).await.unwrap();
                tokio::spawn(connection);
                Self::Http2(sender)
            } else {
                let (sender, connection) = conn::http1::handshake(stream).await.unwrap();
                tokio::spawn(connection);
                Self::Http1(sender)
            }
        }

        async fn connect(address: SocketAddr, authority: &Authority, is_h2: bool) -> Self {
            let protocol: &[u8] = if is_h2 { b"h2" } else { b"http/1.1" };
            let client = authority.client(&[protocol]);
            let stream = connect(&client, TcpStream::connect(address).await.unwrap()).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(protocol));
            Self::over(stream, is_h2).await
        }

        async fn send(&mut self, method: Method, path: &str, kind: Option<&str>, body: Vec<u8>) -> Reply {
            let target = match self {
                Self::Http1(_) => path.to_owned(),
                Self::Http2(_) => format!("https://localhost{path}"),
            };
            let mut request = Request::builder().method(method).uri(target);
            if let Self::Http1(_) = self {
                request = request.header("host", "localhost");
            }
            if let Some(kind) = kind {
                request = request.header("content-type", kind);
            }
            let request = request.body(Full::new(Bytes::from(body))).unwrap();
            let response = match self {
                Self::Http1(sender) => {
                    sender.ready().await.unwrap();
                    sender.send_request(request).await.unwrap()
                }
                Self::Http2(sender) => sender.send_request(request).await.unwrap(),
            };
            let (parts, body) = response.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            Reply { status: parts.status, headers: parts.headers, body }
        }

        async fn post(&mut self, message: Vec<u8>) -> Reply {
            self.send(Method::POST, "/dns-query", Some("application/dns-message"), message).await
        }
    }

    async fn doh(resolver: Arc<Resolver>, authority: &Authority) -> (SocketAddr, JoinHandle<()>) {
        let address = free_address();
        let task = serve_https(resolver, slots(8), authority.certificate.clone(), address).unwrap();
        (address, task)
    }

    #[tokio::test]
    async fn answers_get_and_post_over_both_versions_of_http() {
        let authority = Authority::new();
        let (address, _task) = doh(resolver(unused()), &authority).await;
        for is_h2 in [true, false] {
            let mut client = Client::connect(address, &authority, is_h2).await;
            let posted = client.post(query("nas.lan", false)).await;
            let get = format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(query("nas.lan", false)));
            let got = client.send(Method::GET, &get, None, Vec::new()).await;
            for reply in [posted, got] {
                assert_eq!(reply.status, StatusCode::OK, "h2: {is_h2}");
                assert_eq!(reply.header("content-type"), Some("application/dns-message"));
                assert_eq!(reply.header("cache-control"), Some("max-age=60"));
                assert_eq!(reply.header("set-cookie"), None);
                assert_eq!(reply.header("access-control-allow-origin"), None);
                let address: IpAddr = "192.168.1.2".parse().unwrap();
                assert_eq!(answer(&reply.body, "nas.lan").addresses(), [address]);
                assert!(reply.body.len() < 100, "{} bytes", reply.body.len());
            }
            assert_eq!(client.post(query("nas.lan", true)).await.body.len(), 468, "a padded answer");
            // Far longer than a UDP query may be.
            let mut long = query("nas.lan", false);
            let at = long.len() - 2;
            long[at..].copy_from_slice(&2004u16.to_be_bytes());
            long.extend_from_slice(&[0, 12, 7, 208]);
            long.resize(long.len() + 2000, 0);
            let get = format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(&long));
            assert_eq!(client.send(Method::GET, &get, None, Vec::new()).await.status, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn refuses_everything_else() {
        let authority = Authority::new();
        let (address, _task) = doh(resolver(unused()), &authority).await;
        let dns = Some("application/dns-message");
        for is_h2 in [true, false] {
            let cases = [
                (Method::GET, "/", None, vec![], StatusCode::NOT_FOUND),
                (Method::POST, "/dns-query/phone", dns, query("nas.lan", false), StatusCode::NOT_FOUND),
                (Method::PUT, "/dns-query", dns, vec![], StatusCode::METHOD_NOT_ALLOWED),
                (Method::OPTIONS, "/dns-query", None, vec![], StatusCode::METHOD_NOT_ALLOWED),
                (Method::POST, "/dns-query", None, vec![0; 20], StatusCode::UNSUPPORTED_MEDIA_TYPE),
                (Method::POST, "/dns-query", Some("text/plain"), vec![], StatusCode::UNSUPPORTED_MEDIA_TYPE),
                (Method::POST, "/dns-query", dns, vec![0; 5], StatusCode::BAD_REQUEST),
                (Method::GET, "/dns-query", None, vec![], StatusCode::BAD_REQUEST),
                (Method::GET, "/dns-query?dns=%21", None, vec![], StatusCode::BAD_REQUEST),
                (Method::POST, "/dns-query", dns, vec![0; MAX + 1], StatusCode::PAYLOAD_TOO_LARGE),
            ];
            for (method, path, kind, body, expected) in cases {
                // A refused body can end an HTTP/1.1 connection.
                let mut client = Client::connect(address, &authority, is_h2).await;
                let case = format!("h2: {is_h2} | {method} {path} {kind:?}, {} bytes", body.len());
                let reply = client.send(method, path, kind, body).await;
                assert_eq!(reply.status, expected, "{case}");
                if expected == StatusCode::METHOD_NOT_ALLOWED {
                    assert_eq!(reply.header("allow"), Some("GET, POST"), "{case}");
                }
            }
        }
    }

    const MAX: usize = crate::wire::MAX_MESSAGE;

    #[tokio::test]
    async fn a_returning_browser_resumes_its_session() {
        let authority = Authority::new();
        let (address, _task) = doh(resolver(unused()), &authority).await;
        let client = authority.client(&[b"h2"]);
        for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut stream = connect(&client, TcpStream::connect(address).await.unwrap()).await.unwrap();
            // Reading takes in the tickets.
            let mut first = [0; 1];
            stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0").await.unwrap();
            stream.read_exact(&mut first).await.unwrap();
            assert_eq!(stream.get_ref().1.handshake_kind(), Some(expected));
        }
    }

    #[tokio::test]
    async fn a_client_over_the_rate_limit_is_told_so() {
        let resolver = resolver_with(unused(), |config| config.dns.rate_limit = 1);
        let (client, stream) = duplex(1 << 16);
        // Loopback has no limit, so this client is another machine.
        let other = IpAddr::from([192, 168, 1, 9]);
        tokio::spawn(crate::https::serve(resolver, stream, other, true));
        let mut client = Client::over(client, true).await;
        let mut statuses = Vec::new();
        for _ in 0..4 {
            statuses.push(client.post(query("nas.lan", false)).await.status);
        }
        assert_eq!(statuses[..2], [StatusCode::OK; 2], "a burst of twice the rate");
        assert_eq!(statuses[3], StatusCode::TOO_MANY_REQUESTS, "{statuses:?}");
    }

    /// `big.lan` has an answer of about 64 KB.
    fn with_a_large_answer() -> Arc<Resolver> {
        resolver_with(unused(), |config| {
            let record = |name: &str, n: u32| ampulex_protocol::config::RecordConfig {
                name: name.into(),
                value: std::net::Ipv4Addr::from(0x0a00_0000 + n).to_string(),
                ttl: 60,
            };
            config.dns.record = (0..4000).map(|n| record("big.lan", n)).collect();
            config.dns.record.push(record("nas.lan", 1));
        })
    }

    type Streams = h2::client::SendRequest<Bytes>;

    /// An HTTP/2 client that takes only `window` bytes of each answer.
    async fn client_with_window(
        resolver: Arc<Resolver>,
        window: u32,
    ) -> (Streams, JoinHandle<io::Result<()>>) {
        let (client, stream) = duplex(1 << 16);
        let server = tokio::spawn(crate::https::serve(resolver, stream, LOCAL, true));
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(window);
        let (sender, connection) = builder.handshake::<_, Bytes>(client).await.unwrap();
        tokio::spawn(connection);
        (sender, server)
    }

    /// Asks for `name` and returns the answer, whose body nobody takes.
    async fn get(sender: &Streams, name: &str) -> Option<hyper::Response<h2::RecvStream>> {
        let uri = format!("https://localhost/dns-query?dns={}", URL_SAFE_NO_PAD.encode(query(name, false)));
        let mut sender = sender.clone().ready().await.ok()?;
        let request = Request::get(uri).body(()).unwrap();
        sender.send_request(request, true).ok()?.0.await.ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_take_its_answers_is_closed() {
        for window in [0, 1] {
            let (sender, server) = client_with_window(with_a_large_answer(), window).await;
            let started = Instant::now();
            let mut held = Vec::new();
            let mut statuses = Vec::new();
            for _ in 0..31 {
                let answer = get(&sender, "big.lan").await.unwrap();
                statuses.push(answer.status().as_u16());
                held.push(answer);
            }
            let kept = statuses.iter().filter(|&&status| status == 200).count();
            assert_eq!(kept, 4, "window {window} | answers of 64 KB kept: {statuses:?}");
            assert!(statuses[4..].iter().all(|&status| status == 503), "window {window} | {statuses:?}");
            // Small queries on the last stream do not keep the connection.
            for second in 1..60 {
                if server.is_finished() {
                    break;
                }
                if second % 9 == 0 {
                    held.extend(get(&sender, "nas.lan").await);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let elapsed = started.elapsed();
            assert!(
                server.is_finished() && elapsed <= TCP_IDLE + CLOSING_AT_MOST,
                "window {window} | open after {elapsed:?} | expected: closed {TCP_IDLE:?} after the answer"
            );
        }
    }

    const CLOSING_AT_MOST: Duration = Duration::from_secs(3);

    #[tokio::test]
    async fn answers_that_are_taken_give_their_room_back() {
        let (sender, _server) = client_with_window(with_a_large_answer(), 1 << 20).await;
        for n in 0..12 {
            let answer = get(&sender, "big.lan").await.unwrap();
            assert_eq!(answer.status().as_u16(), 200, "answer {n}");
            let mut body = answer.into_body();
            while let Some(data) = body.data().await {
                body.flow_control().release_capacity(data.unwrap().len()).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_connection_has_a_limit_of_streams() {
        let (sender, _server) = client_with_window(resolver(unused()), 0).await;
        get(&sender, "nas.lan").await.unwrap();
        assert_eq!(sender.current_max_send_streams(), TCP_PIPELINE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_connection_is_closed() {
        for is_h2 in [true, false] {
            let (client, stream) = duplex(1 << 16);
            let server = tokio::spawn(crate::https::serve(resolver(unused()), stream, LOCAL, is_h2));
            let mut client = Client::over(client, is_h2).await;
            let started = Instant::now();
            tokio::time::sleep(TCP_IDLE - Duration::from_secs(1)).await;
            assert_eq!(client.post(query("nas.lan", false)).await.status, StatusCode::OK);
            // The client may be gone before the last bytes of the server are.
            let _ = server.await.unwrap();
            let expected = TCP_IDLE * 2 - Duration::from_secs(1);
            let elapsed = started.elapsed();
            assert!(
                elapsed >= expected && elapsed <= expected + Duration::from_secs(2),
                "h2: {is_h2} | closed after {elapsed:?} | expected: {TCP_IDLE:?} after the request"
            );
        }
    }

    /// Request heads that never end do not count as activity.
    #[tokio::test(start_paused = true)]
    async fn a_head_that_arrives_byte_by_byte_is_cut_off() {
        let (mut client, stream) = duplex(1 << 12);
        let server = tokio::spawn(crate::https::serve(resolver(unused()), stream, LOCAL, false));
        let started = Instant::now();
        for byte in b"GET /dns-query HTTP/1.1\r\nhost: a\r\n" {
            if client.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let _ = server.await.unwrap();
        assert!(started.elapsed() <= TCP_IDLE + Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_never_ends_is_refused() {
        let (mut client, stream) = duplex(1 << 12);
        tokio::spawn(crate::https::serve(resolver(unused()), stream, LOCAL, false));
        let head = b"POST /dns-query HTTP/1.1\r\nhost: a\r\ncontent-type: application/dns-message\r\n\
            content-length: 50\r\n\r\n";
        client.write_all(head).await.unwrap();
        let started = Instant::now();
        let mut status = [0; 12];
        client.read_exact(&mut status).await.unwrap();
        assert_eq!((&status[..], started.elapsed()), (&b"HTTP/1.1 408"[..], TCP_IDLE));
    }
}
