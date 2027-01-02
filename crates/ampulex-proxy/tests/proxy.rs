//! The whole proxy between real clients and origins, with a scripted core.

mod ports;

use ampulex_protocol::{
    config::{DownloadBuffer, OverLimit},
    net::Network,
};
use ampulex_proxy::ipc::{self, Action, Bootstrap, Decision, Report, RuleSet, Settings, ToCore, ToProxy};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{Request, Response, StatusCode, body::Frame, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PAGE: &str =
    "<html><head><script src=\"/app.js\"></script></head><body><div class=\"ad\">x</div></body></html>";
static NEXT: AtomicU32 = AtomicU32::new(0);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A public authority that exists only in these tests.
struct FakeAuthority {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
}

impl FakeAuthority {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let der = params.self_signed(&key).unwrap().der().clone();
        Self { issuer: Issuer::new(params, key), der }
    }

    fn server(&self, name: &str, expired: bool, alpn: &[&[u8]]) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        if expired {
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(20);
            params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(10);
        }
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }
}

/// The one that signs the origins, and that the proxy and its devices trust.
static AUTHORITY: LazyLock<FakeAuthority> = LazyLock::new(FakeAuthority::new);
/// The answers of a core that has `site.example` inspected.
const INSPECT_SITE: &[(&str, Action)] = &[("site.example", Action::Inspect)];

/// How much of the endless download the origin managed to send.
static ENDLESS: AtomicUsize = AtomicUsize::new(0);
static ENDLESS_H2: AtomicUsize = AtomicUsize::new(0);

/// Waits until an origin stops sending because nobody reads. A slow machine
/// needs a while to fill the buffers of the system, which hold most of it. A
/// busy one also pauses in between, so one quiet second is not a halt.
async fn assert_it_halts(sent_by_origin: &AtomicUsize) {
    let (mut sent, mut quiet_seconds) = (0, 0);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = std::mem::replace(&mut sent, sent_by_origin.load(Ordering::Relaxed));
        assert!(sent < 24 << 20, "{sent} bytes left the origin");
        quiet_seconds = if sent == before { quiet_seconds + 1 } else { 0 };
        if quiet_seconds == 3 {
            break;
        }
    }
    assert_eq!(quiet_seconds, 3, "the origin keeps sending: {sent} bytes so far");
}

async fn origin_response(
    mut request: Request<Incoming>,
) -> Result<Response<UnsyncBoxBody<Bytes, Infallible>>, Infallible> {
    let host = request.headers().get("host").map(|h| h.to_str().unwrap().to_owned());
    let builder = Response::builder();
    Ok(match request.uri().path() {
        "/page" => builder
            .header("content-type", "text/html; charset=utf-8")
            .header("content-length", PAGE.len())
            .header("content-security-policy", "script-src 'self'")
            .header("alt-svc", "h3=\":443\"")
            .body(Full::from(PAGE).boxed_unsync())
            .unwrap(),
        "/headers" => {
            let received = request.headers().get("cookie").map_or(0, |c| c.len());
            let body = Full::from(received.to_string()).boxed_unsync();
            builder.header("x-large", "y".repeat(40_000)).body(body).unwrap()
        }
        "/endless" => {
            let body = StreamBody::new(Endless(&ENDLESS));
            builder.body(body.boxed_unsync()).unwrap()
        }
        "/endless-h2" => {
            let body = StreamBody::new(Endless(&ENDLESS_H2));
            builder.body(body.boxed_unsync()).unwrap()
        }
        "/moved" => builder
            .status(StatusCode::FOUND)
            .header("location", "/page")
            .header("content-type", "text/html")
            .header("etag", "\"m\"")
            .body(Full::from(PAGE).boxed_unsync())
            .unwrap(),
        // Redirect statuses whose body a browser shows, without a `location`.
        path @ ("/300" | "/302") => builder
            .status(path[1..].parse::<u16>().unwrap())
            .header("content-type", "text/html")
            .body(Full::from(PAGE).boxed_unsync())
            .unwrap(),
        "/socket" => {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut stream = TokioIo::new(upgrade.await.unwrap());
                let mut buffer = [0; 4];
                while stream.read_exact(&mut buffer).await.is_ok() {
                    buffer.reverse();
                    stream.write_all(&buffer).await.unwrap();
                }
            });
            builder
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(Empty::new().boxed_unsync())
                .unwrap()
        }
        "/encoding" => {
            let asked = request.headers().get("accept-encoding").map(|v| v.to_str().unwrap().to_owned());
            builder.body(Full::from(asked.unwrap_or_default()).boxed_unsync()).unwrap()
        }
        _ => {
            let target = request.uri().path_and_query().map_or("/", |p| p.as_str());
            builder
                .body(Full::from(format!("{target} for {}", host.unwrap_or_default())).boxed_unsync())
                .unwrap()
        }
    })
}

struct Endless(&'static AtomicUsize);

impl futures_core::Stream for Endless {
    type Item = Result<Frame<Bytes>, Infallible>;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.fetch_add(64 << 10, Ordering::Relaxed);
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&[7; 64 << 10])))))
    }
}

async fn origin(tls: Option<Arc<ServerConfig>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let http1 = hyper::server::conn::http1::Builder::new();
                let service = service_fn(origin_response);
                let Some(tls) = tls else {
                    let _ = http1.serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                    return;
                };
                let Ok(stream) = TlsAcceptor::from(tls).accept(stream).await else { return };
                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                    let mut http2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    http2.max_header_list_size(1 << 20);
                    let _ = http2.serve_connection(TokioIo::new(stream), service).await;
                } else {
                    let _ = http1.serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                }
            });
        }
    });
    port
}

/// Plays the core: answers questions from a table and records events.
struct FakeCore {
    proxy: SocketAddr,
    enroll: SocketAddr,
    settings: Settings,
    to_proxy: mpsc::UnboundedSender<ToProxy>,
    events: mpsc::UnboundedReceiver<ToCore>,
    report: Arc<Mutex<Report>>,
    /// Seconds in which the proxy had nothing new to report.
    alive: Arc<AtomicU32>,
    /// Generations and sets whose lists the proxy asked for.
    asked: Arc<Mutex<Vec<(u64, usize)>>>,
    /// The lists that apply to a host, if not all of them.
    chosen: Arc<Mutex<HashMap<String, Vec<String>>>>,
    process: JoinHandle<Result<(), String>>,
    server: JoinHandle<()>,
    directory: PathBuf,
}

impl Drop for FakeCore {
    fn drop(&mut self) {
        self.process.abort();
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn free_address() -> SocketAddr {
    SocketAddr::new(LOCALHOST, ports::free_port())
}

/// Process ids only say where to begin, so two processes can begin at the same block.
#[test]
fn processes_that_begin_at_the_same_block_get_different_ports() {
    let (mut one, mut other) = (ports::Ports::starting_at(7), ports::Ports::starting_at(7));
    let mut seen = std::collections::HashSet::new();
    // More than one block.
    for _ in 0..70 {
        for port in [one.free(), other.free()] {
            assert!(seen.insert(port), "port {port} was given out twice");
        }
    }
}

/// One set of rules for everyone.
fn begin_rules(generation: u64, lists: usize, inputs: &str) -> ToProxy {
    let set = RuleSet { lists, inputs: inputs.into(), used_by: vec![None] };
    ToProxy::BeginRules { generation, sets: vec![set], resources: None }
}

impl FakeCore {
    async fn start(actions: &[(&str, Action)], change: impl FnOnce(&mut Settings)) -> Self {
        let core = Self::start_with_ca(actions, change, |_| {}).await;
        assert_eq!(core.report.lock().unwrap().failures, Vec::<String>::new());
        core
    }

    /// Like `start`, with `prepare` putting files where the proxy keeps its CA.
    async fn start_with_ca(
        actions: &[(&str, Action)],
        change: impl FnOnce(&mut Settings),
        prepare: impl FnOnce(&std::path::Path),
    ) -> Self {
        let actions: HashMap<String, Action> = actions.iter().map(|(h, a)| ((*h).to_owned(), *a)).collect();
        let (proxy, enroll, test) = (free_address(), free_address(), free_address());
        let mut settings = Settings {
            name: "Home".into(),
            explicit: vec![proxy],
            enroll: vec![enroll],
            enroll_test: vec![test],
            proxy_port: proxy.port(),
            enroll_test_port: test.port(),
            allow: vec![Network::Private],
            max_connections: 100,
            over_limit: OverLimit::Refuse,
            body_buffer: 1 << 20,
            cosmetics: true,
            scriptlets: true,
            full_urls: true,
            ..Settings::default()
        };
        change(&mut settings);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (to_proxy, mut outgoing) = mpsc::unbounded_channel::<ToProxy>();
        let (event, events) = mpsc::unbounded_channel();
        let report = Arc::new(Mutex::new(Report::default()));
        let (latest, answers) = (report.clone(), to_proxy.clone());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let questions = asked.clone();
        let chosen = Arc::new(Mutex::new(HashMap::new()));
        let choices: Arc<Mutex<HashMap<String, Vec<String>>>> = chosen.clone();
        let alive = Arc::new(AtomicU32::new(0));
        let quiet_seconds = alive.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.into_split();
            let hello = ipc::read::<ToCore>(&mut reader, ipc::MAX_TO_CORE).await.unwrap();
            assert!(matches!(hello, ToCore::Hello { token } if token == "secret"));
            let send = async {
                while let Some(message) = outgoing.recv().await {
                    ipc::write(&mut writer, &message).await.unwrap();
                }
            };
            let receive = async {
                while let Ok(message) = ipc::read::<ToCore>(&mut reader, ipc::MAX_TO_CORE).await {
                    match message {
                        ToCore::Ask { id, host, filter, .. } => {
                            let action = if filter { actions.get(&host).copied() } else { None };
                            let decision = Decision {
                                action: action.unwrap_or(Action::Pass),
                                addresses: vec![LOCALHOST],
                                lists: choices.lock().unwrap().get(&host).cloned(),
                                was_refused: host.starts_with("refused."),
                                scheduled_policy: host.strip_suffix(".scheduled").map(str::to_owned),
                            };
                            answers.send(ToProxy::Decision { id, decision }).unwrap();
                        }
                        ToCore::Status(new) => *latest.lock().unwrap() = *new,
                        ToCore::Alive => {
                            quiet_seconds.fetch_add(1, Ordering::Relaxed);
                        }
                        ToCore::SendRules { generation, set } => {
                            questions.lock().unwrap().push((generation, set))
                        }
                        other => drop(event.send(other)),
                    }
                }
            };
            tokio::join!(send, receive);
        });
        to_proxy.send(ToProxy::Configure(Box::new(settings.clone()))).unwrap();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!("ampulex-proxy-{}-{id}", std::process::id()));
        prepare(&directory);
        let mut roots = RootCertStore::empty();
        roots.add(AUTHORITY.der.clone()).unwrap();
        let bootstrap = Bootstrap {
            port,
            token: "secret".into(),
            ca: directory.to_str().unwrap().into(),
            name: "Home".into(),
        };
        let process = tokio::spawn(ampulex_proxy::run_with_roots(bootstrap, roots));
        let mut core = Self {
            proxy,
            enroll,
            settings,
            to_proxy,
            events,
            report,
            alive,
            asked,
            chosen,
            process,
            server,
            directory,
        };
        core.wait("the first report", |r| r.ca.is_some()).await;
        core
    }

    async fn wait(&mut self, what: &str, ready: impl Fn(&Report) -> bool) {
        for _ in 0..200 {
            if ready(&self.report.lock().unwrap()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}: {:?}", self.report.lock().unwrap());
    }

    async fn load(&mut self, rules: &str) {
        self.to_proxy.send(begin_rules(1, 1, rules)).unwrap();
        self.to_proxy.send(ToProxy::List { generation: 1, text: rules.into() }).unwrap();
        self.wait("the rules", |r| r.rules > 0).await;
    }

    /// Offers one list as the real core does. Returns whether the proxy asked
    /// for it.
    async fn offer(&mut self, generation: u64, inputs: &str, rules: &str) -> bool {
        let expected = rules.lines().count() as u64;
        self.to_proxy.send(begin_rules(generation, 1, inputs)).unwrap();
        for _ in 0..200 {
            if self.asked.lock().unwrap().contains(&(generation, 0)) {
                self.to_proxy.send(ToProxy::List { generation, text: rules.into() }).unwrap();
                self.wait("the new rules", |r| r.rules == expected).await;
                return true;
            }
            if self.report.lock().unwrap().rules == expected {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the proxy neither asked for set {generation} nor used a file");
    }

    /// Files with compiled rules.
    fn saved(&self) -> Vec<PathBuf> {
        let files = std::fs::read_dir(self.directory.join("url-rules")).unwrap();
        files.map(|file| file.unwrap().path()).collect()
    }

    /// Roots of a device that trusts the public authority and maybe the proxy.
    fn device_roots(&self, enrolled: bool) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(AUTHORITY.der.clone()).unwrap();
        if enrolled {
            let pem = self.report.lock().unwrap().ca_pem.clone();
            roots.add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap();
        }
        roots
    }

    async fn tunnel(&self, host: &str, port: u16) -> (u16, TcpStream) {
        let mut stream = TcpStream::connect(self.proxy).await.unwrap();
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nhost: {host}:{port}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let status = std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap();
        (status, stream)
    }

    async fn tls(
        &self,
        roots: RootCertStore,
        name: &str,
        port: u16,
        alpn: &[&[u8]],
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let (status, stream) = self.tunnel(name, port).await;
        assert_eq!(status, 200);
        connect_tls(stream, roots, name, alpn).await
    }

    async fn next_event(&mut self) -> ToCore {
        timeout(Duration::from_secs(5), self.events.recv()).await.expect("an event in time").unwrap()
    }
}

async fn connect_tls(
    stream: TcpStream,
    roots: RootCertStore,
    name: &str,
    alpn: &[&[u8]],
) -> std::io::Result<TlsStream<TcpStream>> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    TlsConnector::from(Arc::new(config)).connect(name, stream).await
}

fn get(uri: &str, kind: &str) -> Request<Empty<Bytes>> {
    let host = uri.split('/').nth(2).unwrap_or("site.example").to_owned();
    Request::builder()
        .uri(uri)
        .header("host", host)
        .header("sec-fetch-dest", kind)
        .body(Empty::new())
        .unwrap()
}

async fn text(response: Response<Incoming>) -> String {
    String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn http1(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    sender
}

/// The issuer that a client sees; ours has a recognizable name.
fn is_ours(stream: &TlsStream<TcpStream>) -> bool {
    let certificate = &stream.get_ref().1.peer_certificates().unwrap()[0];
    certificate.windows(17).any(|w| w == b"Home intermediate")
}

const RULES: &str =
    "||site.example^*/ad.js$script\nsite.example##.ad\nsite.example##+js(set-constant, tracker, noopFunc)\n";

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_proxy_repeats_only_that_it_is_alive() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    // Would be overwritten by another report.
    core.report.lock().unwrap().pid = 1;
    for _ in 0..100 {
        if core.alive.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        core.alive.load(Ordering::Relaxed) >= 2,
        "no sign of life within 5 s | expected: one each second"
    );
    assert_eq!(core.report.lock().unwrap().pid, 1, "the same report came again");
    core.load(RULES).await;
    assert_eq!(core.report.lock().unwrap().pid, std::process::id(), "a change brings a whole report");
}

#[tokio::test(flavor = "multi_thread")]
async fn passes_blocks_and_inspects() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[b"h2", b"http/1.1"]))).await;
    let mut core =
        FakeCore::start(&[("site.example", Action::Inspect), ("bad.example", Action::Block)], |_| {}).await;
    core.load(RULES).await;

    // A blocked tunnel is refused, and so is a blocked name inside another tunnel.
    assert_eq!(core.tunnel("bad.example", port).await.0, 403);
    let (_, stream) = core.tunnel("other.example", port).await;
    assert!(connect_tls(stream, core.device_roots(true), "bad.example", &[]).await.is_err());

    // HTTP/2 end to end, with a rewritten page.
    let stream =
        core.tls(core.device_roots(true), "site.example", port, &[b"h2", b"http/1.1"]).await.unwrap();
    assert!(is_ours(&stream));
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(1 << 20)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let site = format!("https://site.example:{port}");
    let page = sender.send_request(get(&format!("{site}/page"), "document")).await.unwrap();
    let policy = page.headers()["content-security-policy"].to_str().unwrap().to_owned();
    assert!(policy.starts_with("script-src 'self' 'nonce-"), "{policy}");
    assert!(!page.headers().contains_key("alt-svc") && !page.headers().contains_key("content-length"));
    // Stored for going back, unlike with `no-store`.
    assert_eq!(page.headers()["cache-control"], "private, no-cache");
    let html = text(page).await;
    assert!(html.contains(".ad{display:none!important}") && html.contains("ampulexSetConstant"), "{html}");
    assert!(
        html.ends_with(
            "<script src=\"/app.js\"></script></head><body><div class=\"ad\">x</div></body></html>"
        )
    );

    // Some sites send more than the 16 KB that HTTP/2 libraries accept by default.
    let mut request = get(&format!("{site}/headers"), "empty");
    request.headers_mut().insert("cookie", "z".repeat(40_000).parse().unwrap());
    let large = sender.send_request(request).await.unwrap();
    assert_eq!((large.status(), text(large).await.as_str()), (StatusCode::OK, "40000"));

    let blocked = sender.send_request(get(&format!("{site}/ad.js"), "script")).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    match core.next_event().await {
        ToCore::Blocked { host, rule, url, .. } => {
            assert_eq!((host.as_str(), rule.as_str()), ("site.example", "||site.example^*/ad.js$script"));
            assert_eq!(url, Some(format!("{site}/ad.js")));
        }
        other => panic!("expected: Blocked | received: {other:?}"),
    }
    let other = sender.send_request(get(&format!("{site}/data"), "empty")).await.unwrap();
    assert_eq!(other.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn untouched_hosts_keep_their_own_certificate() {
    let port = origin(Some(AUTHORITY.server("bank.example", false, &[b"http/1.1"]))).await;
    let core = FakeCore::start(&[], |_| {}).await;
    let stream = core.tls(core.device_roots(false), "bank.example", port, &[]).await.unwrap();
    assert!(!is_ours(&stream));
    let answer = http1(stream).await.send_request(get("/hello", "empty")).await.unwrap();
    assert_eq!(text(answer).await, "/hello for site.example");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_origin_certificates_still_fail_for_the_client() {
    let stranger = FakeAuthority::new();
    for (problem, server) in [
        ("expired", AUTHORITY.server("site.example", true, &[])),
        ("unknown issuer", stranger.server("site.example", false, &[])),
        ("wrong name", AUTHORITY.server("else.example", false, &[])),
    ] {
        let port = origin(Some(server)).await;
        let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
        let result = core.tls(core.device_roots(true), "site.example", port, &[]).await;
        let error = result.map(|_| ()).expect_err(problem).to_string();
        assert!(error.contains("invalid peer certificate"), "{problem}: {error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn protocols_other_than_http_pass_through() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[b"imap", b"http/1.1"]))).await;
    let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    for (protocol, inspected) in [(&b"imap"[..], false), (b"http/1.1", true)] {
        let roots = core.device_roots(true);
        let stream = core.tls(roots, "site.example", port, &[protocol]).await.unwrap();
        let name = protocol.escape_ascii();
        assert_eq!(is_ours(&stream), inspected, "whether a connection for {name} was inspected");
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(protocol));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_certificates_are_reported() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[]))).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    assert!(core.tls(core.device_roots(false), "site.example", port, &[]).await.is_err());
    match core.next_event().await {
        ToCore::HandshakeFailed { client, host } => {
            assert_eq!((client, host.as_str()), (LOCALHOST, "site.example"))
        }
        other => panic!("expected: HandshakeFailed | received: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_certificate_is_reported_after_a_refusal() {
    let hosts = [("site.example", Action::Inspect), ("refused.example", Action::Inspect)];
    let mut core = FakeCore::start(&hosts, |_| {}).await;
    // The first of them has nothing to report.
    for (host, _) in hosts {
        let port = origin(Some(AUTHORITY.server(host, false, &[]))).await;
        let stream = core.tls(core.device_roots(true), host, port, &[]).await.unwrap();
        assert!(is_ours(&stream), "{host} is inspected");
    }
    match core.next_event().await {
        ToCore::CertificateAccepted { client, host } => {
            assert_eq!((client, host.as_str()), (LOCALHOST, "refused.example"))
        }
        other => panic!("expected: CertificateAccepted | received: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_work_through_inspection() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[b"http/1.1"]))).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    core.load(RULES).await;
    let stream = core.tls(core.device_roots(true), "site.example", port, &[b"http/1.1"]).await.unwrap();
    let request = Request::builder()
        .uri("/socket")
        .header("host", "site.example")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .body(Empty::new())
        .unwrap();
    let response = http1(stream).await.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut socket = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    socket.write_all(b"ping").await.unwrap();
    let mut answer = [0; 4];
    socket.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"gnip");

    // The upgraded connection counts until it closes, not only until the
    // answer that upgraded it.
    tokio::time::sleep(2 * ampulex_proxy::REPORT_INTERVAL).await;
    assert_eq!(core.report.lock().unwrap().connections, 1);
    drop(socket);
    core.wait("the connection to end", |r| r.connections == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_cannot_use_all_connections() {
    let core = FakeCore::start(&[], |s| s.max_connections = 64).await;
    let mut open = Vec::new();
    for _ in 0..32 {
        let mut stream = TcpStream::connect(core.proxy).await.unwrap();
        stream.write_all(b"GET /proxy.pac HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        assert!(stream.read(&mut [0; 16]).await.unwrap() > 0);
        open.push(stream);
    }
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let _ = stream.write_all(b"GET /proxy.pac HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(stream.read(&mut [0; 16]).await.unwrap_or(0), 0, "connection 33 of one client");
}

/// Whether the proxy closes a connection on which nothing happens.
async fn is_closed(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    timeout(Duration::from_millis(500), stream.read(&mut [0; 16])).await.is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_end_when_a_schedule_replaces_their_policy() {
    let port = origin(Some(AUTHORITY.server("kids.scheduled", false, &[]))).await;
    let core = FakeCore::start(&[("kids.scheduled", Action::Inspect)], |_| {}).await;
    let roots = core.device_roots(true);
    let mut inspected = core.tls(roots, "kids.scheduled", port, &[b"http/1.1"]).await.unwrap();
    assert!(is_ours(&inspected), "expected: an inspected connection");
    // Silent, so the proxy still waits for what it carries.
    let (_, mut kids) = core.tunnel("kids.scheduled", port).await;
    let (_, mut guests) = core.tunnel("guests.scheduled", port).await;
    let (_, mut others) = core.tunnel("site.example", port).await;
    let end = |policy: &str| {
        let policies = vec!["nobody".into(), policy.into()];
        core.to_proxy.send(ToProxy::EndConnections { policies }).unwrap();
    };
    end("nobody");
    assert!(!is_closed(&mut kids).await, "a tunnel ended with the policy of others");
    end("kids");
    assert!(is_closed(&mut kids).await, "a tunnel goes on");
    assert!(is_closed(&mut inspected).await, "an inspected connection goes on");
    assert!(!is_closed(&mut guests).await, "a tunnel of another policy ended");
    assert!(!is_closed(&mut others).await, "a tunnel of a device without a schedule ended");
    let (_, mut next) = core.tunnel("kids.scheduled", port).await;
    assert!(!is_closed(&mut next).await, "a tunnel from after the change ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn sites_cannot_compare_the_path_of_the_page_script() {
    let port = origin(None).await;
    let hosts = [("one.example", Action::Inspect), ("two.example", Action::Inspect)];
    let mut core = FakeCore::start(&hosts, |_| {}).await;
    core.load("##.generic-ad\n").await;
    let mut paths = Vec::new();
    for host in ["one.example", "two.example", "one.example"] {
        let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
        let page = sender.send_request(get(&format!("http://{host}:{port}/page"), "document")).await.unwrap();
        let html = text(page).await;
        let path = html.split("/.well-known/").nth(1).unwrap_or_else(|| panic!("no page script: {html}"));
        paths.push(path[..32].to_owned());
    }
    assert_ne!(paths[0], paths[1]);
    assert_eq!(paths[0], paths[2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_clients_do_not_make_the_proxy_buffer() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[b"http/1.1"]))).await;
    let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    let stream = core.tls(core.device_roots(true), "site.example", port, &[b"http/1.1"]).await.unwrap();
    let mut sender = http1(stream).await;
    let response = sender.send_request(get("/endless", "empty")).await.unwrap();
    // Nobody reads the body, so the origin must come to a halt.
    assert_it_halts(&ENDLESS).await;
    drop(response);
}

/// Over HTTP/2 the windows limit what waits in the proxy, however many streams
/// there are.
#[tokio::test(flavor = "multi_thread")]
async fn slow_http2_downloads_do_not_make_the_proxy_buffer() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[b"h2"]))).await;
    let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    let stream = core.tls(core.device_roots(true), "site.example", port, &[b"h2"]).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection);
    let mut unread = Vec::new();
    for _ in 0..32 {
        let request = get(&format!("https://site.example:{port}/endless-h2"), "empty");
        sender.ready().await.unwrap();
        unread.push(sender.send_request(request).await.unwrap());
    }
    assert_it_halts(&ENDLESS_H2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_not_rewritten() {
    let port = origin(None).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    core.load(RULES).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let request = get(&format!("http://site.example:{port}/moved"), "document");
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers().get("etag").map(|v| v.as_bytes()), Some(&b"\"m\""[..]));
    assert!(!response.headers().contains_key("cache-control"), "{:?}", response.headers());
    assert_eq!(text(response).await, PAGE);
}

#[tokio::test(flavor = "multi_thread")]
async fn redirect_statuses_that_browsers_show_are_rewritten() {
    let port = origin(None).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    core.load(RULES).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    for status in [300, 302] {
        sender.ready().await.unwrap();
        let request = get(&format!("http://site.example:{port}/{status}"), "document");
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status().as_u16(), status);
        let body = text(response).await;
        assert!(
            body.contains(".ad{display:none!important}"),
            "{status} without location: received {body:?} | expected: the rewritten page"
        );
    }
}

/// An HTTP/2 origin that reports the windows that the proxy gives it: for a
/// stream and for the connection.
async fn windows_origin(tls: Arc<ServerConfig>) -> (u16, mpsc::UnboundedReceiver<(u32, u32)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (windows, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = TlsAcceptor::from(tls.clone()).accept(stream).await.unwrap();
            let windows = windows.clone();
            tokio::spawn(async move {
                let mut preface = [0; 24];
                stream.read_exact(&mut preface).await.unwrap();
                stream.write_all(&http2_frame(4, 0, 0, &[])).await.unwrap();
                // Without a setting or an update, a window has this size.
                let (mut per_stream, mut connection) = (None, None);
                while per_stream.is_none() || connection.is_none() {
                    let mut header = [0; 9];
                    stream.read_exact(&mut header).await.unwrap();
                    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
                    let mut payload = vec![0; length as usize];
                    stream.read_exact(&mut payload).await.unwrap();
                    let number = |bytes: &[u8]| u32::from_be_bytes(bytes.try_into().unwrap());
                    match header[3] {
                        4 if header[4] & 1 == 0 => {
                            let initial =
                                payload.as_chunks::<6>().0.iter().find(|entry| entry[..2] == [0, 4]);
                            per_stream = Some(initial.map_or(65_535, |entry| number(&entry[2..])));
                        }
                        8 if number(&header[5..]) == 0 => connection = Some(65_535 + number(&payload)),
                        _ => {}
                    }
                }
                let _ = windows.send((per_stream.unwrap(), connection.unwrap()));
                // Keeps the connection open for as long as the proxy does.
                let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
            });
        }
    });
    (port, received)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_stream_leaves_an_http2_origin_room_for_others() {
    for (download_buffer, expected) in
        [(DownloadBuffer::Large, (1 << 20, 2 << 20)), (DownloadBuffer::Small, (256 << 10, 512 << 10))]
    {
        let (port, mut windows) = windows_origin(AUTHORITY.server("site.example", false, &[b"h2"])).await;
        let core = FakeCore::start(INSPECT_SITE, |s| s.download_buffer = download_buffer).await;
        let roots = core.device_roots(true);
        let _stream = core.tls(roots, "site.example", port, &[b"h2"]).await.unwrap();
        let found = timeout(Duration::from_secs(5), windows.recv()).await.expect("the windows in time");
        assert_eq!(found, Some(expected), "{download_buffer:?}: for a stream and for the connection");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_filtered_and_forwarded() {
    let port = origin(None).await;
    let mut core =
        FakeCore::start(&[("site.example", Action::Inspect), ("bad.example", Action::Block)], |_| {}).await;
    core.load(RULES).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let page =
        sender.send_request(get(&format!("http://site.example:{port}/page"), "document")).await.unwrap();
    assert!(text(page).await.contains(".ad{display:none!important}"));
    sender.ready().await.unwrap();
    let blocked = sender.send_request(get(&format!("http://bad.example:{port}/"), "document")).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    drop(text(blocked).await);
    sender.ready().await.unwrap();
    let other =
        sender.send_request(get(&format!("http://other.example:{port}/x"), "document")).await.unwrap();
    assert_eq!(text(other).await, format!("/x for other.example:{port}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn pages_are_asked_compressed_only_for_clients_that_take_it() {
    let port = origin(None).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    core.load(RULES).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    for (accepted, expected) in
        [(Some("identity"), "identity"), (None, "identity"), (Some("br, gzip"), "gzip")]
    {
        let mut request = get(&format!("http://site.example:{port}/encoding"), "document");
        if let Some(accepted) = accepted {
            request.headers_mut().insert("accept-encoding", accepted.parse().unwrap());
        }
        sender.ready().await.unwrap();
        let asked = text(sender.send_request(request).await.unwrap()).await;
        assert_eq!(asked, expected, "the client accepts {accepted:?}");
    }
}

/// Written by hand, as HTTP libraries add the missing `/` themselves.
#[tokio::test(flavor = "multi_thread")]
async fn an_address_with_only_a_query_reaches_the_origin() {
    let port = origin(None).await;
    let core = FakeCore::start(&[], |_| {}).await;
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let host = format!("other.example:{port}");
    let request = format!("GET http://{host}?x=1 HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), stream.read_to_string(&mut response)).await.unwrap().unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response} | expected: the page of the origin");
    assert!(response.ends_with(&format!("/?x=1 for {host}")), "{response}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_websockets_match_their_scheme() {
    let tls = origin(Some(AUTHORITY.server("site.example", false, &[b"http/1.1"]))).await;
    let plain = origin(None).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    core.load("|wss://site.example^\n|ws://$domain=page.example\n").await;
    let socket = |uri: String| {
        Request::builder()
            .uri(uri)
            .header("host", "site.example")
            .header("origin", "http://page.example")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let stream = core.tls(core.device_roots(true), "site.example", tls, &[b"http/1.1"]).await.unwrap();
    let secure = http1(stream).await.send_request(socket("/socket".into())).await.unwrap();
    assert_eq!(secure.status(), StatusCode::FORBIDDEN, "expected: blocked by the wss rule");
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let response = sender.send_request(socket(format!("http://site.example:{plain}/socket"))).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "expected: blocked by the ws rule");
}

/// A container sees another address than the one that the browser used.
#[tokio::test(flavor = "multi_thread")]
async fn the_trust_test_holds_under_the_address_of_the_page() {
    let core = FakeCore::start(&[], |_| {}).await;
    let mut sender = http1(TcpStream::connect(core.enroll).await.unwrap()).await;
    for host in ["192.0.2.55:8081", "[2001:db8::55]:8081"] {
        let request = Request::builder().uri("/").header("host", host).body(Empty::new()).unwrap();
        sender.ready().await.unwrap();
        text(sender.send_request(request).await.unwrap()).await;
    }
    for address in ["192.0.2.55", "2001:db8::55", "127.0.0.1"] {
        let stream = TcpStream::connect(core.settings.enroll_test[0]).await.unwrap();
        let result = connect_tls(stream, core.device_roots(true), address, &[]).await;
        assert!(result.is_ok(), "{address}: {:?} | expected: a certificate for it", result.err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_above_the_limit() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[]))).await;
    for (over_limit, expected) in [(OverLimit::Refuse, None), (OverLimit::Passthrough, Some(false))] {
        let core = FakeCore::start(INSPECT_SITE, |s| {
            (s.max_connections, s.over_limit) = (1, over_limit);
        })
        .await;
        let roots = || core.device_roots(true);
        let first = core.tls(roots(), "site.example", port, &[]).await.unwrap();
        assert!(is_ours(&first));
        let mut second = TcpStream::connect(core.proxy).await.unwrap();
        second
            .write_all(format!("CONNECT site.example:{port} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = [0; 256];
        let count = second.read(&mut head).await.unwrap_or(0);
        let seen = if count == 0 {
            None
        } else {
            Some(is_ours(&connect_tls(second, roots(), "site.example", &[]).await.unwrap()))
        };
        assert_eq!(seen, expected, "{over_limit:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn enrollment_page_and_trust_test() {
    let core = FakeCore::start(&[], |_| {}).await;
    let mut sender = http1(TcpStream::connect(core.enroll).await.unwrap()).await;
    let host = core.enroll.to_string();
    let mut fetch = async |path: &str| {
        let request = Request::builder().uri(path).header("host", &host).body(Empty::new()).unwrap();
        sender.ready().await.unwrap();
        let response = sender.send_request(request).await.unwrap();
        (
            response.headers()["content-type"].to_str().unwrap().to_owned(),
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    };
    let report = core.report.lock().unwrap().clone();
    let (_, page) = fetch("/").await;
    let page = std::str::from_utf8(&page).unwrap();
    assert!(page.contains(&report.ca.unwrap().fingerprint) && !page.contains("<script"));
    let (kind, der) = fetch("/ampulex-ca.crt").await;
    assert_eq!(kind, "application/x-x509-ca-cert");
    assert_eq!(der, CertificateDer::from_pem_slice(report.ca_pem.as_bytes()).unwrap().as_ref());
    assert_eq!(fetch("/ampulex-ca.mobileconfig").await.0, "application/x-apple-aspen-config");
    let (_, pac) = fetch("/proxy.pac").await;
    let expected = format!("PROXY 127.0.0.1:{}; DIRECT", core.proxy.port());
    assert!(std::str::from_utf8(&pac).unwrap().contains(&expected));

    for (enrolled, trusted) in [(true, true), (false, false)] {
        let stream = TcpStream::connect(core.settings.enroll_test[0]).await.unwrap();
        let result = connect_tls(stream, core.device_roots(enrolled), "127.0.0.1", &[]).await;
        assert_eq!(result.is_ok(), trusted);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_configuration_knows_the_names_of_this_network() {
    let core = FakeCore::start(&[], |settings| {
        settings.local_names = vec!["home.arpa".into()];
        // The core validates names; the script must not depend on that.
        settings.record_names =
            vec!["Nas.Example.com.".into(), "*.apps.example.org".into(), "x\"};alert(1)//".into()];
    })
    .await;
    let mut sender = http1(TcpStream::connect(core.enroll).await.unwrap()).await;
    let named =
        r#"var domains = {"home.arpa":1}, names = {"nas.example.com":1}, parents = {"apps.example.org":1};"#;
    let empty = "var domains = {}, names = {}, parents = {};";
    // A website that leads here by DNS rebinding reads the script as its own.
    for (host, expected) in [
        ("192.168.1.2:8081", named),
        ("[fd00::1]:8081", named),
        ("ampulex:8081", named),
        ("Nas.example.com.", named),
        ("git.apps.example.org:8081", named),
        ("server.home.arpa", named),
        ("evil.example:8081", empty),
        ("apps.example.org", empty),
        ("www.nas.example.com", empty),
    ] {
        sender.ready().await.unwrap();
        let request = Request::builder().uri("/proxy.pac").header("host", host).body(Empty::new()).unwrap();
        let script = text(sender.send_request(request).await.unwrap()).await;
        assert!(script.contains(expected), "as {host}: received: {script} | expected: {expected}");
        assert!(script.contains("function FindProxyForURL") && !script.contains("alert"), "{script}");
    }
}

/// Writes a root that is valid for a year from `starts_in_days` on.
fn write_root(directory: &std::path::Path, starts_in_days: i64) {
    std::fs::create_dir_all(directory).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.not_before = time::OffsetDateTime::now_utc() + time::Duration::days(starts_in_days);
    params.not_after = params.not_before + time::Duration::days(365);
    let certificate = params.self_signed(&key).unwrap();
    std::fs::write(directory.join("root-cert.pem"), certificate.pem()).unwrap();
    std::fs::write(directory.join("root-key.pem"), key.serialize_pem()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_outside_its_validity_is_reported_and_kept() {
    for (starts_in_days, expected) in [(30, "is valid only from"), (-400, "expired on")] {
        let mut written = String::new();
        let core = FakeCore::start_with_ca(
            &[],
            |_| {},
            |directory| {
                write_root(directory, starts_in_days);
                written = std::fs::read_to_string(directory.join("root-cert.pem")).unwrap();
            },
        )
        .await;
        let report = core.report.lock().unwrap().clone();
        let problems = report.failures.join("; ");
        assert!(
            problems.contains(expected) && problems.contains("replace the CA"),
            "a root from day {starts_in_days}: received {problems:?} | expected: it {expected} and what to do"
        );
        assert_eq!(report.ca_pem, written, "the root was replaced");
    }
}

/// Two updates in quick succession, with their messages mixed in the queue.
#[tokio::test(flavor = "multi_thread")]
async fn overlapping_rule_updates_keep_every_list_of_the_latest() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    let begin = |generation| begin_rules(generation, 2, "");
    let list = |generation, name: &str, rules: usize| ToProxy::List {
        generation,
        text: (0..rules).map(|n| format!("/{name}{n}/*$script\n")).collect(),
    };
    for message in [
        begin(1),
        list(1, "old-a", 1),
        begin(2),
        list(2, "new-a", 3),
        list(1, "old-b", 1),
        begin(1),
        list(1, "old-c", 1),
        list(2, "new-b", 4),
        list(1, "late", 1),
    ] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules > 0).await;
    // A wrong engine would replace the right one within the next reports.
    tokio::time::sleep(ampulex_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 7, "rules in use: {rules} | expected: the 7 of both lists of the latest update");
}

/// An earlier build goes on to its next set after newer rules have begun, and
/// must not take their lists.
#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_build_leaves_the_lists_of_newer_rules_alone() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    let set = |inputs: &str| RuleSet { lists: 1, inputs: inputs.into(), used_by: vec![None] };
    let begin = |generation, sets| ToProxy::BeginRules { generation, sets, resources: None };
    let asked = async |core: &FakeCore, question: (u64, usize)| {
        for _ in 0..400 {
            if core.asked.lock().unwrap().contains(&question) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the proxy did not ask for {question:?} | expected: generation and set");
    };
    core.to_proxy.send(begin(1, vec![set("first"), set("second")])).unwrap();
    asked(&core, (1, 0)).await;
    // Takes long enough to build that the newer rules begin meanwhile.
    let large = (0..20_000).map(|n| format!("/old{n}/*$script\n")).collect();
    core.to_proxy.send(ToProxy::List { generation: 1, text: large }).unwrap();
    core.to_proxy.send(begin(2, vec![set("newer")])).unwrap();
    asked(&core, (2, 0)).await;
    // The earlier build has ended by then.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let text = "/new1/*$script\n/new2/*$script\n/new3/*$script\n".into();
    core.to_proxy.send(ToProxy::List { generation: 2, text }).unwrap();
    core.wait("the newer rules", |r| r.rules == 3).await;
}

/// The status of `GET /` sent to `address` itself.
async fn status_of_a_visit(address: SocketAddr) -> Option<String> {
    let mut stream = TcpStream::connect(address).await.ok()?;
    let request = format!("GET / HTTP/1.1\r\nhost: {address}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut head = [0; 12];
    stream.read_exact(&mut head).await.ok()?;
    Some(String::from_utf8_lossy(&head[9..]).into_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_and_the_enrollment_page_can_exchange_their_ports() {
    let core = FakeCore::start(&[], |_| {}).await;
    let (proxy, enroll) = (core.proxy, core.enroll);
    let mut settings = core.settings.clone();
    (settings.explicit, settings.enroll, settings.proxy_port) = (vec![enroll], vec![proxy], enroll.port());
    core.to_proxy.send(ToProxy::Configure(Box::new(settings))).unwrap();
    // A visit of the proxy is answered with 404, the enrollment page with 200.
    let mut found = (None, None);
    for _ in 0..100 {
        found = (status_of_a_visit(enroll).await, status_of_a_visit(proxy).await);
        if found == (Some("404".into()), Some("200".into())) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let failures = core.report.lock().unwrap().failures.clone();
    assert_eq!(found, (Some("404".into()), Some("200".into())), "failures: {failures:?}");
    assert_eq!(failures, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_rules_replace_the_transfer_until_an_input_changes() {
    let port = origin(None).await;
    let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    assert!(core.offer(1, "a", "/one/*$script\n/two/*$script\n").await, "the first set has to be sent");
    let first = core.saved();
    assert_eq!(first.len(), 1, "files: {first:?} | expected: one");
    let scriptlets = core.report.lock().unwrap().scriptlets;

    // As when inspection is turned off for a while.
    assert!(core.offer(2, "", "").await);
    assert!(!core.offer(3, "a", "/one/*$script\n/two/*$script\n").await, "the same set was sent again");
    assert_eq!(core.saved(), first);
    let report = core.report.lock().unwrap().clone();
    assert_eq!((report.rules, report.scriptlets), (2, scriptlets), "rules and scriptlets after reuse");
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let request = get(&format!("http://site.example:{port}/one/x.js"), "script");
    assert_eq!(sender.send_request(request).await.unwrap().status(), StatusCode::FORBIDDEN);

    assert!(core.offer(4, "b", "/one/*$script\n").await, "another set has to be sent");
    // Nothing uses the first file any more, so this set can remove the second
    // where the system did not allow it before.
    assert!(core.offer(5, "", "").await);
    let current = core.saved().into_iter().find(|file| !first.contains(file)).expect("a new file");
    let mut bytes = std::fs::read(&current).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&current, bytes).unwrap();
    assert!(core.offer(6, "b", "/one/*$script\n").await, "a damaged file was used");
    let saved = core.saved();
    assert!(saved.len() == 1 && saved[0] != current, "files: {saved:?} | expected: only a new one");
}

#[tokio::test(flavor = "multi_thread")]
async fn builds_at_the_same_time_leave_only_the_file_of_the_latest() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    // The last set is the smallest, so earlier builds tend to finish later.
    for generation in 1..=6 {
        let rules = if generation == 6 { 3 } else { 2_000 };
        let text = (0..rules).map(|n| format!("/set{generation}/{n}/*$script\n")).collect();
        let inputs = generation.to_string();
        core.to_proxy.send(begin_rules(generation, 1, &inputs)).unwrap();
        core.to_proxy.send(ToProxy::List { generation, text }).unwrap();
    }
    core.wait("the latest rules", |r| r.rules == 3).await;
    tokio::time::sleep(ampulex_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 3, "rules in use: {rules} | expected: the 3 of the latest set");
    let saved = core.saved();
    assert_eq!(saved.len(), 1, "files: {saved:?} | expected: one");
    assert!(core.offer(7, "", "").await);
    let text = "/set6/0/*$script\n/set6/1/*$script\n/set6/2/*$script\n";
    assert!(!core.offer(8, "6", text).await, "the file is not the one of the latest set");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_choice_of_lists_has_its_own_rules() {
    let port = origin(None).await;
    let hosts = [("all.example", Action::Inspect), ("few.example", Action::Inspect)];
    let core = FakeCore::start(&hosts, |_| {}).await;
    core.chosen.lock().unwrap().insert("few.example".into(), vec!["few".into()]);
    // One connection for the whole test, so its rules change while it is open.
    let sender = tokio::sync::Mutex::new(http1(TcpStream::connect(core.proxy).await.unwrap()).await);
    let is_blocked = async |host: &str, path: &str| {
        let mut sender = sender.lock().await;
        sender.ready().await.unwrap();
        let request = get(&format!("http://{host}:{port}/{path}/x.js"), "script");
        let response = sender.send_request(request).await.unwrap();
        let status = response.status();
        drop(text(response).await);
        status == StatusCode::FORBIDDEN
    };
    let until = async |what: &str, is_so: &dyn Fn() -> bool| {
        for _ in 0..200 {
            if is_so() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    };
    let was_asked = |generation, set| core.asked.lock().unwrap().contains(&(generation, set));
    let begin = |generation, sets: &[(&str, Option<&str>)]| {
        let set = |(inputs, id): &(&str, Option<&str>)| RuleSet {
            lists: 1,
            inputs: (*inputs).into(),
            used_by: vec![id.map(|id| vec![id.to_owned()])],
        };
        let sets = sets.iter().map(set).collect();
        core.to_proxy.send(ToProxy::BeginRules { generation, sets, resources: None }).unwrap();
    };
    let list = |generation, text: &str| {
        core.to_proxy.send(ToProxy::List { generation, text: text.into() }).unwrap();
    };

    begin(1, &[("all", None), ("few", Some("few"))]);
    until("a question for the first set", &|| was_asked(1, 0)).await;
    assert!(!was_asked(1, 1), "asked for the second set before the first one was built");
    list(1, "/one/*$script\n/two/*$script\n");
    until("a question for the second set", &|| was_asked(1, 1)).await;
    assert!(is_blocked("few.example", "two").await, "the first set stands in until the second is there");
    list(1, "/one/*$script\n");
    until("two files", &|| core.saved().len() == 2).await;
    for _ in 0..100 {
        if !is_blocked("few.example", "two").await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let results = async || {
        let mut results = Vec::new();
        for (host, path) in [("all", "one"), ("all", "two"), ("few", "one"), ("few", "two")] {
            results.push(is_blocked(&format!("{host}.example"), path).await);
        }
        results
    };
    assert_eq!(results().await, [true, true, true, false], "all: one, two | few: one, two");

    // Both come from their files, and a set that is gone takes its file along.
    begin(2, &[("few", Some("few")), ("all", None)]);
    begin(3, &[("all", None), ("few", Some("few"))]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(results().await, [true, true, true, false], "after a repeated offer");
    begin(4, &[("few", Some("few"))]);
    until("one file", &|| core.saved().len() == 1).await;
    let asked = core.asked.lock().unwrap().clone();
    assert_eq!(asked, [(1, 0), (1, 1)], "questions for (generation, set)");
}

#[tokio::test(flavor = "multi_thread")]
async fn incomplete_rules_are_not_kept_for_later() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    let begin = begin_rules(1, 2, "a");
    let list = ToProxy::List { generation: 1, text: "/one/*$script\n".into() };
    for message in [begin, list, ToProxy::DropList { generation: 1 }] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules == 1).await;
    assert!(!core.directory.join("url-rules").exists(), "a set without one of its lists was saved");
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_work_without_a_place_for_the_file() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    std::fs::write(core.directory.join("url-rules"), "not a directory").unwrap();
    assert!(core.offer(1, "a", "/one/*$script\n").await);
    assert!(core.offer(2, "", "").await);
    assert!(core.offer(3, "a", "/one/*$script\n").await, "there is no file to use");
}

/// Long lists arrive in parts, and one of them breaks off.
#[tokio::test(flavor = "multi_thread")]
async fn lists_in_parts_count_only_when_they_are_complete() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    let begin = |generation| begin_rules(generation, 3, "");
    let part = |generation, text: &str| ToProxy::ListPart { generation, text: text.into() };
    let list = |generation, text: &str| ToProxy::List { generation, text: text.into() };
    for message in [
        begin(1),
        part(1, "/old/*$script\n"),
        begin(2),
        part(2, "/a1/*$script\n/a2/*$scr"),
        part(1, "/late/*$script\n"),
        part(2, "ipt\n/a3/*$script\n"),
        list(2, "/a4/*$script"),
        part(2, "/broken1/*$script\n/broken2/*$script\n"),
        ToProxy::DropList { generation: 1 },
        ToProxy::DropList { generation: 2 },
        list(2, "/c1/*$script\n"),
        // Nothing is expected any more.
        part(2, "/extra/*$script\n"),
        ToProxy::DropList { generation: 2 },
    ] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules > 0).await;
    tokio::time::sleep(ampulex_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 5, "rules in use: {rules} | expected: 4 of the list in parts and 1 of the last");
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_change_while_running_and_the_process_ends_with_the_core() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    let old = core.report.lock().unwrap().ca.clone().unwrap().fingerprint;
    core.to_proxy.send(ToProxy::RotateCa).unwrap();
    core.wait("a new CA", |r| r.ca.as_ref().unwrap().fingerprint != old).await;

    let mut settings = core.settings.clone();
    settings.enroll.clear();
    settings.allow = vec!["203.0.113.0/24".parse().unwrap()];
    core.to_proxy.send(ToProxy::Configure(Box::new(settings))).unwrap();
    for _ in 0..100 {
        if TcpStream::connect(core.enroll).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(TcpStream::connect(core.enroll).await.is_err());
    // Clients outside the allowed networks get nothing.
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(stream.read(&mut [0; 16]).await.unwrap_or(0), 0);

    core.server.abort();
    let ended =
        timeout(Duration::from_secs(5), &mut core.process).await.expect("the proxy ends with the core");
    assert_eq!(ended.unwrap(), Ok(()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ca_that_cannot_be_replaced_is_told_apart_from_listener_failures() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    let mut core = FakeCore::start_with_ca(&[], |s| s.explicit.push(address), |_| {}).await;
    let listening = core.report.lock().unwrap().failures.clone();
    assert_eq!(listening.len(), 1, "failures: {listening:?} | expected: the one of {address}");
    // A file where the new authority would be written makes that fail.
    std::fs::write(core.directory.join("next.tmp"), "in the way").unwrap();
    core.to_proxy.send(ToProxy::RotateCa).unwrap();
    let event = core.next_event().await;
    assert!(matches!(&event, ToCore::CaNotReplaced(e) if e.contains("next.tmp")), "received: {event:?}");
    tokio::time::sleep(ampulex_proxy::REPORT_INTERVAL * 2).await;
    assert_eq!(core.report.lock().unwrap().failures, listening, "failures after the CA was not replaced");
}

#[tokio::test]
async fn a_listener_that_failed_is_tried_again() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    let mut core = FakeCore::start_with_ca(&[], |s| s.explicit.push(address), |_| {}).await;
    assert_eq!(core.report.lock().unwrap().failures.len(), 1, "expected: a failure for {address}");
    drop(taken);
    // The time until the next try need not really pass.
    tokio::time::pause();
    tokio::time::advance(ampulex_proxy::LISTEN_RETRY).await;
    tokio::time::resume();
    core.wait("no failure", |r| r.failures.is_empty()).await;
    for address in [address, core.proxy] {
        TcpStream::connect(address).await.unwrap_or_else(|e| panic!("{address}: {e}"));
    }
}

/// The head of an HTTP/1 request, or `None` at the end of the connection.
async fn request_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// An HTTP/1 origin that answers one request on each connection and closes it
/// when the next one arrives, as one does whose idle timeout just ended.
/// Returns its port and the request lines it received.
async fn closing_origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let lines = received.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let lines = lines.clone();
            tokio::spawn(async move {
                for answers in [true, false] {
                    let Some(head) = request_head(&mut stream).await else { return };
                    let line = head.lines().next().unwrap().trim_end_matches(" HTTP/1.1").to_owned();
                    lines.lock().unwrap().push(line);
                    if answers {
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        stream.write_all(answer).await.unwrap();
                    }
                }
            });
        }
    });
    (port, received)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_crossing_an_http1_close_is_sent_again() {
    let (port, received) = closing_origin().await;
    let core = FakeCore::start(&[], |_| {}).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let mut status = async |method: &str, path: &str| {
        let mut request = get(&format!("http://site.example:{port}{path}"), "empty");
        *request.method_mut() = method.parse().unwrap();
        sender.ready().await.unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        text(response).await;
        status
    };
    assert_eq!(status("GET", "/a").await, 200);
    assert_eq!(status("GET", "/b").await, 200, "a GET on a connection that closed");
    // The origin may have acted on it.
    assert_eq!(status("POST", "/c").await, 502, "a POST on a connection that closed");
    let expected = ["GET /a", "GET /b", "GET /b", "POST /c"];
    assert_eq!(*received.lock().unwrap(), expected, "requests that reached the origin");
}

/// What an HTTP/2 origin does with the second request of a connection.
#[derive(Clone, Copy, Debug)]
enum Unprocessed {
    /// Announces that it takes nothing after the first, and closes.
    GoAway,
    /// Refuses the stream of every request but the first of all.
    RefuseStream,
}

fn http2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = (payload.len() as u32).to_be_bytes();
    [&length[1..], &[kind, flags], &stream.to_be_bytes(), payload].concat()
}

/// An HTTP/2 origin that leaves requests unprocessed. Returns its port and the
/// number of requests it received.
async fn unprocessing_origin(tls: Arc<ServerConfig>, behaviour: Unprocessed) -> (u16, Arc<AtomicUsize>) {
    const DATA_HEADERS: u8 = 1;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (tls, count) = (tls.clone(), count.clone());
            tokio::spawn(async move {
                let mut stream = TlsAcceptor::from(tls).accept(stream).await.unwrap();
                stream.read_exact(&mut [0; 24]).await.unwrap();
                stream.write_all(&http2_frame(4, 0, 0, &[])).await.unwrap();
                let mut first = None;
                loop {
                    let mut head = [0; 9];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                    let id = u32::from_be_bytes(head[5..].try_into().unwrap());
                    let mut payload = vec![0; length as usize];
                    stream.read_exact(&mut payload).await.unwrap();
                    let answer = match (head[3], head[4] & 1) {
                        (4, 0) => http2_frame(4, 1, 0, &[]),
                        (DATA_HEADERS, _) => {
                            let number = count.fetch_add(1, Ordering::Relaxed);
                            let is_first_here = first.is_none();
                            let first = *first.get_or_insert(id);
                            let answers = match behaviour {
                                Unprocessed::GoAway => is_first_here,
                                Unprocessed::RefuseStream => number == 0,
                            };
                            // `:status: 200` from the table of HPACK, and the end.
                            match behaviour {
                                _ if answers => http2_frame(1, 5, id, &[0x88]),
                                Unprocessed::GoAway => {
                                    let last = [first.to_be_bytes(), [0; 4]].concat();
                                    stream.write_all(&http2_frame(7, 0, 0, &last)).await.unwrap();
                                    let _ = stream.shutdown().await;
                                    return;
                                }
                                Unprocessed::RefuseStream => http2_frame(3, 0, id, &7u32.to_be_bytes()),
                            }
                        }
                        _ => continue,
                    };
                    stream.write_all(&answer).await.unwrap();
                }
            });
        }
    });
    (port, received)
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_that_an_http2_origin_did_not_process_are_sent_again_once() {
    for behaviour in [Unprocessed::GoAway, Unprocessed::RefuseStream] {
        let tls = AUTHORITY.server("site.example", false, &[b"h2"]);
        let (port, received) = unprocessing_origin(tls, behaviour).await;
        let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
        let roots = core.device_roots(true);
        let stream = core.tls(roots, "site.example", port, &[b"h2"]).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
        tokio::spawn(connection);
        let mut send = async |method: &str, body: &'static str| {
            let request = Request::builder()
                .method(method)
                .uri(format!("https://site.example:{port}/"))
                .body(Full::<Bytes>::from(body))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            let status = response.status().as_u16();
            let _ = response.into_body().collect().await;
            (status, received.load(Ordering::Relaxed))
        };
        assert_eq!(send("GET", "").await, (200, 1), "{behaviour:?}: the first request");
        match behaviour {
            Unprocessed::GoAway => {
                assert_eq!(send("GET", "").await, (200, 3), "{behaviour:?}: status, requests at the origin");
                // Without a body it is safe to repeat, whatever the method.
                assert_eq!(send("POST", "").await, (200, 5), "{behaviour:?}: a POST without a body");
                // The body is gone once it was sent.
                assert_eq!(send("POST", "x").await, (502, 6), "{behaviour:?}: a POST with a body");
            }
            Unprocessed::RefuseStream => {
                assert_eq!(send("GET", "").await, (502, 3), "{behaviour:?}: one more attempt, and no third");
            }
        }
    }
}

/// An origin that answers every connection with the same bytes and then closes
/// it, over TLS without saying so.
async fn raw_origin(tls: Option<Arc<ServerConfig>>, answer: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (tls, answer) = (tls.clone(), answer.clone());
            tokio::spawn(async move {
                let Some(tls) = tls else {
                    request_head(&mut stream).await;
                    let _ = stream.write_all(&answer).await;
                    return;
                };
                let mut stream = TlsAcceptor::from(tls).accept(stream).await.unwrap();
                request_head(&mut stream).await;
                stream.write_all(&answer).await.unwrap();
                stream.flush().await.unwrap();
                // Dropping it sends no `close_notify`.
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn sloppy_response_headers_are_accepted() {
    let many: String = (0..150).map(|n| format!("x-many-{n}: 1\r\n")).collect();
    let answer = format!(
        "HTTP/1.1 200 OK\r\nx-space : 1\r\nx-folded: a\r\n b\r\nnot a header\r\n{many}content-length: 2\r\n\r\nok"
    );
    let port = raw_origin(None, answer.into_bytes()).await;
    let core = FakeCore::start(&[], |_| {}).await;
    let stream = TcpStream::connect(core.proxy).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_headers(200)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = get(&format!("http://site.example:{port}/"), "empty");
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let header = |name: &str| response.headers().get(name).map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(header("x-space").as_deref(), Some("1"));
    assert_eq!(header("x-folded").as_deref(), Some("a b"));
    assert_eq!(header("x-many-149").as_deref(), Some("1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_without_close_notify_ends_only_complete_bodies() {
    for (framing, expected) in [("connection: close", Some("body")), ("content-length: 9", None)] {
        let tls = AUTHORITY.server("site.example", false, &[b"http/1.1"]);
        let answer = format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\nbody");
        let port = raw_origin(Some(tls), answer.into_bytes()).await;
        let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
        let roots = core.device_roots(true);
        let stream = core.tls(roots, "site.example", port, &[b"http/1.1"]).await.unwrap();
        let response = http1(stream).await.send_request(get("/", "empty")).await.unwrap();
        let body = response.into_body().collect().await.ok().map(|body| body.to_bytes());
        assert_eq!(body.as_deref(), expected.map(str::as_bytes), "the body with {framing}");
    }
}

/// An HTTP/1 origin that reads requests and never answers. Returns its port and
/// a message for each request that arrived.
async fn silent_origin() -> (u16, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrived, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let arrived = arrived.clone();
            tokio::spawn(async move {
                while request_head(&mut stream).await.is_some() {
                    let _ = arrived.send(());
                }
            });
        }
    });
    (port, requests)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_goes_while_the_origin_is_silent_gives_up_its_slot() {
    let (port, mut requests) = silent_origin().await;
    let mut core = FakeCore::start(&[], |_| {}).await;
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let request = format!("GET http://site.example:{port}/x HTTP/1.1\r\nhost: site.example:{port}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    timeout(Duration::from_secs(5), requests.recv()).await.expect("the request at the origin in time");
    core.wait("the connection", |r| r.connections == 1).await;
    drop(stream);
    core.wait("the slot of the client that went", |r| r.connections == 0).await;
}

/// An HTTPS origin that records how each of its handshakes went.
async fn recording_origin(tls: Arc<ServerConfig>) -> (u16, Arc<Mutex<Vec<Option<HandshakeKind>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handshakes = Arc::new(Mutex::new(Vec::new()));
    let kinds = handshakes.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (tls, kinds) = (tls.clone(), kinds.clone());
            tokio::spawn(async move {
                let Ok(stream) = TlsAcceptor::from(tls).accept(stream).await else { return };
                kinds.lock().unwrap().push(stream.get_ref().1.handshake_kind());
                let http1 = hyper::server::conn::http1::Builder::new();
                let _ = http1.serve_connection(TokioIo::new(stream), service_fn(origin_response)).await;
            });
        }
    });
    (port, handshakes)
}

#[tokio::test(flavor = "multi_thread")]
async fn later_connections_to_an_origin_resume_its_session() {
    let (port, handshakes) = recording_origin(AUTHORITY.server("site.example", false, &[b"http/1.1"])).await;
    let core = FakeCore::start(INSPECT_SITE, |_| {}).await;
    for _ in 0..2 {
        let roots = core.device_roots(true);
        let stream = core.tls(roots, "site.example", port, &[b"http/1.1"]).await.unwrap();
        assert!(is_ours(&stream), "expected: an inspected connection");
        // The origin's tickets arrive with its first answer.
        let response = http1(stream).await.send_request(get("/hello", "empty")).await.unwrap();
        assert_eq!(text(response).await, format!("/hello for site.example:{port}"));
    }
    let kinds = handshakes.lock().unwrap().clone();
    assert_eq!(
        kinds,
        [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)],
        "expected: a full handshake and then a resumed one"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn origins_that_ask_for_a_client_certificate_are_not_inspected() {
    let mut roots = RootCertStore::empty();
    roots.add(AUTHORITY.der.clone()).unwrap();
    let roots = Arc::new(roots);
    // A resumed TLS 1.2 session skips the question, so both versions count.
    let versions = [&rustls::version::TLS12, &rustls::version::TLS13];
    for (version, is_required) in versions.into_iter().flat_map(|v| [(v, false), (v, true)]) {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.clone(), provider());
        let verifier = if is_required { verifier } else { verifier.allow_unauthenticated() };
        let plain = AUTHORITY.server("site.example", false, &[b"http/1.1"]);
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(verifier.build().unwrap())
            .with_cert_resolver(plain.cert_resolver.clone());
        config.alpn_protocols = plain.alpn_protocols.clone();
        let port = origin(Some(Arc::new(config))).await;
        let mut core = FakeCore::start(INSPECT_SITE, |_| {}).await;
        for connection in 1..=3 {
            // The device has the certificate that the origin asks for.
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec!["device.example".to_owned()]).unwrap();
            let certificate = params.signed_by(&key, &AUTHORITY.issuer).unwrap();
            let config = ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(core.device_roots(true))
                .with_client_auth_cert(
                    vec![certificate.der().clone()],
                    PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
            let (status, stream) = core.tunnel("site.example", port).await;
            assert_eq!(status, 200);
            let name = ServerName::try_from("site.example").unwrap();
            let stream = TlsConnector::from(Arc::new(config)).connect(name, stream).await.unwrap();
            let case = format!("{:?}, required: {is_required}, connection {connection}", version.version);
            assert!(!is_ours(&stream), "{case} was inspected");
            let response = http1(stream).await.send_request(get("/hello", "empty")).await.unwrap();
            assert_eq!(text(response).await, "/hello for site.example", "{case}");
            // The log and the panel must say why.
            match core.next_event().await {
                ToCore::CertificateAsked { host, .. } => assert_eq!(host, "site.example", "{case}"),
                other => panic!("{case}: expected: CertificateAsked | received: {other:?}"),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_during_the_handshake_is_no_refusal() {
    let port = origin(Some(AUTHORITY.server("site.example", false, &[]))).await;
    let hosts = [("site.example", Action::Inspect), ("other.example", Action::Inspect)];
    let mut core = FakeCore::start(&hosts, |_| {}).await;
    let other = origin(Some(AUTHORITY.server("other.example", false, &[]))).await;

    let (_, mut stream) = core.tunnel("site.example", port).await;
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let name = ServerName::try_from("site.example").unwrap();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(Arc::new(config), name).unwrap().write_tls(&mut hello).unwrap();
    stream.write_all(&hello).await.unwrap();
    // Closing with data unread resets the connection.
    stream.peek(&mut [0]).await.unwrap();
    drop(stream);

    let roots = core.device_roots(false);
    assert!(core.tls(roots, "other.example", other, &[]).await.is_err());
    match core.next_event().await {
        ToCore::HandshakeFailed { host, .. } => assert_eq!(host, "other.example", "the refusing host"),
        other => panic!("expected: HandshakeFailed | received: {other:?}"),
    }
}

/// Their number is limited like that of all others.
#[tokio::test(flavor = "multi_thread")]
async fn visitors_of_the_enrollment_page_count_as_connections() {
    let mut core = FakeCore::start(&[], |_| {}).await;
    for address in [core.enroll, core.settings.enroll_test[0]] {
        let visitor = TcpStream::connect(address).await.unwrap();
        core.wait("the visitor", |r| r.connections == 1).await;
        drop(visitor);
        core.wait("the end of the visit", |r| r.connections == 0).await;
    }
}
