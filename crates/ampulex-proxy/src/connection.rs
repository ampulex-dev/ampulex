//! Client connections: explicit proxy requests, tunnels and redirected traffic.

use crate::{
    exchange::{self, Route, empty, message},
    hello::{self, ClientHello, Rewind},
    ipc::{Action, Decision, Selection, ToCore},
    origin::{self, Body, Origin, Target},
    relay::{Direct, relay},
    state::{DecidedBy, Held, Shared, Slot},
};
use ampulex_platform::activity::Watched;
use ampulex_protocol::net::{Cidr, canonical, is_internal};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn,
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{ServerConfig, server::ResolvesServerCert, sign::CertifiedKey};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an idle keep-alive connection may stay open.
const IDLE: Duration = Duration::from_secs(120);

/// A fatal TLS alert, `access_denied`, so that a blocked client fails at once.
const ACCESS_DENIED: [u8; 7] = [21, 3, 3, 0, 2, 2, 49];

/// The client and what applies to its whole connection.
#[derive(Clone)]
struct Context {
    shared: Arc<Shared>,
    client: IpAddr,
    held: Held,
}

impl Context {
    /// Prepares a new connection. The stream has to be used instead of the
    /// original one, because it records activity.
    fn new(
        shared: Arc<Shared>,
        stream: TcpStream,
        peer: SocketAddr,
        slot: Slot,
    ) -> (Self, Watched<TcpStream>) {
        let (stream, activity) = Watched::new(stream);
        let held = Held { slot: Arc::new(slot), activity };
        (Self { shared, client: canonical(peer.ip()), held }, stream)
    }

    fn unfiltered(&self) -> bool {
        self.held.slot.unfiltered
    }

    async fn ask(&self, host: &str, resolve: bool, secure: bool) -> Option<Decision> {
        let changes = &self.shared.policy_changes;
        let mut is_repeated = false;
        loop {
            let after = changes.borrow().count();
            let mut decision =
                self.shared.link.ask(self.client, host, resolve, !self.unfiltered(), secure).await?;
            let Some(policy) = decision.scheduled_policy.take() else { return Some(decision) };
            let decided = DecidedBy { policy, after };
            // Looking up addresses takes time, in which a schedule can replace the
            // policy that decided.
            if !is_repeated && changes.borrow().affect(&decided) {
                is_repeated = true;
                continue;
            }
            let _ = self.held.slot.decided.set(decided);
            return Some(decision);
        }
    }

    fn count(&self, action: Action) {
        let totals = &self.shared.totals;
        let counter = match action {
            Action::Block => &totals.blocked,
            Action::Pass => &totals.passed,
            Action::Inspect => &totals.inspected,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let uri: Uri = format!("http://{authority}/").parse().ok()?;
    let host = uri.host()?.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then(|| (host, uri.port_u16().unwrap_or(default_port)))
}

/// The answer to a request that the core said nothing about.
fn unanswered(host: &str) -> Response<Body> {
    let text = format!("{host} cannot be checked, because the filter does not answer");
    message(StatusCode::SERVICE_UNAVAILABLE, &text)
}

/// Serves a client that knows about the proxy.
pub async fn explicit(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr, slot: Slot) {
    let (context, stream) = Context::new(shared, stream, peer, slot);
    let held = context.held.clone();
    // Consecutive plain requests to one host share a connection.
    let plain: Arc<Mutex<Option<PlainHost>>> = Arc::default();
    let service = service_fn(move |request: Request<Incoming>| {
        let (context, plain) = (context.clone(), plain.clone());
        async move {
            let response = if request.method() == Method::CONNECT {
                connect(context, request).await
            } else if request.uri().authority().is_some() {
                let authority = request.uri().authority().map(ToString::to_string).unwrap_or_default();
                plain_request(&context, &plain, request, &authority, None).await
            } else {
                direct_visit(&context.shared, &request)
            };
            Ok::<_, Infallible>(response)
        }
    });
    let serve = http1_server().serve_connection(TokioIo::new(stream), service).with_upgrades();
    held.run(pin!(async { drop(serve.await) })).await;
}

/// Someone opened the proxy's address in a browser.
fn direct_visit(shared: &Shared, request: &Request<Incoming>) -> Response<Body> {
    let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    if request.uri().path().ends_with(".pac") {
        return crate::enroll::pac(shared, host);
    }
    message(
        StatusCode::NOT_FOUND,
        "This is a proxy. Enter its address in the network settings of your device.",
    )
}

async fn connect(context: Context, request: Request<Incoming>) -> Response<Body> {
    let Some((host, port)) = request.uri().authority().and_then(|a| split_authority(a.as_str(), 443)) else {
        return message(StatusCode::BAD_REQUEST, "The address of the tunnel is not valid");
    };
    let Some(decision) = context.ask(&host, true, true).await else { return unanswered(&host) };
    if decision.action == Action::Block {
        context.count(Action::Block);
        return message(StatusCode::FORBIDDEN, &format!("{host} is blocked"));
    }
    if decision.addresses.is_empty() {
        return message(StatusCode::BAD_GATEWAY, &format!("{host} has no address that this proxy may use"));
    }
    // Only the request's promise of a connection moves along.
    tokio::spawn(upgrade(context, hyper::upgrade::on(request), host, port, decision));
    Response::new(empty())
}

/// Serves a tunnel to `host` as soon as the client was told that it exists.
async fn upgrade(context: Context, client: OnUpgrade, host: String, port: u16, decision: Decision) {
    let work = pin!(async {
        let Ok(upgraded) = client.await else { return };
        // Without `hyper` in between, the relay can use the connection itself.
        // This is the type that `explicit` serves.
        let Ok(parts) = upgraded.downcast::<TokioIo<Watched<TcpStream>>>() else { return };
        let stream = Rewind::with_head(parts.read_buf, parts.io.into_inner());
        let mut decision = decision;
        let addresses = std::mem::take(&mut decision.addresses);
        let _ = tunnel(&context, stream, &host, port, addresses, Some(decision)).await;
    });
    context.held.clone().run(work).await;
}

/// Serves a connection that the firewall redirected here.
pub async fn transparent(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr, slot: Slot) {
    let Some(target) = ampulex_platform::redirect::original_destination(&stream) else { return };
    // The firewall rules leave these alone, so this is the second line of
    // defence.
    let client = canonical(peer.ip());
    // The settings are only borrowed here, not for as long as the connection.
    let is_refused = {
        let settings = shared.settings.load();
        is_for_the_router(client, target.ip(), &settings.on_link, &settings.own_addresses)
    };
    if is_refused {
        return;
    }
    redirected(shared, stream, peer, slot, target).await;
}

/// Whether the proxy must not connect `client` to `ip`: connecting from here
/// would bypass what the router forbids between its networks, or reach the
/// router itself. So internal addresses, this machine's own, multicast, and
/// those of another attached network, also public ones.
fn is_for_the_router(client: IpAddr, ip: IpAddr, on_link: &[Cidr], own: &[IpAddr]) -> bool {
    let ip = canonical(ip);
    let (mut is_attached, mut is_neighbor) = (false, false);
    for network in on_link.iter().filter(|network| network.contains(ip)) {
        is_attached = true;
        is_neighbor |= network.contains(client);
    }
    is_internal(ip) || ip.is_multicast() || own.contains(&ip) || (is_attached && !is_neighbor)
}

/// A redirected connection that was going to `target`.
async fn redirected(
    shared: Arc<Shared>,
    stream: TcpStream,
    peer: SocketAddr,
    slot: Slot,
    target: SocketAddr,
) {
    let (context, stream) = Context::new(shared, stream, peer, slot);
    let held = context.held.clone();
    let work = pin!(async {
        let addresses = vec![target.ip()];
        if target.port() != 80 {
            let _ = tunnel(&context, stream, &target.ip().to_string(), target.port(), addresses, None).await;
            return;
        }
        let Ok((stream, hello)) = hello::peek(stream).await else { return };
        if hello.is_some() {
            // TLS names its host on this port as on any other. Boxed like the
            // requests below: rare here, and held twice otherwise.
            let host = target.ip().to_string();
            let _ = Box::pin(tunnel(&context, stream, &host, 80, addresses, None)).await;
        } else if context.unfiltered() {
            let _ = pass(&context, stream, &addresses, 80).await;
        } else {
            // Boxed for the same reason as `inspect`.
            Box::pin(web(context, stream, target.ip())).await;
        }
    });
    held.run(work).await;
}

/// A redirected connection to port 80. Only HTTP is filtered; whatever else
/// uses the port is forwarded.
async fn web(context: Context, mut stream: Rewind<Watched<TcpStream>>, destination: IpAddr) {
    if !stream.head().is_empty() {
        if hello::looks_like_request(stream.head()) {
            return serve_plain(context, stream, destination).await;
        }
        let _ = pass(&context, stream, &[destination], 80).await;
        return;
    }
    // Silence so far. The server may be the one to speak first, or a browser
    // opened the connection ahead of its request.
    let Some(client) = stream.tcp() else { return };
    let Ok(mut origin) = origin::connect(&[destination], 80).await else { return };
    if sends_a_request_first(client, &origin).await {
        drop(origin);
        return serve_plain(context, stream, destination).await;
    }
    context.count(Action::Pass);
    let _ = relay(&mut stream, &mut origin).await;
}

/// Waits until one side sends. `true` if it is the client, with an HTTP request.
async fn sends_a_request_first(client: &TcpStream, origin: &TcpStream) -> bool {
    let mut first = [0; 16];
    tokio::select! {
        // With both waiting, the request must still be filtered.
        biased;
        count = client.peek(&mut first) => count.is_ok_and(|n| hello::looks_like_request(&first[..n])),
        _ = origin.readable() => false,
    }
}

/// Handles a tunnel to `host` at `addresses`. `decided` is the decision for
/// that host, when it was already made.
async fn tunnel(
    context: &Context,
    stream: impl AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static,
    host: &str,
    port: u16,
    addresses: Vec<IpAddr>,
    decided: Option<Decision>,
) -> io::Result<()> {
    let (mut stream, hello) = hello::peek(stream).await?;
    let Some(hello) = hello else {
        return pass(context, stream, &addresses, port).await;
    };
    // The name inside TLS is what the client really wants. It may differ from
    // the tunnel's host, so it is checked as well.
    let name = hello.server_name.clone().unwrap_or_else(|| host.to_owned());
    let Decision { action, lists, was_refused, .. } = match decided {
        Some(decided) if name == host => decided,
        _ => {
            // Without an answer, dropping the stream closes the connection.
            let Some(decision) = context.ask(&name, false, true).await else { return Ok(()) };
            decision
        }
    };
    match action {
        Action::Block => {
            context.count(Action::Block);
            stream.write_all(&ACCESS_DENIED).await?;
            stream.shutdown().await
        }
        Action::Pass => pass(context, stream, &addresses, port).await,
        // Boxed, because every tunnel would have room for its state otherwise,
        // which is many times what the others need.
        Action::Inspect => {
            let target = (addresses, port);
            Box::pin(inspect(context, stream, &hello, name, target, lists, was_refused)).await
        }
    }
}

/// Copies bytes without looking at them.
async fn pass(
    context: &Context,
    mut stream: Rewind<impl AsyncRead + AsyncWrite + Direct + Unpin>,
    addresses: &[IpAddr],
    port: u16,
) -> io::Result<()> {
    context.count(Action::Pass);
    let mut origin = origin::connect(addresses, port).await?;
    relay(&mut stream, &mut origin).await
}

/// Presents one fixed certificate, whatever name the client sends.
#[derive(Debug)]
struct OneCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCertificate {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn server_config(
    certificate: Arc<CertifiedKey>,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCertificate(certificate)));
    config.alpn_protocols = alpn;
    // The configuration serves a single connection, so nothing could resume.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// How an inspected connection goes on after both handshakes.
#[allow(clippy::large_enum_variant, reason = "it exists once, only between two calls")]
enum Prepared<S> {
    Requests {
        client: TlsStream<Rewind<S>>,
        http2: bool,
        route: Arc<Route>,
        origin: Arc<Origin>,
    },
    /// It cannot be inspected.
    Pass(Rewind<S>, Vec<IpAddr>),
    /// The handshake with the client failed.
    Failed,
}

/// Whether a failed handshake can mean that the client does not accept the
/// certificate: a TLS alert or another TLS error, or a close without one, as
/// some apps do. A reset or silence says more about the network.
fn may_be_a_refusal(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::UnexpectedEof
        || error.get_ref().is_some_and(|cause| cause.is::<rustls::Error>())
}

async fn prepare<S: AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static>(
    context: &Context,
    stream: Rewind<S>,
    hello: &ClientHello,
    name: String,
    (addresses, port): (Vec<IpAddr>, u16),
    lists: Selection,
    was_refused: bool,
) -> io::Result<Prepared<S>> {
    let shared = &context.shared;
    // Offer the origin only what both the client and this proxy understand.
    let mut alpn: Vec<Vec<u8>> =
        hello.alpn.iter().filter(|p| matches!(p.as_slice(), b"h2" | b"http/1.1")).cloned().collect();
    if alpn.is_empty() {
        if !hello.alpn.is_empty() {
            // Something other than HTTP, such as a mail or push protocol.
            return Ok(Prepared::Pass(stream, addresses));
        }
        alpn.push(b"http/1.1".to_vec());
    }
    // The origin comes first. If its certificate is not valid, the client
    // connects to it directly and sees the problem with its own eyes.
    let origin = match origin::connect_tls(shared, &addresses, port, &name, &alpn).await {
        Ok((Ok(origin), false)) => origin,
        // Only the client has the certificate that the origin asks for.
        Ok((_, true)) => {
            shared.link.tell(ToCore::CertificateAsked { client: context.client, host: name });
            return Ok(Prepared::Pass(stream, addresses));
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(error),
        Ok((Err(_), false)) | Err(_) => return Ok(Prepared::Pass(stream, addresses)),
    };
    let negotiated = origin.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let http2 = negotiated.as_deref() == Some(b"h2");
    let certificate = shared.authority.load().leaf(&name).map_err(io::Error::other)?;
    let config =
        server_config(certificate, negotiated.iter().cloned().collect()).map_err(io::Error::other)?;
    let accepted = timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(stream)).await;
    let client = match accepted {
        Ok(Ok(client)) => client,
        failed => {
            if let Ok(Err(error)) = failed
                && may_be_a_refusal(&error)
            {
                shared.link.tell(ToCore::HandshakeFailed { client: context.client, host: name });
            }
            return Ok(Prepared::Failed);
        }
    };
    context.count(Action::Inspect);
    if was_refused {
        shared.link.tell(ToCore::CertificateAccepted { client: context.client, host: name.clone() });
    }

    let authority = authority(&name, port, 443);
    let route = Arc::new(Route {
        client: context.client,
        scheme: "https",
        authority,
        page_path: shared.page_path(context.client, &name),
        host: name.clone(),
        inspect: true,
        lists,
        held: context.held.clone(),
    });
    // A later connection must speak the protocol that the client already uses.
    let target = Target { addresses, port, name, alpn: Some(negotiated.into_iter().collect()) };
    let origin = Arc::new(Origin::with_stream(shared, target, origin).await.map_err(io::Error::other)?);
    Ok(Prepared::Requests { client, http2, route, origin })
}

async fn inspect(
    context: &Context,
    stream: Rewind<impl AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static>,
    hello: &ClientHello,
    name: String,
    (addresses, port): (Vec<IpAddr>, u16),
    lists: Selection,
    was_refused: bool,
) -> io::Result<()> {
    // Boxed on its own, because handshakes need most of the room, and the
    // connection may stay idle for long after them.
    let prepared =
        Box::pin(prepare(context, stream, hello, name, (addresses, port), lists, was_refused)).await?;
    let (client, http2, route, origin) = match prepared {
        Prepared::Requests { client, http2, route, origin } => (client, http2, route, origin),
        Prepared::Pass(stream, addresses) => return pass(context, stream, &addresses, port).await,
        Prepared::Failed => return Ok(()),
    };
    let shared = context.shared.clone();
    let service = service_fn(move |request| {
        let (shared, route, origin) = (shared.clone(), route.clone(), origin.clone());
        async move { Ok::<_, Infallible>(exchange::handle(&shared, &route, &origin, request).await) }
    });
    if http2 {
        http2_server().serve_connection(TokioIo::new(client), service).await
    } else {
        http1_server().serve_connection(TokioIo::new(client), service).with_upgrades().await
    }
    .map_err(io::Error::other)
}

/// The HTTP/1 side towards clients.
fn http1_server() -> conn::http1::Builder {
    let mut server = conn::http1::Builder::new();
    server
        .timer(TokioTimer::new())
        .header_read_timeout(IDLE)
        .preserve_header_case(true)
        .max_buf_size(128 << 10);
    server
}

/// The HTTP/2 side towards clients. It sends no pings, which would count as
/// activity and keep idle connections forever. TCP keep-alive finds peers that
/// vanished.
fn http2_server() -> conn::http2::Builder<TokioExecutor> {
    let mut server = conn::http2::Builder::new(TokioExecutor::new());
    server
        .timer(TokioTimer::new())
        .initial_stream_window_size(256 << 10)
        .initial_connection_window_size(1 << 20)
        .max_concurrent_streams(128)
        .max_header_list_size(origin::MAX_HEADERS);
    server
}

fn authority(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    if port == default_port { host } else { format!("{host}:{port}") }
}

/// The host of the latest plain HTTP request on a connection.
struct PlainHost {
    authority: String,
    route: Route,
    origin: Origin,
}

async fn serve_plain(context: Context, stream: Rewind<Watched<TcpStream>>, destination: IpAddr) {
    let plain: Arc<Mutex<Option<PlainHost>>> = Arc::default();
    let service = service_fn(move |request: Request<Incoming>| {
        let (context, plain) = (context.clone(), plain.clone());
        async move {
            let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok());
            let host = host.map_or_else(|| authority(&destination.to_string(), 80, 80), str::to_owned);
            Ok::<_, Infallible>(plain_request(&context, &plain, request, &host, Some(destination)).await)
        }
    });
    let _ = http1_server().serve_connection(TokioIo::new(stream), service).with_upgrades().await;
}

/// Forwards one unencrypted request. `destination` is where a redirected
/// connection was going on port 80; the Host header cannot send it elsewhere,
/// not even to another port.
async fn plain_request(
    context: &Context,
    plain: &Mutex<Option<PlainHost>>,
    request: Request<Incoming>,
    requested: &str,
    destination: Option<IpAddr>,
) -> Response<Body> {
    if request.uri().scheme_str().is_some_and(|s| s != "http") {
        return message(StatusCode::BAD_REQUEST, "Only http:// addresses work without a tunnel");
    }
    let mut current = plain.lock().await;
    if current.as_ref().is_none_or(|c| c.authority != requested) {
        let Some((host, port)) = split_authority(requested, 80) else {
            return message(StatusCode::BAD_REQUEST, "The host of the request is not valid");
        };
        let Some(decision) = context.ask(&host, destination.is_none(), false).await else {
            return unanswered(&host);
        };
        context.count(decision.action);
        if decision.action == Action::Block {
            return message(StatusCode::FORBIDDEN, &format!("{host} is blocked"));
        }
        let (addresses, connect_to) = match destination {
            Some(ip) => (vec![ip], 80),
            None => (decision.addresses, port),
        };
        if addresses.is_empty() {
            return message(
                StatusCode::BAD_GATEWAY,
                &format!("{host} has no address that this proxy may use"),
            );
        }
        *current = Some(PlainHost {
            authority: requested.to_owned(),
            route: Route {
                client: context.client,
                scheme: "http",
                authority: authority(&host, port, 80),
                page_path: context.shared.page_path(context.client, &host),
                held: context.held.clone(),
                host: host.clone(),
                inspect: decision.action == Action::Inspect,
                lists: decision.lists,
            },
            origin: Origin::new(Target { addresses, port: connect_to, name: host, alpn: None }),
        });
    }
    let Some(host) = current.as_ref() else {
        return message(StatusCode::BAD_GATEWAY, "The connection is gone");
    };
    let mut response = exchange::handle(&context.shared, &host.route, &host.origin, request).await;
    if response.status() == StatusCode::FORBIDDEN {
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hello::tests::client_hello,
        in_use::AuthorityInUse,
        ipc::{MAX_TO_CORE, Settings, read},
        link::Link,
        saved::SavedRules,
    };
    use ampulex_protocol::{config::OverLimit, net::Network};

    /// The size of the future that `start` returns, without calling it.
    fn future_size<A, F>(_: impl FnOnce(A) -> F) -> usize {
        size_of::<F>()
    }

    /// Inspection alone needs 14 KB, and a tunnel that is stored in every
    /// function on the way to it 5 KB.
    #[test]
    fn connections_hold_the_state_of_their_work_once() {
        let tunnel =
            future_size(|(context, client, host, decision)| upgrade(context, client, host, 443, decision));
        let redirected = future_size(|(shared, stream, peer, slot)| transparent(shared, stream, peer, slot));
        let requests = future_size(|(shared, stream, peer, slot)| explicit(shared, stream, peer, slot));
        for (kind, size) in [
            ("a tunnel", tunnel),
            ("a redirected connection", redirected),
            ("a connection with requests", requests),
        ] {
            assert!(size < 2560, "the future of {kind} has {size} bytes | expected: less than 2560");
        }
    }

    #[test]
    fn idle_connections_keep_no_room_for_handshakes() {
        type Arguments = (&'static Context, Rewind<Watched<TcpStream>>, &'static ClientHello);
        let connection = future_size(|(context, stream, hello): Arguments| {
            inspect(context, stream, hello, String::new(), (vec![], 0), None, false)
        });
        let request = future_size(|(origin, shared, request): (&'static Origin, &'static Shared, _)| {
            origin.send(shared, request)
        });
        for (what, size, limit) in [("connection", connection, 6144), ("request", request, 1024)] {
            assert!(size < limit, "the future of a {what} has {size} bytes | expected: less than {limit}");
        }
    }

    /// What a proxy with these networks would share, and a core that never
    /// answers.
    async fn with_a_silent_core(directory: &std::path::Path) -> (Arc<Shared>, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (link, _) = Link::connect(port, "token".into()).await.unwrap();
        let core = listener.accept().await.unwrap().0;
        let settings = Settings {
            name: "Home".into(),
            allow: vec![Network::Private],
            max_connections: 16,
            over_limit: OverLimit::Refuse,
            body_buffer: 1 << 20,
            cosmetics: true,
            scriptlets: true,
            ..Settings::default()
        };
        let authority = AuthorityInUse::open(directory.to_owned(), "Home").unwrap();
        let saved_rules = SavedRules::new(directory.join("url-rules"));
        let roots = crate::state::public_roots();
        let shared = Shared::new(settings, link, authority, saved_rules, roots);
        (shared, core)
    }

    /// Redirected connections have their address before anyone asks the core.
    #[tokio::test]
    async fn a_silent_core_lets_no_redirected_connection_through() {
        let directory = std::env::temp_dir().join(format!("ampulex-proxy-silent-{}", std::process::id()));
        let (shared, _core) = with_a_silent_core(&directory).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let request = format!("GET / HTTP/1.1\r\nhost: blocked.example:{}\r\n\r\n", target.port());
        // Plain HTTP is answered with an error, a tunnel is closed.
        for (port, sent, expected) in [
            (80, request.into_bytes(), "HTTP/1.1 503"),
            (target.port(), client_hello("blocked.example", &[]), ""),
        ] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            let slot = shared.take_slot(peer.ip()).unwrap();
            let going_to = SocketAddr::new(target.ip(), port);
            let served = tokio::spawn(redirected(shared.clone(), stream, peer, slot, going_to));
            client.write_all(&sent).await.unwrap();
            let mut answer = [0; 12];
            tokio::select! {
                reached = origin.accept() => panic!("port {port}: connected to {reached:?} | expected: no connection"),
                length = tokio::io::AsyncReadExt::read(&mut client, &mut answer) => {
                    let answer = String::from_utf8_lossy(&answer[..length.unwrap()]).into_owned();
                    assert_eq!(answer, expected, "port {port}");
                }
            }
            drop(client);
            timeout(Duration::from_secs(5), served).await.expect("the connection ends").unwrap();
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    /// A browser that is asked for `https://host:80/`.
    #[tokio::test]
    async fn tls_on_port_80_is_decided_by_its_name() {
        let directory = std::env::temp_dir().join(format!("ampulex-proxy-tls80-{}", std::process::id()));
        let (shared, mut core) = with_a_silent_core(&directory).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let slot = shared.take_slot(peer.ip()).unwrap();
        let target = "127.0.0.1:80".parse().unwrap();
        let served = tokio::spawn(redirected(shared.clone(), stream, peer, slot, target));
        client.write_all(&client_hello("blocked.example", &[])).await.unwrap();
        // The greeting comes first, then what the proxy asks.
        let question = async {
            loop {
                if let ToCore::Ask { id, host, secure, .. } = read(&mut core, MAX_TO_CORE).await.unwrap() {
                    return (id, host, secure);
                }
            }
        };
        let asked = timeout(Duration::from_secs(5), question).await;
        let (id, host, secure) = asked.expect("a question to the core | expected: one for blocked.example");
        assert_eq!((host.as_str(), secure), ("blocked.example", true));
        shared.link.answer(
            id,
            Decision {
                action: Action::Block,
                addresses: Vec::new(),
                lists: None,
                was_refused: false,
                scheduled_policy: None,
            },
        );
        let mut alert = [0; 7];
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut alert).await.unwrap();
        assert_eq!(alert, ACCESS_DENIED, "expected: access denied");
        drop(client);
        timeout(Duration::from_secs(5), served).await.expect("the connection ends").unwrap();
        let _ = std::fs::remove_dir_all(directory);
    }

    /// The next question to the core.
    async fn question(core: &mut TcpStream) -> u64 {
        let question = async {
            loop {
                if let ToCore::Ask { id, .. } = read(core, MAX_TO_CORE).await.unwrap() {
                    return id;
                }
            }
        };
        timeout(Duration::from_secs(5), question).await.expect("a question to the core")
    }

    /// The core can take seconds to look up addresses.
    #[tokio::test]
    async fn a_decision_from_before_a_change_of_the_policy_is_asked_for_again() {
        let directory = std::env::temp_dir().join(format!("ampulex-proxy-again-{}", std::process::id()));
        let (shared, mut core) = with_a_silent_core(&directory).await;
        let (stream, _device) = pair().await;
        let peer = stream.peer_addr().unwrap();
        let slot = shared.take_slot(peer.ip()).unwrap();
        let (context, _stream) = Context::new(shared.clone(), stream, peer, slot);
        let decision = |action| Decision {
            action,
            addresses: Vec::new(),
            lists: None,
            was_refused: false,
            scheduled_policy: Some("kids".into()),
        };
        let asking = tokio::spawn({
            let context = context.clone();
            async move { context.ask("site.example", true, true).await }
        });
        let first = question(&mut core).await;
        shared.end_connections(vec!["kids".into()]);
        shared.link.answer(first, decision(Action::Pass));
        let second = question(&mut core).await;
        shared.link.answer(second, decision(Action::Block));
        let decided = asking.await.unwrap().map(|decision| decision.action);
        assert_eq!(decided, Some(Action::Block), "the decision of the policy from before counts");

        // The change from before does not end the connection, and the next one does.
        let silent = || context.held.clone().run(Box::pin(std::future::pending()));
        assert!(timeout(Duration::from_millis(100), silent()).await.is_err(), "ended by an earlier change");
        shared.end_connections(vec!["guests".into()]);
        assert!(timeout(Duration::from_millis(100), silent()).await.is_err(), "ended by another policy");
        shared.end_connections(vec!["kids".into()]);
        timeout(Duration::from_secs(5), silent()).await.expect("the connection ends");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn other_networks_are_left_to_the_router() {
        let on_link: Vec<Cidr> =
            ["192.168.1.0/24", "2001:db8:0:1::/64", "2001:db8:0:2::/64", "203.0.113.0/24"]
                .map(|network| network.parse().unwrap())
                .into();
        for (client, ip, expected) in [
            ("2001:db8:0:2::5", "2001:db8:0:1::10", true),
            ("192.168.1.5", "203.0.113.9", true),
            ("192.168.1.5", "::ffff:203.0.113.9", true),
            ("2001:db8:0:1::5", "2001:db8:0:1::10", false),
            ("192.168.1.5", "192.168.1.10", true),
            ("192.168.1.5", "10.0.0.1", true),
            ("192.168.1.5", "198.51.100.2", false),
            ("2001:db8:0:1::5", "2001:db8:9::1", false),
            // Unspecified leads to this machine, also written as IPv6.
            ("192.168.1.5", "0.0.0.0", true),
            ("2001:db8:0:1::5", "::ffff:0.0.0.0", true),
            ("2001:db8:0:1::5", "::", true),
            ("192.168.1.5", "224.0.0.1", true),
            ("2001:db8:0:1::5", "ff02::1", true),
            // Tailscale, and private addresses behind NAT64.
            ("192.168.1.5", "100.101.102.103", true),
            ("2001:db8:0:1::5", "64:ff9b::10.0.0.1", true),
            ("2001:db8:0:1::5", "64:ff9b::198.51.100.2", false),
            // This machine's own, which no network names.
            ("192.168.1.5", "192.0.2.77", true),
            ("192.168.1.5", "::ffff:192.0.2.77", true),
            ("2001:db8:0:1::5", "2001:db8:7::7", true),
        ] {
            let own: [IpAddr; 2] = ["192.0.2.77", "2001:db8:7::7"].map(|a| a.parse().unwrap());
            let ip_address = ip.parse().unwrap();
            let client_address = client.parse().unwrap();
            let found = is_for_the_router(client_address, ip_address, &on_link, &own);
            assert_eq!(found, expected, "client {client} to {ip}: left to the router | expected: {expected}");
        }
    }

    #[test]
    fn authorities() {
        assert_eq!(split_authority("Example.com.:8443", 443), Some(("example.com".into(), 8443)));
        assert_eq!(split_authority("example.com", 443), Some(("example.com".into(), 443)));
        assert_eq!(split_authority("[::1]:80", 443), Some(("::1".into(), 80)));
        assert_eq!(split_authority("", 443), None);
        assert_eq!(split_authority("a b", 443), None);
        assert_eq!(authority("::1", 443, 443), "[::1]");
        assert_eq!(authority("a.com", 8443, 443), "a.com:8443");
    }

    #[test]
    fn only_alerts_and_clean_closes_count_against_the_certificate() {
        use io::ErrorKind::{ConnectionReset, TimedOut, UnexpectedEof};
        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::UnknownCA);
        for (error, expected) in [
            (io::Error::new(io::ErrorKind::InvalidData, alert), true),
            (io::Error::new(UnexpectedEof, "tls handshake eof"), true),
            (io::Error::from(ConnectionReset), false),
            (io::Error::from(TimedOut), false),
        ] {
            assert_eq!(may_be_a_refusal(&error), expected, "{error:?}");
        }
    }

    /// Pings count as activity, so a connection with them would never be idle.
    #[tokio::test(start_paused = true)]
    async fn idle_http2_connections_get_no_pings() {
        use tokio::io::AsyncReadExt;
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let service = service_fn(|_| async { Ok::<_, Infallible>(Response::new(empty())) });
        tokio::spawn(http2_server().serve_connection(TokioIo::new(server), service));
        // The preface, empty settings and the acknowledgement of the server's.
        client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
        client.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        client.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
        let mut received = [0; 1024];
        let an_hour = Duration::from_secs(3600);
        // The server's settings and their acknowledgement.
        while let Ok(count) = timeout(Duration::from_secs(1), client.read(&mut received)).await {
            assert_ne!(count.unwrap(), 0, "the server closed the connection");
        }
        let later = timeout(an_hour, client.read(&mut received)).await;
        assert!(later.is_err(), "the server sent {later:?} on an idle connection | expected: nothing");
    }

    /// Both ends of a connection.
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn the_side_that_speaks_first_decides_how_port_80_is_served() {
        for (from_client, from_server, expected) in [
            (&b"GET / HTTP/1.1\r\n"[..], &b""[..], true),
            (b"SSH-2.0-x\r\n", b"", false),
            (b"", b"220 ready\r\n", false),
        ] {
            let ((client, mut device), (origin, mut server)) = (pair().await, pair().await);
            device.write_all(from_client).await.unwrap();
            server.write_all(from_server).await.unwrap();
            let found = sends_a_request_first(&client, &origin).await;
            assert_eq!(found, expected, "client sent {from_client:?}, server sent {from_server:?}");
        }
    }

    #[tokio::test]
    async fn a_request_that_is_waiting_wins_over_a_server_that_is_too() {
        let ((client, mut device), (origin, mut server)) = (pair().await, pair().await);
        device.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        server.write_all(b"220 ready\r\n").await.unwrap();
        client.readable().await.unwrap();
        origin.readable().await.unwrap();
        // Peeking consumes nothing, and a random choice would not always be the client.
        for attempt in 1..=64 {
            let found = sends_a_request_first(&client, &origin).await;
            assert!(found, "attempt {attempt}: the server won | expected: the client's request");
        }
    }
}
