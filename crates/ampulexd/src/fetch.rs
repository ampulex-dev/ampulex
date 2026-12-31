//! A small HTTPS client for list downloads. It resolves names through the
//! daemon itself, so updates work even when this machine uses Ampulex for DNS.

use crate::store::{Limits, Stored, store};
use ampulex_protocol::net::without_login;
use base64::{Engine, prelude::BASE64_STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response, StatusCode, Uri,
    body::{Body, Incoming},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use std::{
    fmt::Display,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 5;
/// Longest silence during a transfer.
const STALL: Duration = Duration::from_secs(30);
/// Longest transfer. Lists are downloaded one after the other, so a server that
/// sends a byte now and then would hold up all others.
const LONGEST: Duration = Duration::from_secs(3600);
/// Bytes read at once, and the longest head of a response. By default this
/// grows to 400 KiB on a fast connection, for each part that waits to be stored.
const READ_BUFFER: usize = 64 << 10;

/// Validators from the previous download.
#[derive(Clone, Debug, Default)]
pub struct Validators {
    pub etag: Option<String>,
    pub modified: Option<String>,
}

#[derive(Debug)]
pub enum Fetched {
    NotModified,
    Saved(Validators, Stored),
}

/// Resolves a host name for a download.
pub trait Lookup: Sync {
    fn addresses(&self, host: &str) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// Parts of a body as they arrive, or why it ended early.
struct Parts {
    queue: mpsc::Receiver<Result<Bytes, String>>,
    part: Bytes,
}

impl Read for Parts {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.part.is_empty() {
            match self.queue.blocking_recv() {
                Some(part) => self.part = part.map_err(io::Error::other)?,
                None => return Ok(0),
            }
        }
        let length = buffer.len().min(self.part.len());
        buffer[..length].copy_from_slice(&self.part.split_to(length));
        Ok(length)
    }
}

/// By default the system collects several megabytes of a fast download that is
/// stored slowly, in memory that it cannot take back. This much is enough for
/// 300 KB/s from the other side of the world.
fn limit_backlog(stream: &TcpStream) {
    // Without the limit the download works too.
    let _ = socket2::SockRef::from(stream).set_recv_buffer_size(READ_BUFFER);
}

fn header(response: &Response<Incoming>, name: &str) -> Option<String> {
    response.headers().get(name)?.to_str().ok().map(str::to_owned)
}

/// Downloads `url` and stores the list at `path`, following redirects.
pub async fn fetch(
    lookup: &impl Lookup,
    tls: &TlsConnector,
    url: &str,
    validators: &Validators,
    limits: Limits,
    path: &Path,
) -> Result<Fetched, String> {
    let mut uri: Uri = url.parse().map_err(|_| format!("invalid URL: {:?}", without_login(url)))?;
    let original = uri.clone();
    // Without them, there is nothing that could be unchanged.
    let is_conditional = validators.etag.is_some() || validators.modified.is_some();
    for _ in 0..=MAX_REDIRECTS {
        let login = authorization(&original, &uri);
        let response = timeout(STALL, request(lookup, tls, &uri, login, validators))
            .await
            .map_err(|_| format!("{} did not answer in time", uri.host().unwrap_or_default()))??;
        match response.status() {
            StatusCode::OK => return save(response, limits, path).await,
            StatusCode::NOT_MODIFIED if is_conditional => return Ok(Fetched::NotModified),
            StatusCode::NOT_MODIFIED => return Err("HTTP status 304 to a request for the whole list".into()),
            status if status.is_redirection() => {
                let location = header(&response, "location").ok_or("redirect without a location")?;
                uri = redirect(&uri, &location)?;
            }
            status => return Err(format!("HTTP status {status}")),
        }
    }
    Err("too many redirects".into())
}

/// `%40` and the like as the bytes that they stand for.
fn percent_decoded(text: &str) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        let digit = |at: usize| after.get(at).and_then(|d| char::from(*d).to_digit(16));
        match (byte, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                rest = &after[2..];
            }
            _ => {
                decoded.push(byte);
                rest = after;
            }
        }
    }
    decoded
}

/// The `Authorization` header for a request `to` an address, from the user and
/// password of the `original` one. They are for its server only.
fn authorization(original_uri: &Uri, to_uri: &Uri) -> Option<String> {
    let (original, to) = (original_uri.authority()?, to_uri.authority()?);
    let (login, _) = original.as_str().rsplit_once('@')?;
    // The usual port of a scheme is the same server with and without its number.
    // So is the one of HTTPS after a redirect from that of HTTP.
    let port = |of: &Uri| {
        let usual = if of.scheme_str() == Some("https") { 443 } else { 80 };
        of.port_u16().filter(|port| *port != usual)
    };
    let is_same_server =
        original.host().eq_ignore_ascii_case(to.host()) && port(original_uri) == port(to_uri);
    if !is_same_server {
        return None;
    }
    let mut login = percent_decoded(login);
    if !login.contains(&b':') {
        login.push(b':');
    }
    Some(format!("Basic {}", BASE64_STANDARD.encode(login)))
}

/// A path without its `.` and `..` parts.
fn without_dots(path: &str) -> String {
    let mut kept = Vec::new();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part != "." && part != ".." {
            kept.push(part);
            continue;
        }
        // The first one is the empty part before the leading slash.
        if part == ".." && kept.len() > 1 {
            kept.pop();
        }
        if parts.peek().is_none() {
            kept.push("");
        }
    }
    kept.join("/")
}

fn redirect(from: &Uri, location: &str) -> Result<Uri, String> {
    let invalid = || format!("invalid redirect: {:?}", without_login(location));
    let (scheme, authority) = (from.scheme_str().unwrap_or("https"), from.authority().ok_or_else(invalid)?);
    let reference = location.split('#').next().unwrap_or_default();
    let has_scheme = reference.split_once(':').is_some_and(|(start, _)| !start.contains(['/', '?']));
    let target: Uri = if has_scheme {
        reference.parse()
    } else if let Some(rest) = reference.strip_prefix("//") {
        format!("{scheme}://{rest}").parse()
    } else {
        let (path, query) = reference.split_at(reference.find('?').unwrap_or(reference.len()));
        let path = match path {
            "" => from.path().to_owned(),
            _ if path.starts_with('/') => path.to_owned(),
            _ => {
                let directory = from.path().rsplit_once('/').map_or("", |(directory, _)| directory);
                without_dots(&format!("{directory}/{path}"))
            }
        };
        format!("{scheme}://{authority}{path}{query}").parse()
    }
    .map_err(|_| invalid())?;
    // Losing encryption on the way would let anyone on the path edit the list.
    if scheme == "https" && target.scheme_str() != Some("https") {
        return Err(format!("{} | expected: another https URL", invalid()));
    }
    Ok(target)
}

async fn request(
    lookup: &impl Lookup,
    tls: &TlsConnector,
    uri: &Uri,
    login: Option<String>,
    validators: &Validators,
) -> Result<Response<Incoming>, String> {
    let secure = uri.scheme_str() == Some("https");
    let authority = uri.authority().ok_or_else(|| format!("invalid URL: {uri} has no host"))?;
    let host = authority.host().trim_matches(['[', ']']);
    let port = authority.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let addresses: Vec<SocketAddr> =
        lookup.addresses(host).await.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    if addresses.is_empty() {
        return Err(format!("cannot resolve {host}"));
    }
    let stream = ampulex_dns::transport::connect_any(&addresses).await.map_err(|e| e.to_string())?;
    limit_backlog(&stream);
    // Written out, the path of `https://host?a=1` gets its `/`, which `as_str` leaves out.
    let mut request = Request::get(uri.path_and_query().map_or_else(|| "/".into(), ToString::to_string))
        .header("host", authority.as_str().rsplit_once('@').map_or(authority.as_str(), |(_, host)| host))
        .header("user-agent", concat!("ampulex/", env!("CARGO_PKG_VERSION")))
        .header("accept-encoding", "gzip");
    if let Some(login) = login {
        request = request.header("authorization", login);
    }
    if let Some(etag) = &validators.etag {
        request = request.header("if-none-match", etag);
    }
    if let Some(modified) = &validators.modified {
        request = request.header("if-modified-since", modified);
    }
    let request = request.body(Empty::<Bytes>::new()).map_err(|e| e.to_string())?;
    if secure {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let stream = tls.connect(name, stream).await.map_err(|e| format!("TLS with {host}: {e}"))?;
        send(stream, request).await
    } else {
        send(stream, request).await
    }
}

async fn send(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    request: Request<Empty<Bytes>>,
) -> Result<Response<Incoming>, String> {
    let handshake = http1::Builder::new().max_buf_size(READ_BUFFER).handshake(TokioIo::new(stream)).await;
    let (mut sender, connection) = handshake.map_err(|e| format!("HTTP: {e}"))?;
    // Ends by itself once the response body is read or dropped.
    tokio::spawn(connection);
    sender.send_request(request).await.map_err(|e| format!("HTTP: {e}"))
}

/// The next part of a body, or why there is none; `None` at its end. An
/// interrupted transfer is an error, never a short list.
async fn next_part<B>(body: &mut B, end: Instant) -> Option<Result<Bytes, String>>
where
    B: Body<Data = Bytes, Error: Display> + Unpin,
{
    loop {
        let until = end.min(Instant::now() + STALL);
        return Some(match timeout_at(until, body.frame()).await {
            Err(_) if until == end => Err(format!("the download took longer than {} s", LONGEST.as_secs())),
            Err(_) => Err("the download stalled".to_owned()),
            Ok(None) => return None,
            Ok(Some(Err(error))) => Err(format!("the download was interrupted: {error}")),
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => Ok(data),
                Err(_trailers) => continue,
            },
        });
    }
}

async fn save(response: Response<Incoming>, limits: Limits, path: &Path) -> Result<Fetched, String> {
    let validators =
        Validators { etag: header(&response, "etag"), modified: header(&response, "last-modified") };
    if let Some(declared) = header(&response, "content-length").and_then(|l| l.parse::<u64>().ok()) {
        limits.check_size(declared)?;
    }
    let gzip = header(&response, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip"));
    // Decompressing and checking a list could delay DNS answers here.
    let (parts, queue) = mpsc::channel(1);
    let path = path.to_owned();
    let storing =
        tokio::task::spawn_blocking(move || store(Parts { queue, part: Bytes::new() }, gzip, limits, &path));
    let mut body = response.into_body();
    let end = Instant::now() + LONGEST;
    while let Some(part) = next_part(&mut body, end).await {
        let is_last = part.is_err();
        // Without a receiver, storing has failed already.
        if parts.send(part).await.is_err() || is_last {
            break;
        }
    }
    drop(parts);
    let stored = storing.await.map_err(|e| format!("the update failed: {e}"))??;
    Ok(Fetched::Saved(validators, stored))
}

pub fn tls_connector() -> TlsConnector {
    let roots = Arc::new(ampulex_dns::Resources::public_roots());
    TlsConnector::from(Arc::new(ampulex_dns::transport::client_tls(roots, &[b"http/1.1"])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Frame;
    use std::{
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct LoopbackLookup;
    impl Lookup for LoopbackLookup {
        async fn addresses(&self, _: &str) -> Vec<IpAddr> {
            vec![IpAddr::from([127, 0, 0, 1])]
        }
    }

    /// Answers only with the login of `ana` for a path under `/private`, and only
    /// if `Host` has no user.
    const LOGIN: &str = "authorization: Basic YW5hOnBAc3M=\r\n";

    /// Serves canned responses by path; returns the port.
    async fn server(responses: &'static [(&'static str, &'static str)]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let length = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..length]).into_owned();
                let path = request.split(' ').nth(1).unwrap();
                let mut response = responses.iter().find(|(p, _)| *p == path).unwrap().1;
                let has_clean_host = !request.lines().any(|l| l.starts_with("host: ") && l.contains('@'));
                if path.starts_with("/private") && !(request.contains(LOGIN) && has_clean_host) {
                    response = "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n";
                }
                if request.contains("if-none-match: \"v1\"") {
                    response = "HTTP/1.1 304 Not Modified\r\n\r\n";
                }
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        port
    }

    async fn get(
        port: u16,
        path: &str,
        validators: Validators,
        text: u64,
    ) -> (Result<Fetched, String>, String) {
        let file =
            std::env::temp_dir().join(format!("ampulex-fetch-{port}{}.gz", path.replace(['/', '?'], "-")));
        let url = format!("http://list.example:{port}{path}");
        let limits = Limits { text, file: u64::MAX };
        let result = fetch(&LoopbackLookup, &tls_connector(), &url, &validators, limits, &file).await;
        let mut content = String::new();
        let _ = crate::store::open(&file).and_then(|mut list| list.read_to_string(&mut content));
        let _ = std::fs::remove_file(file);
        (result, content)
    }

    #[tokio::test]
    async fn a_url_without_a_path_may_have_a_query() {
        let list = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n||ads.x^\n";
        let port = server(Box::leak(Box::new([("/?format=hosts", list), ("/", list)]))).await;
        for path in ["?format=hosts", "/?format=hosts", ""] {
            let (result, content) = get(port, path, Validators::default(), 100).await;
            assert!(result.is_ok(), "{path:?}: {result:?} | expected: a download");
            assert_eq!(content, "||ads.x^\n", "{path:?}");
        }
    }

    #[tokio::test]
    async fn downloads_redirects_and_conditional_requests() {
        let port = server(&[
            ("/old", "HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n"),
            ("/new", "HTTP/1.1 200 OK\r\netag: \"v1\"\r\ncontent-length: 9\r\n\r\n||ads.x^\n"),
        ])
        .await;
        let (result, content) = get(port, "/old", Validators::default(), 100).await;
        let Ok(Fetched::Saved(validators, _)) = result else { panic!("{result:?}") };
        assert_eq!((content.as_str(), validators.etag.as_deref()), ("||ads.x^\n", Some("\"v1\"")));
        assert!(matches!(get(port, "/new", validators, 100).await.0, Ok(Fetched::NotModified)));
    }

    /// Linux doubles the size for its own data.
    #[tokio::test]
    async fn little_of_a_download_waits_in_the_system() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        limit_backlog(&stream);
        let size = socket2::SockRef::from(&stream).recv_buffer_size().unwrap();
        assert!((READ_BUFFER..=2 * READ_BUFFER).contains(&size), "a receive buffer of {size} bytes");
    }

    /// A server that sends one byte after each pause.
    struct TricklingBody {
        pause: Duration,
        next: Pin<Box<tokio::time::Sleep>>,
    }

    impl Body for TricklingBody {
        type Data = Bytes;
        type Error = String;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, String>>> {
            ready!(self.next.as_mut().poll(context));
            let next = Instant::now() + self.pause;
            self.next.as_mut().reset(next);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"!")))))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_download_that_goes_on_forever_is_given_up() {
        for (pause, expected, seconds) in
            [(29, "the download took longer than 3600 s", 3600), (31, "the download stalled", 30)]
        {
            let pause = Duration::from_secs(pause);
            let mut body = TricklingBody { pause, next: Box::pin(tokio::time::sleep(pause)) };
            let started = Instant::now();
            let error = loop {
                match next_part(&mut body, started + LONGEST).await.expect("no end") {
                    Ok(part) => assert_eq!(part, "!"),
                    Err(error) => break error,
                }
            };
            assert_eq!((error.as_str(), started.elapsed().as_secs()), (expected, seconds), "pause {pause:?}");
        }
    }

    #[tokio::test]
    async fn bad_transfers_are_errors() {
        let port = server(&[
            ("/cut", "HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n||ads.x^\n"),
            ("/big", "HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n"),
            ("/grows", "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n0123456789012345678901234567890"),
            ("/gone", "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"),
            // Nothing was sent that could be unchanged.
            ("/unchanged", "HTTP/1.1 304 Not Modified\r\n\r\n"),
            ("/loop", "HTTP/1.1 302 Found\r\nlocation: /loop\r\ncontent-length: 0\r\n\r\n"),
        ])
        .await;
        for (path, limit, expected) in [
            ("/cut", 1000, "interrupted"),
            ("/big", 20, "500 bytes"),
            ("/grows", 20, "larger"),
            ("/gone", 20, "404"),
            ("/unchanged", 20, "304"),
            ("/loop", 20, "too many redirects"),
        ] {
            let result = get(port, path, Validators::default(), limit).await.0;
            let error = result.expect_err(&format!("{path} | expected: an error with {expected:?}"));
            assert!(error.contains(expected), "{path}: {error}");
        }
    }

    #[tokio::test]
    async fn a_login_in_the_address_is_sent_as_basic_authentication() {
        let port = server(&[
            ("/private/old", "HTTP/1.1 302 Found\r\nlocation: new\r\ncontent-length: 0\r\n\r\n"),
            ("/private/new", "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n||ads.x^\n"),
        ])
        .await;
        let file = std::env::temp_dir().join(format!("ampulex-fetch-{port}-login.gz"));
        let url = format!("http://ana:p%40ss@list.example:{port}/private/old");
        let limits = Limits { text: 100, file: u64::MAX };
        let none = Validators::default();
        let result = fetch(&LoopbackLookup, &tls_connector(), &url, &none, limits, &file).await;
        let _ = std::fs::remove_file(file);
        assert!(matches!(result, Ok(Fetched::Saved(..))), "{result:?}");
    }

    #[test]
    fn a_login_goes_to_its_own_server_only() {
        let original: Uri = "https://ana:secret@a.example/list".parse().unwrap();
        for (to, is_sent) in [
            ("https://a.example/other", true),
            ("https://A.Example/other", true),
            ("https://b.example/list", false),
            ("https://a.example.b.example/list", false),
            ("https://a.example:8443/list", false),
            ("https://a.example:443/new", true),
            ("https://a.example:80/new", false),
        ] {
            let sent = authorization(&original, &to.parse().unwrap());
            assert_eq!(sent.is_some(), is_sent, "login to {to}: {sent:?}");
        }
        // From plain HTTP on to HTTPS.
        let plain: Uri = "http://ana:secret@a.example:80/list".parse().unwrap();
        assert!(authorization(&plain, &"https://a.example/list".parse().unwrap()).is_some());
        let without: Uri = "https://a.example/list".parse().unwrap();
        assert_eq!(authorization(&without, &without), None);
    }

    #[test]
    fn errors_name_no_password() {
        let from: Uri = "https://a.example/x".parse().unwrap();
        for location in
            ["http://ana:secret@a.example/y", "https://ana:sec ret@a.example/y", "//ana:sec ret@a.example/y"]
        {
            let error = redirect(&from, location).unwrap_err();
            assert!(!error.contains("sec") && error.contains("a.example/y"), "{error}");
        }
    }

    #[test]
    fn relative_redirects_start_at_the_current_path() {
        let from: Uri = "https://a.example/lists/dns/x.txt?v=1".parse().unwrap();
        for (location, expected) in [
            ("y.txt", "https://a.example/lists/dns/y.txt"),
            ("./y.txt?v=2", "https://a.example/lists/dns/y.txt?v=2"),
            ("../y.txt", "https://a.example/lists/y.txt"),
            ("../../../y.txt", "https://a.example/y.txt"),
            ("..", "https://a.example/lists/"),
            ("?v=2", "https://a.example/lists/dns/x.txt?v=2"),
            ("/y.txt#top", "https://a.example/y.txt"),
            ("y.txt?from=http://b.example/", "https://a.example/lists/dns/y.txt?from=http://b.example/"),
        ] {
            assert_eq!(redirect(&from, location).unwrap().to_string(), expected, "{location}");
        }
    }

    #[test]
    fn redirects_never_drop_encryption() {
        let from: Uri = "https://a.example/x".parse().unwrap();
        assert_eq!(redirect(&from, "/y").unwrap().to_string(), "https://a.example/y");
        assert_eq!(redirect(&from, "//b.example/z").unwrap().to_string(), "https://b.example/z");
        assert!(redirect(&from, "http://a.example/y").is_err());
        assert!(redirect(&from, "file:///etc/passwd").is_err());
    }
}
