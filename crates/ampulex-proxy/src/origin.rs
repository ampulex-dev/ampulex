//! Connections to origin servers.

use crate::{exchange::empty, state::Shared};
use ampulex_platform::memory;
use ampulex_protocol::config::DownloadBuffer;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::{
    Method, Request, Response,
    body::{Body as _, Incoming},
    client::conn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{SignatureScheme, client::ResolvesClientCert, pki_types::ServerName, sign::CertifiedKey};
use std::{
    cell::Cell,
    error::Error as _,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Browsers accept this much; some news sites send more than 16 KB.
pub const MAX_HEADERS: u32 = 256 << 10;
/// Fields of an HTTP/1 response. The default of 100 is too few for some sites.
const MAX_HEADER_COUNT: usize = 512;
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(250);

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// Connects to one of the addresses.
pub async fn connect(addresses: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let stream = first_success(addresses, |ip| TcpStream::connect(SocketAddr::new(ip, port))).await?;
    let _ = stream.set_nodelay(true);
    ampulex_platform::activity::keep_alive(&stream);
    Ok(stream)
}

/// Tries the addresses in order, starting the next one early when one is slow.
async fn first_success<S, F>(addresses: &[IpAddr], attempt: impl Fn(IpAddr) -> F) -> io::Result<S>
where
    S: Send + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
{
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "the name has no usable address");
    let Some((first, remaining)) = addresses.split_first() else { return Err(last_error) };
    // Almost always the only attempt, so it does without a task of its own.
    let mut first = std::pin::pin!(attempt(*first));
    let mut is_first_active = true;
    let mut others = tokio::task::JoinSet::new();
    let mut remaining = remaining.iter();
    let race = async {
        loop {
            let more = remaining.len() > 0;
            tokio::select! {
                result = &mut first, if is_first_active => match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => (is_first_active, last_error) = (false, error),
                },
                Some(joined) = others.join_next(), if !others.is_empty() => match joined {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(error)) => last_error = error,
                    Err(error) => last_error = io::Error::other(error),
                },
                () = tokio::time::sleep(NEXT_ADDRESS_AFTER), if more => {}
            }
            if let Some(address) = remaining.next() {
                others.spawn(attempt(*address));
            } else if others.is_empty() && !is_first_active {
                return Err(last_error);
            }
        }
    };
    timeout(CONNECT_TIMEOUT, race).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

tokio::task_local! {
    /// Set while a handshake with an origin runs, for [`CertificateRequest`].
    static CERTIFICATE_ASKED: Cell<bool>;
}

/// Notices that an origin asks for a certificate, which only the client has.
///
/// All connections share one, because `rustls` resumes a session only for the
/// resolver that began it.
#[derive(Debug)]
pub struct CertificateRequest;

impl ResolvesClientCert for CertificateRequest {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        // `rustls` calls this while the handshake future is polled.
        let _ = CERTIFICATE_ASKED.try_with(|asked| asked.set(true));
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// TLS to the origin with full verification. `alpn` is what the client offered.
/// Returns how the handshake went and whether the origin asked for a client
/// certificate. One that requires it may fail the handshake without it.
pub async fn connect_tls(
    shared: &Shared,
    addresses: &[IpAddr],
    port: u16,
    name: &str,
    alpn: &[Vec<u8>],
) -> io::Result<(io::Result<TlsStream<TcpStream>>, bool)> {
    let stream = connect(addresses, port).await?;
    let mut config = shared.origin_tls.as_ref().clone();
    config.alpn_protocols = alpn.to_vec();
    let name = ServerName::try_from(name.to_owned()).map_err(io::Error::other)?;
    let connecting = TlsConnector::from(Arc::new(config)).connect(name.clone(), stream);
    let handshake = CERTIFICATE_ASKED.scope(Cell::new(false), async {
        let stream = connecting.await;
        (stream, CERTIFICATE_ASKED.with(Cell::get))
    });
    let (stream, asked) = timeout(CONNECT_TIMEOUT, handshake).await?;
    if asked {
        // A resumed session is not asked again, so the next connection would
        // not notice.
        shared.origin_sessions.forget(&name);
    }
    Ok((stream, asked))
}

/// Origins that close without saying so in TLS. `hyper` still notices a body
/// that ends before its length or its last chunk.
struct LenientEnd<S>(S);

impl<S: AsyncRead + Unpin> AsyncRead for LenientEnd<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.0).poll_read(context, buffer) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

ampulex_platform::forward_writes!(LenientEnd, 0);

enum Sender {
    Http1(conn::http1::SendRequest<Body>),
    Http2(conn::http2::SendRequest<Body>),
}

/// How to reach the origin again when it closed an idle connection.
pub struct Target {
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub name: String,
    /// Protocols for TLS; `None` is plain HTTP.
    pub alpn: Option<Vec<Vec<u8>>>,
}

/// The origin side of one client connection.
pub struct Origin {
    target: Target,
    connection: Mutex<Connection>,
}

#[derive(Default)]
struct Connection {
    sender: Option<Sender>,
    /// Tells apart the connections that followed each other.
    number: u32,
}

/// The same request again. Only one without a body can be copied.
fn copy_without_body(request: &Request<Body>) -> Request<Body> {
    let mut copy = Request::new(empty());
    *copy.method_mut() = request.method().clone();
    *copy.uri_mut() = request.uri().clone();
    *copy.version_mut() = request.version();
    *copy.headers_mut() = request.headers().clone();
    *copy.extensions_mut() = request.extensions().clone();
    copy
}

/// Whether an HTTP/2 origin said that it did not process a request.
fn was_refused(error: &hyper::Error) -> bool {
    match error.source().and_then(|cause| cause.downcast_ref::<h2::Error>()) {
        // A GOAWAY error reaches only the requests above the last one that the
        // origin took.
        Some(cause) => {
            cause.is_remote() && (cause.is_go_away() || cause.reason() == Some(h2::Reason::REFUSED_STREAM))
        }
        // The connection shut down before the request had a stream.
        None => error.is_canceled(),
    }
}

/// Whether an HTTP/1 connection closed without any response.
fn closed_without_response(error: &hyper::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    let cause = error.source().and_then(|cause| cause.downcast_ref::<io::Error>());
    error.is_incomplete_message()
        || error.is_canceled()
        || error.is_closed()
        || cause.is_some_and(|c| matches!(c.kind(), BrokenPipe | ConnectionAborted | ConnectionReset))
}

/// What an HTTP/2 origin may send ahead of the client, so also what a slow
/// client can make the proxy hold for one connection. The connection has twice
/// the window of a stream, so that one stalled stream leaves room for others.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Window {
    stream: u32,
}

impl Window {
    const LARGE: Self = Self { stream: 1 << 20 };
    const SMALL: Self = Self { stream: 256 << 10 };
    /// With less free memory than this, `auto` chooses the small one.
    const ENOUGH_MEMORY: u64 = 256 << 20;

    /// `free` is asked only when it matters; 0 means that the system does not say.
    fn choose(buffer: DownloadBuffer, free: impl FnOnce() -> u64) -> Self {
        match buffer {
            DownloadBuffer::Small => Self::SMALL,
            DownloadBuffer::Large => Self::LARGE,
            DownloadBuffer::Auto => match free() {
                1..Self::ENOUGH_MEMORY => Self::SMALL,
                _ => Self::LARGE,
            },
        }
    }

    /// For a new connection to an origin; `None` if it speaks HTTP/1.
    fn of(shared: &Shared, stream: &TlsStream<TcpStream>) -> Option<Self> {
        let is_http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        is_http2.then(|| Self::choose(shared.settings.load().download_buffer, memory::available))
    }
}

/// Speaks HTTP/2 if there is a window for it.
async fn start(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    window: Option<Window>,
) -> hyper::Result<Sender> {
    let stream = TokioIo::new(LenientEnd(stream));
    if let Some(window) = window {
        let (sender, connection) = conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(window.stream)
            .initial_connection_window_size(2 * window.stream)
            .max_header_list_size(MAX_HEADERS)
            .handshake(stream)
            .await?;
        tokio::spawn(connection);
        return Ok(Sender::Http2(sender));
    }
    // Browsers put up with sloppy responses, so the proxy has to as well.
    let (sender, connection) = conn::http1::Builder::new()
        .preserve_header_case(true)
        .allow_spaces_after_header_name_in_responses(true)
        .allow_obsolete_multiline_headers_in_responses(true)
        .ignore_invalid_headers_in_responses(true)
        .max_headers(MAX_HEADER_COUNT)
        .max_buf_size(128 << 10)
        .handshake(stream)
        .await?;
    tokio::spawn(connection.with_upgrades());
    Ok(Sender::Http1(sender))
}

impl Origin {
    pub fn new(target: Target) -> Self {
        Self { target, connection: Mutex::default() }
    }

    /// Uses a connection that is already verified.
    pub async fn with_stream(
        shared: &Shared,
        target: Target,
        stream: TlsStream<TcpStream>,
    ) -> hyper::Result<Self> {
        let window = Window::of(shared, &stream);
        let connection = Connection { sender: Some(start(stream, window).await?), number: 0 };
        Ok(Self { target, connection: Mutex::new(connection) })
    }

    async fn reconnect(&self, shared: &Shared) -> Result<Sender, BoxError> {
        let Target { addresses, port, name, alpn } = &self.target;
        Ok(match alpn {
            None => start(connect(addresses, *port).await?, None).await?,
            Some(alpn) => {
                // The client's connection is inspected already, so it goes on
                // even if the origin asks for a certificate now.
                let stream = connect_tls(shared, addresses, *port, name, alpn).await?.0?;
                let window = Window::of(shared, &stream);
                start(stream, window).await?
            }
        })
    }

    pub async fn send(
        &self,
        shared: &Shared,
        mut request: Request<Body>,
    ) -> Result<Response<Incoming>, BoxError> {
        // The connection that did not answer, after one attempt.
        let mut failed = None;
        loop {
            let mut connection = self.connection.lock().await;
            // Another request may have replaced the failed one already.
            let usable = failed != Some(connection.number)
                && match connection.sender.as_mut() {
                    Some(Sender::Http1(sender)) => sender.ready().await.is_ok(),
                    Some(Sender::Http2(sender)) => sender.ready().await.is_ok(),
                    None => false,
                };
            if !usable {
                // Boxed, because every request would have room for a handshake otherwise.
                connection.sender = Some(Box::pin(self.reconnect(shared)).await?);
                connection.number += 1;
            }
            let number = connection.number;
            let may_copy = failed.is_none() && request.body().is_end_stream();
            // Whether the origin may get the copy depends on how it failed.
            let (result, copy, is_repeatable): (_, _, fn(&hyper::Error) -> bool) =
                match connection.sender.as_mut() {
                    Some(Sender::Http2(sender)) => {
                        let mut sender = sender.clone();
                        // Streams are independent, so other requests need not wait.
                        drop(connection);
                        let copy = may_copy.then(|| copy_without_body(&request));
                        (sender.try_send_request(request).await, copy, was_refused)
                    }
                    Some(Sender::Http1(sender)) => {
                        // An origin may close an idle connection just as the
                        // next request leaves. These methods change nothing.
                        let is_safe = usable && matches!(*request.method(), Method::GET | Method::HEAD);
                        let copy = (may_copy && is_safe).then(|| copy_without_body(&request));
                        (sender.try_send_request(request).await, copy, closed_without_response)
                    }
                    None => return Err("no connection to the origin".into()),
                };
            let mut error = match result {
                Ok(response) => return Ok(response),
                Err(error) => error,
            };
            // `hyper` returns a request that it did not send at all.
            let again = error.take_message().or_else(|| copy.filter(|_| is_repeatable(error.error())));
            match again {
                Some(again) if failed.is_none() => (request, failed) = (again, Some(number)),
                _ => return Err(error.into_error().into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::time::Instant;

    #[test]
    fn the_window_follows_the_setting_and_the_free_memory() {
        use DownloadBuffer::{Auto, Large, Small};
        const MIB: u64 = 1 << 20;
        for (buffer, free, expected) in [
            (Auto, 1, Window::SMALL),
            (Auto, 256 * MIB - 1, Window::SMALL),
            (Auto, 256 * MIB, Window::LARGE),
            // The system does not say.
            (Auto, 0, Window::LARGE),
            (Small, 1024 * MIB, Window::SMALL),
            (Large, MIB, Window::LARGE),
        ] {
            assert_eq!(Window::choose(buffer, || free), expected, "{buffer:?} with {free} bytes free");
        }
    }

    #[derive(Clone, Copy)]
    enum Behavior {
        Silent,
        Refuses,
        AnswersAfter(Duration),
    }
    use Behavior::*;

    /// Runs attempts on hosts that behave as told. Returns the number of the
    /// host that answered, or the error, then when each attempt started and
    /// when everything was over, in milliseconds.
    async fn race_of(hosts: &[Behavior]) -> (Result<usize, String>, Vec<u128>, u128) {
        let addresses: Vec<IpAddr> = (0..hosts.len()).map(|n| [192, 0, 2, n as u8].into()).collect();
        let (begin, started) = (Instant::now(), StdMutex::new(Vec::new()));
        let result = first_success(&addresses, |ip| {
            let number = addresses.iter().position(|a| *a == ip).unwrap();
            started.lock().unwrap().push(begin.elapsed().as_millis());
            let behavior = hosts[number];
            async move {
                match behavior {
                    Silent => std::future::pending().await,
                    Refuses => Err(io::Error::other(format!("{number} refused"))),
                    AnswersAfter(delay) => {
                        tokio::time::sleep(delay).await;
                        Ok(number)
                    }
                }
            }
        });
        let result = result.await.map_err(|error| error.to_string());
        (result, started.into_inner().unwrap(), begin.elapsed().as_millis())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_delays_the_next_by_a_quarter_second() {
        let now = AnswersAfter(Duration::ZERO);
        let (result, started, _) = race_of(&[Silent, Silent, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 250, 500]));
        // The first attempt goes on while others run.
        let slow = AnswersAfter(Duration::from_millis(400));
        let (result, started, end) = race_of(&[slow, Silent]).await;
        assert_eq!((result, started, end), (Ok(0), vec![0, 250], 400));
        // Fast enough, so nothing else is tried.
        let (result, started, _) = race_of(&[AnswersAfter(Duration::from_millis(200)), now]).await;
        assert_eq!((result, started), (Ok(0), vec![0]));
    }

    #[test]
    fn a_copy_of_a_request_has_everything_but_the_body() {
        let request = Request::builder()
            .method("DELETE")
            .uri("https://a.example/x?y")
            .version(hyper::Version::HTTP_2)
            .header("cookie", "1")
            .extension(7u8)
            .body(empty())
            .unwrap();
        let copy = copy_without_body(&request);
        assert_eq!(
            (copy.method(), copy.uri(), copy.version(), copy.headers()),
            (request.method(), request.uri(), request.version(), request.headers())
        );
        assert_eq!(copy.extensions().get::<u8>(), Some(&7));
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_refuses_starts_the_next_at_once() {
        let now = AnswersAfter(Duration::ZERO);
        let (result, started, _) = race_of(&[Refuses, Refuses, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 0, 0]));
        // Also while an earlier one is still silent.
        let (result, started, _) = race_of(&[Silent, Refuses, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 250, 250]));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_attempts_end_with_the_last_error_or_after_ten_seconds() {
        let (result, _, end) = race_of(&[Refuses, Refuses]).await;
        assert_eq!((result, end), (Err("1 refused".into()), 0));
        let (result, _, end) = race_of(&[Refuses]).await;
        assert_eq!((result, end), (Err("0 refused".into()), 0));
        let (result, ..) = race_of(&[]).await;
        assert_eq!(result, Err("the name has no usable address".into()));
        for hosts in [&[Silent][..], &[Silent, Refuses], &[Refuses, Silent]] {
            let (result, _, end) = race_of(hosts).await;
            assert!(result.is_err(), "{result:?} | expected: a timeout");
            assert_eq!(end, CONNECT_TIMEOUT.as_millis());
        }
    }
}
