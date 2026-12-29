//! DNS over HTTPS (RFC 8484): `/dns-query` and nothing else. There are no
//! cookies and no CORS headers, so a web page cannot read an answer.

use crate::{
    resolver::{Resolver, Step},
    server::{TCP_IDLE, TCP_PIPELINE},
    wire::{self, HEADER, MAX_MESSAGE},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Incoming},
    header::{self, HeaderValue},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::VecDeque,
    convert::Infallible,
    io,
    net::IpAddr,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

const PATH: &str = "/dns-query";
const MEDIA_TYPE: &str = "application/dns-message";
/// Room for the request line or header fields, and so for the query of a `GET`.
const MAX_HEADERS: usize = 16 << 10;
/// Bytes of request bodies that one connection may have in memory, whatever
/// number of streams brings them.
const MAX_BUFFERED: usize = 2 * MAX_MESSAGE;
/// Bytes of answers that one connection may have waiting for its client. Room
/// for every stream to get an ordinary answer, and for a few of the largest.
const MAX_ANSWERS: usize = 4 * MAX_MESSAGE;
/// A connection with unanswered requests is closed when none began or ended for
/// this long. Longer than the longest `dns.timeout_ms`.
const STUCK: Duration = Duration::from_secs(75);
/// What a connection gets to end in order.
const CLOSING: Duration = Duration::from_secs(1);

struct Connection {
    resolver: Arc<Resolver>,
    client: IpAddr,
    /// Every change restarts the time that the connection may be quiet.
    progress: watch::Sender<Progress>,
    buffered: AtomicUsize,
}

/// The requests of one connection that are not done.
#[derive(Default)]
struct Progress {
    /// Requests that began and whose answer the client does not have yet.
    active: usize,
    /// Answers that wait for the client, the oldest first: their number and
    /// when they were made.
    waiting: VecDeque<(u64, Instant)>,
    /// Their size.
    bytes: usize,
    answered: u64,
}

/// One request in [`Progress::active`] until it is dropped.
struct Active(Arc<Connection>);

impl Active {
    fn new(connection: &Arc<Connection>) -> Self {
        connection.progress.send_modify(|progress| progress.active += 1);
        Self(connection.clone())
    }

    /// A body with `reply`. The request stays active until HTTP has written all
    /// of it, however little the client takes at a time. `None` when the
    /// answers that wait already take too much room.
    fn hold(self, reply: Vec<u8>) -> Option<Bytes> {
        let mut number = None;
        self.0.progress.send_if_modified(|progress| {
            if progress.bytes + reply.len() > MAX_ANSWERS {
                return false;
            }
            progress.bytes += reply.len();
            progress.answered += 1;
            progress.waiting.push_back((progress.answered, Instant::now()));
            number = Some(progress.answered);
            true
        });
        Some(Bytes::from_owner(Held { reply, number: number?, active: self }))
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.progress.send_modify(|progress| progress.active -= 1);
    }
}

/// A reply while it waits for the client.
struct Held {
    reply: Vec<u8>,
    number: u64,
    active: Active,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.reply
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.active.0.progress.send_modify(|progress| {
            progress.bytes -= self.reply.len();
            progress.waiting.retain(|&(number, _)| number != self.number);
        });
    }
}

/// Bytes of [`Connection::buffered`] that one request holds.
struct Buffered<'a> {
    connection: &'a Connection,
    bytes: usize,
}

impl Buffered<'_> {
    /// Counts more bytes. `false` means that the connection holds too many.
    fn add(&mut self, bytes: usize) -> bool {
        self.bytes += bytes;
        self.connection.buffered.fetch_add(bytes, Ordering::Relaxed) + bytes <= MAX_BUFFERED
    }
}

impl Drop for Buffered<'_> {
    fn drop(&mut self) {
        self.connection.buffered.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Answers the requests of one connection until either side ends it, the client
/// stays quiet for too long, or it does not take an answer in time.
pub(crate) async fn serve(
    resolver: Arc<Resolver>,
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    client: IpAddr,
    is_h2: bool,
) -> io::Result<()> {
    let (progress, watched) = watch::channel(Progress::default());
    let connection = Arc::new(Connection { resolver, client, progress, buffered: AtomicUsize::new(0) });
    let service = service_fn(move |request| {
        let (connection, active) = (connection.clone(), Active::new(&connection));
        async move { Ok::<_, Infallible>(respond(&connection, active, request).await) }
    });
    let stream = TokioIo::new(stream);
    if is_h2 {
        let mut http = http2::Builder::new(TokioExecutor::new());
        http.max_concurrent_streams(TCP_PIPELINE as u32)
            .max_header_list_size(MAX_HEADERS as u32)
            // The defaults hold a megabyte for each.
            .initial_stream_window_size(MAX_MESSAGE as u32)
            .initial_connection_window_size(MAX_MESSAGE as u32)
            .max_send_buf_size(MAX_MESSAGE);
        let serving = pin!(http.serve_connection(stream, service));
        until_quiet(serving, watched, |c| c.graceful_shutdown()).await
    } else {
        let mut http = http1::Builder::new();
        // The quiet time below covers a slow head as well.
        http.header_read_timeout(None).max_buf_size(MAX_HEADERS);
        let serving = pin!(http.serve_connection(stream, service));
        until_quiet(serving, watched, |c| c.graceful_shutdown()).await
    }
}

/// Runs a connection until it ends, or until it was quiet or left an answer
/// waiting for too long, and then got a moment to say goodbye.
async fn until_quiet<C: Future<Output = hyper::Result<()>>>(
    mut serving: Pin<&mut C>,
    mut progress: watch::Receiver<Progress>,
    shut_down: impl FnOnce(Pin<&mut C>),
) -> io::Result<()> {
    let quiet = async {
        loop {
            let (limit, oldest) = {
                let now = progress.borrow_and_update();
                let limit = if now.active == 0 { TCP_IDLE } else { STUCK };
                (limit, now.waiting.front().map(|&(_, since)| since))
            };
            let mut end = Instant::now() + limit;
            // Other requests do not give an answer more time: it has as long as
            // one over TCP.
            if let Some(since) = oldest {
                end = end.min(since + TCP_IDLE);
            }
            if !matches!(timeout_at(end, progress.changed()).await, Ok(Ok(()))) {
                return;
            }
        }
    };
    tokio::select! {
        result = serving.as_mut() => return result.map_err(io::Error::other),
        () = quiet => {}
    }
    shut_down(serving.as_mut());
    timeout(CLOSING, serving).await?.map_err(io::Error::other)
}

async fn respond(
    connection: &Connection,
    active: Active,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let answered = answer(connection, request).await.and_then(|reply| {
        let age = wire::freshness(&reply);
        let body = active.hold(reply).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        Ok((age, body))
    });
    match answered {
        Ok((age, body)) => {
            let mut response = Response::new(Full::new(body));
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
            if let Ok(value) = HeaderValue::from_str(&format!("max-age={age}")) {
                headers.insert(header::CACHE_CONTROL, value);
            }
            response
        }
        Err(status) => {
            let mut response = Response::new(Full::default());
            *response.status_mut() = status;
            if status == StatusCode::METHOD_NOT_ALLOWED {
                response.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
            }
            response
        }
    }
}

/// The DNS reply to a request, or the status that says why there is none.
async fn answer(connection: &Connection, request: Request<Incoming>) -> Result<Vec<u8>, StatusCode> {
    if request.uri().path() != PATH {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut held = Buffered { connection, bytes: 0 };
    let message = match *request.method() {
        Method::GET => {
            let mut parameters = request.uri().query().unwrap_or_default().split('&');
            let encoded = parameters.find_map(|p| p.strip_prefix("dns=")).ok_or(StatusCode::BAD_REQUEST)?;
            URL_SAFE_NO_PAD.decode(encoded).map_err(|_| StatusCode::BAD_REQUEST)?
        }
        Method::POST => {
            let kind = request.headers().get(header::CONTENT_TYPE);
            if !kind.is_some_and(|kind| kind.as_bytes().eq_ignore_ascii_case(MEDIA_TYPE.as_bytes())) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            timeout(TCP_IDLE, read(request.into_body(), &mut held))
                .await
                .map_err(|_| StatusCode::REQUEST_TIMEOUT)??
        }
        _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
    };
    if message.len() < HEADER {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut reply = Vec::new();
    match connection.resolver.begin(&message, connection.client, false, &mut reply) {
        Step::Reply => {}
        // Only the rate limit drops a query. Anything else gets no reply over
        // plain DNS because it is not a query.
        Step::Silent if message[2] & 0x80 == 0 => return Err(StatusCode::TOO_MANY_REQUESTS),
        Step::Silent => return Err(StatusCode::BAD_REQUEST),
        Step::Wait(pending) => connection.resolver.finish(pending, &mut reply).await,
    }
    if wire::wants_padding(&message) {
        wire::pad(&mut reply);
    }
    Ok(reply)
}

/// A whole body of at most one DNS message.
async fn read(mut body: Incoming, held: &mut Buffered<'_>) -> Result<Vec<u8>, StatusCode> {
    let mut message = Vec::new();
    // Says at once that a declared length is too large.
    if body.size_hint().lower() > MAX_MESSAGE as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() else { continue };
        if message.len() + data.len() > MAX_MESSAGE {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if !held.add(data.len()) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        message.extend_from_slice(&data);
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::resolver;

    #[test]
    fn one_connection_holds_only_so_many_bytes_of_bodies() {
        let (progress, _) = watch::channel(Progress::default());
        let connection = Connection {
            resolver: resolver("127.0.0.1:9".parse().unwrap()),
            client: IpAddr::from([127, 0, 0, 1]),
            progress,
            buffered: AtomicUsize::new(0),
        };
        let mut first = Buffered { connection: &connection, bytes: 0 };
        let mut second = Buffered { connection: &connection, bytes: 0 };
        assert!(first.add(MAX_MESSAGE) && second.add(MAX_MESSAGE));
        assert!(!Buffered { connection: &connection, bytes: 0 }.add(1), "over {MAX_BUFFERED} bytes");
        drop((first, second));
        assert_eq!(connection.buffered.load(Ordering::Relaxed), 0);
    }
}
