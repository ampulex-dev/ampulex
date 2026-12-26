//! DNS over HTTPS (RFC 8484) on one shared HTTP/2 connection.

use super::{Connector, IDLE, TransportError};
use crate::wire::{HEADER, MAX_MESSAGE, Query};
use bytes::Bytes;
use h2::client::SendRequest;
use std::{
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tipiti_protocol::config::UpstreamUrl;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    time::Instant,
};

const MESSAGE_TYPE: &str = "application/dns-message";

struct Activity {
    start: Instant,
    /// Milliseconds from `start` to the last query.
    last: AtomicU64,
    closed: AtomicBool,
}

impl Activity {
    fn touch(&self) {
        self.last.store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn idle(&self) -> Duration {
        self.start.elapsed().saturating_sub(Duration::from_millis(self.last.load(Ordering::Relaxed)))
    }
}

#[derive(Clone)]
struct Connection {
    sender: SendRequest<Bytes>,
    activity: Arc<Activity>,
}

type Current = Mutex<Option<Connection>>;

#[derive(Default)]
pub struct Shared {
    current: Arc<Current>,
    /// What every request to this upstream has in common.
    template: OnceLock<Box<http::Request<()>>>,
}

impl Shared {
    /// No while someone else connects, too: that takes just as long.
    pub fn is_open(&self) -> bool {
        let is_open = |c: &Connection| !c.activity.closed.load(Ordering::Acquire);
        self.current.try_lock().is_ok_and(|current| current.as_ref().is_some_and(is_open))
    }

    fn request(&self, connector: &Connector, length: usize) -> Result<http::Request<()>, TransportError> {
        let mut request = match self.template.get() {
            Some(template) => http::Request::clone(template),
            None => {
                let template = template(&connector.url)?;
                http::Request::clone(self.template.get_or_init(|| Box::new(template)))
            }
        };
        request.headers_mut().insert(http::header::CONTENT_LENGTH, length.into());
        Ok(request)
    }
}

fn template(url: &UpstreamUrl) -> Result<http::Request<()>, TransportError> {
    let host = if url.host.contains(':') { format!("[{}]", url.host) } else { url.host.clone() };
    let port = if url.port == 443 { String::new() } else { format!(":{}", url.port) };
    let message_type = http::HeaderValue::from_static(MESSAGE_TYPE);
    http::Request::post(format!("https://{host}{port}{}", url.path))
        .header(http::header::CONTENT_TYPE, message_type.clone())
        .header(http::header::ACCEPT, message_type)
        .body(())
        .map_err(|e| TransportError::new("request", e))
}

async fn connect(connector: &Connector, current: Weak<Current>) -> Result<Connection, TransportError> {
    let stream = connector.tls(&[b"h2"]).await?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(TransportError("server does not support HTTP/2".into()));
    }
    start(stream, current).await
}

/// Runs a connection, and takes it out of `current` when it has closed. Until
/// then, the handle keeps up to 100 KiB.
async fn start(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    current: Weak<Current>,
) -> Result<Connection, TransportError> {
    let (sender, mut connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(MAX_MESSAGE as u32)
        .initial_connection_window_size(1 << 20)
        .max_header_list_size(16 << 10)
        .header_table_size(4096)
        .handshake(stream)
        .await
        .map_err(|e| TransportError::new("HTTP/2", e))?;
    let activity =
        Arc::new(Activity { start: Instant::now(), last: AtomicU64::new(0), closed: AtomicBool::new(false) });
    let shared = activity.clone();
    let mut ping = connection.ping_pong();
    tokio::spawn(async move {
        let idle = async {
            loop {
                let idle = shared.idle();
                if idle >= IDLE {
                    return;
                }
                tokio::time::sleep(IDLE - idle).await;
                // Detects a connection that a router forgot about.
                if shared.idle() < IDLE
                    && let Some(ping) = ping.as_mut()
                    && !matches!(
                        tokio::time::timeout(Duration::from_secs(5), ping.ping(h2::Ping::opaque())).await,
                        Ok(Ok(_))
                    )
                {
                    return;
                }
            }
        };
        tokio::select! { _ = &mut connection => {}, () = idle => {} }
        shared.closed.store(true, Ordering::Release);
        // Weak, because an upstream that is gone must not wait for this task.
        if let Some(current) = current.upgrade() {
            // Another query may have replaced it already.
            current.lock().await.take_if(|c| Arc::ptr_eq(&c.activity, &shared));
        }
    });
    Ok(Connection { sender, activity })
}

pub async fn exchange(
    connector: &Connector,
    shared: &Shared,
    query: &Query,
) -> Result<Vec<u8>, TransportError> {
    for _ in 0..2 {
        let (connection, reused) = {
            let mut current = shared.current.lock().await;
            match current.as_ref().filter(|c| !c.activity.closed.load(Ordering::Acquire)) {
                Some(connection) => (connection.clone(), true),
                None => {
                    let connection =
                        Box::pin(connector.measured(connect(connector, Arc::downgrade(&shared.current))))
                            .await?;
                    *current = Some(connection.clone());
                    (connection, false)
                }
            }
        };
        connection.activity.touch();
        let result = request(connector, shared, connection.sender, query).await;
        match result {
            // The server may have just closed the idle connection.
            Err(Failure::Connection(_)) if reused => {
                connection.activity.closed.store(true, Ordering::Release)
            }
            Err(Failure::Connection(error)) => {
                connection.activity.closed.store(true, Ordering::Release);
                return Err(error);
            }
            Err(Failure::Response(error)) => return Err(error),
            Ok(answer) => return Ok(answer),
        }
    }
    Err(TransportError("connection closed".into()))
}

enum Failure {
    Connection(TransportError),
    Response(TransportError),
}

async fn request(
    connector: &Connector,
    shared: &Shared,
    sender: SendRequest<Bytes>,
    query: &Query,
) -> Result<Vec<u8>, Failure> {
    let broken = |e: h2::Error| Failure::Connection(TransportError::new("HTTP/2", e));
    let body = query.encode(0, true);
    let request = shared.request(connector, body.len()).map_err(Failure::Response)?;
    let mut sender = sender.ready().await.map_err(broken)?;
    let (response, mut stream) = sender.send_request(request, false).map_err(broken)?;
    stream.send_data(body.into(), true).map_err(broken)?;
    let response = response.await.map_err(broken)?;
    if response.status() != http::StatusCode::OK {
        return Err(Failure::Response(TransportError(format!("HTTP status {}", response.status().as_u16()))));
    }
    let mut body = response.into_body();
    let mut answer = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(broken)?;
        if answer.len() + chunk.len() > MAX_MESSAGE {
            return Err(Failure::Response(TransportError("answer is too large".into())));
        }
        let _ = body.flow_control().release_capacity(chunk.len());
        answer.extend_from_slice(&chunk);
    }
    if answer.len() < HEADER {
        return Err(Failure::Response(TransportError("answer is too short".into())));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Resources;

    /// A connection to a server that never answers.
    async fn silent_connection(current: &Arc<Current>) -> Connection {
        let (near, far) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let mut server = h2::server::handshake(far).await.unwrap();
            while let Some(Ok(_)) = server.accept().await {}
        });
        start(near, Arc::downgrade(current)).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_connection_is_dropped_but_not_its_successor() {
        let current = Arc::new(Current::default());
        let first = silent_connection(&current).await;
        *current.lock().await = Some(first);
        tokio::time::sleep(IDLE / 2).await;
        assert!(current.lock().await.is_some(), "dropped after {:?} | expected: {IDLE:?}", IDLE / 2);
        tokio::time::sleep(IDLE).await;
        assert!(current.lock().await.is_none(), "kept for longer than {IDLE:?} without a query");

        let old = silent_connection(&current).await;
        tokio::time::sleep(IDLE / 2).await;
        *current.lock().await = Some(silent_connection(&current).await);
        tokio::time::sleep(IDLE * 3 / 4).await;
        assert!(old.activity.closed.load(Ordering::Acquire), "the old one is closed");
        assert!(current.lock().await.is_some(), "the end of the old connection dropped the new one");
    }

    #[tokio::test(start_paused = true)]
    async fn a_removed_upstream_closes_its_connection_at_once() {
        let current = Arc::new(Current::default());
        let connection = silent_connection(&current).await;
        let activity = connection.activity.clone();
        *current.lock().await = Some(connection);
        drop(current);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(activity.closed.load(Ordering::Acquire), "still open one second later");
    }

    #[test]
    fn requests_name_the_upstream_and_their_own_length() {
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        for (url, uri) in [
            ("https://dns.example/dns-query", "https://dns.example/dns-query"),
            ("https://dns.example:8443/dns-query", "https://dns.example:8443/dns-query"),
            ("https://[2001:db8::1]/q", "https://[2001:db8::1]/q"),
        ] {
            let connector = Connector::new(url.parse().unwrap(), vec![], &resources);
            let shared = Shared::default();
            for length in [128, 256] {
                let request = shared.request(&connector, length).unwrap();
                assert_eq!((request.method(), request.uri().to_string()), (&http::Method::POST, uri.into()));
                let headers = request.headers();
                assert_eq!(headers.len(), 3, "{headers:?}");
                assert!(headers["content-type"] == MESSAGE_TYPE && headers["accept"] == MESSAGE_TYPE);
                assert_eq!(headers["content-length"], length.to_string());
            }
        }
    }
}
