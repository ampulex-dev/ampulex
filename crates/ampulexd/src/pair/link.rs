//! The connection from the second instance to the first.

use super::{
    code::{Fingerprint, MAX_ADDRESSES},
    identity::{HOST, connector},
};
use ampulex_protocol::{API_PREFIX, api::ApiError};
use base64::{Engine, prelude::BASE64_STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, StatusCode,
    client::conn::http1::{self, SendRequest},
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use std::{net::SocketAddr, time::Duration};
use tokio::time::timeout;

/// How long the first instance may take for one answer.
const PATIENCE: Duration = Duration::from_secs(6);
/// How long each of its addresses is tried. Together they fit into the time above.
const CONNECT_PATIENCE: Duration = Duration::from_secs(1);
/// The largest answer. Settings with many own rules are the largest part.
const MAX_ANSWER: usize = 8 << 20;

/// What the second instance keeps of the first.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub name: String,
    pub addresses: Vec<SocketAddr>,
    #[serde(serialize_with = "to_base64", deserialize_with = "from_base64")]
    pub fingerprint: Fingerprint,
    pub token: String,
    /// The proxy here uses the CA of the first instance.
    #[serde(default)]
    pub shares_ca: bool,
}

fn to_base64<S: Serializer>(fingerprint: &Fingerprint, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&BASE64_STANDARD.encode(fingerprint))
}

fn from_base64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Fingerprint, D::Error> {
    let text = String::deserialize(deserializer)?;
    let bytes = BASE64_STANDARD.decode(text).ok().and_then(|bytes| bytes.try_into().ok());
    bytes.ok_or_else(|| serde::de::Error::custom("invalid fingerprint | expected: 32 bytes in base64"))
}

impl Link {
    /// Takes the name and addresses that the first instance has now. An address
    /// that is not among them stays at the end, because it may be the only one
    /// that works from here. Returns whether anything changed.
    pub fn update(&mut self, name: &str, addresses: &[SocketAddr]) -> bool {
        let mut all = addresses.to_vec();
        all.extend(self.addresses.iter().filter(|address| !addresses.contains(address)));
        all.truncate(MAX_ADDRESSES);
        let is_known = all.iter().all(|address| self.addresses.contains(address));
        if self.name == name && is_known {
            return false;
        }
        (self.name, self.addresses) = (name.to_owned(), all);
        true
    }
}

#[derive(Debug, PartialEq)]
pub enum CallError {
    /// Nobody answered.
    Away(String),
    /// The first instance refused, with this status and reason.
    Refused(u16, String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Away(error) | Self::Refused(_, error)) = self;
        f.write_str(error)
    }
}

/// Keeps its connection open between calls.
#[derive(Default)]
pub struct Caller {
    open: Option<SendRequest<Full<Bytes>>>,
    /// The address that worked the last time.
    good: Option<SocketAddr>,
}

impl Caller {
    /// The address that the last answer came from.
    pub fn address(&self) -> Option<SocketAddr> {
        self.good
    }

    /// Sends a request to the first instance. Without a `token`, only public
    /// routes answer.
    pub async fn call<T: DeserializeOwned>(
        &mut self,
        (addresses, fingerprint): (&[SocketAddr], Fingerprint),
        token: Option<&str>,
        (method, path): (Method, &str),
        body: &impl Serialize,
    ) -> Result<T, CallError> {
        let body = serde_json::to_vec(body).map_err(|e| CallError::Away(e.to_string()))?;
        let called = timeout(PATIENCE, async {
            // The server ends a connection that was idle, which shows only now.
            if let Some(sender) = &mut self.open
                && sender.ready().await.is_err()
            {
                self.open = None;
            }
            let sender = match &mut self.open {
                Some(open) => open,
                closed => {
                    let (sender, address) = connect(addresses, self.good, fingerprint).await?;
                    self.good = Some(address);
                    closed.insert(sender)
                }
            };
            let mut request = Request::builder()
                .method(method)
                .uri(format!("{API_PREFIX}{path}"))
                .header("host", "localhost")
                .header("content-type", "application/json");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let request = request.body(Full::new(Bytes::from(body))).map_err(|e| e.to_string())?;
            let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_ANSWER).collect().await;
            Ok::<_, String>((status, body.map_err(|e| e.to_string())?.to_bytes()))
        });
        let called = called.await.unwrap_or_else(|_| Err("it did not answer in time".into()));
        let (status, answer) = called.map_err(|error| {
            self.open = None;
            CallError::Away(error)
        })?;
        if status == StatusCode::OK {
            return serde_json::from_slice(&answer).map_err(|e| {
                CallError::Away(format!("it gave an answer that this version cannot read: {e}"))
            });
        }
        let error =
            serde_json::from_slice::<ApiError>(&answer).map_or_else(|_| status.to_string(), |e| e.error);
        Err(CallError::Refused(status.as_u16(), error))
    }
}

async fn connect(
    addresses: &[SocketAddr],
    good: Option<SocketAddr>,
    fingerprint: Fingerprint,
) -> Result<(SendRequest<Full<Bytes>>, SocketAddr), String> {
    // One after the other: an address can lead to another machine, where only
    // the handshake fails.
    let mut errors = Vec::new();
    let first = good.filter(|good| addresses.contains(good));
    let others = addresses.iter().copied().filter(|address| Some(*address) != first);
    for address in first.into_iter().chain(others) {
        match timeout(CONNECT_PATIENCE, connect_to(address, fingerprint)).await {
            Ok(Ok(sender)) => return Ok((sender, address)),
            Ok(Err(error)) => errors.push(format!("{address}: {error}")),
            Err(_) => errors.push(format!("{address}: no answer")),
        }
    }
    Err(errors.join("; "))
}

async fn connect_to(
    address: SocketAddr,
    fingerprint: Fingerprint,
) -> Result<SendRequest<Full<Bytes>>, String> {
    let stream = tokio::net::TcpStream::connect(address).await.map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let name = HOST.try_into().map_err(|_| "invalid name")?;
    let stream = connector(fingerprint)?.connect(name, stream).await.map_err(|e| e.to_string())?;
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await.map_err(|e| e.to_string())?;
    // Ends when the caller drops the sender.
    tokio::spawn(connection);
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pair::Identity;
    use ampulex_protocol::api::Empty;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// Gives each request the next of these answers, and then waits without one.
    async fn first_instance(name: &str, answers: &'static [&'static str]) -> (SocketAddr, Fingerprint) {
        let directory = std::env::temp_dir().join(format!("ampulexd-link-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let identity = Identity::open(&directory);
        let fingerprint = identity.fingerprint().unwrap();
        let _ = std::fs::remove_dir_all(&directory);
        let (acceptor, mut answers) = (identity.acceptor(None).unwrap(), answers.iter());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(stream).await else { continue };
                let mut request = [0; 4096];
                while stream.read(&mut request).await.is_ok_and(|length| length > 0) {
                    let Some(answer) = answers.next() else { std::future::pending().await };
                    stream.write_all(answer.as_bytes()).await.unwrap();
                    if !answer.ends_with('}') {
                        let _ = stream.shutdown().await;
                        break;
                    }
                }
            }
        });
        (address, fingerprint)
    }

    #[tokio::test]
    async fn an_answer_that_ends_early_or_never_comes_is_an_absence() {
        const WHOLE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        const CUT: &str = "HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n{\"revision\":";
        const REFUSED: &str = "HTTP/1.1 401 Unauthorized\r\ncontent-length: 14\r\n\r\n{\"error\":\"no\"}";
        let (address, fingerprint) = first_instance("cut", &[WHOLE, CUT, WHOLE, REFUSED]).await;
        // Nothing listens on the first one.
        let addresses = ["127.0.0.1:1".parse().unwrap(), address];
        let mut caller = Caller::default();
        let mut call = async || {
            let server = (&addresses[..], fingerprint);
            caller.call::<Empty>(server, Some("t"), (Method::GET, "/pair"), &Empty {}).await.map(drop)
        };
        assert_eq!(call().await, Ok(()));
        assert!(matches!(call().await, Err(CallError::Away(_))), "stopped in the middle");
        assert_eq!(call().await, Ok(()), "over a new connection");
        assert_eq!(call().await, Err(CallError::Refused(401, "no".into())));
        let started = std::time::Instant::now();
        let late = call().await;
        assert_eq!(late, Err(CallError::Away("it did not answer in time".into())));
        assert!(started.elapsed() < PATIENCE * 2, "{:?} | expected: about {PATIENCE:?}", started.elapsed());
    }

    #[tokio::test]
    async fn another_machine_at_the_address_is_not_the_first_instance() {
        let (address, _) = first_instance("stranger", &[]).await;
        let call = (Method::GET, "/pair");
        let result = Caller::default().call::<Empty>((&[address], [0; 32]), None, call, &Empty {}).await;
        let error = result.map(drop).unwrap_err().to_string();
        assert!(error.contains("not the instance that made the code"), "{error}");
    }

    fn addresses(all: &[&str]) -> Vec<SocketAddr> {
        all.iter().map(|address| address.parse().unwrap()).collect()
    }

    #[test]
    fn new_addresses_come_first_and_the_old_ones_stay_while_there_is_room() {
        let old = addresses(&["192.168.1.1:8053", "[fd00::1]:8053"]);
        let mut link = Link {
            name: "Home".into(),
            addresses: old.clone(),
            fingerprint: [1; 32],
            token: "t".into(),
            shares_ca: true,
        };
        assert!(!link.update("Home", &old[..1]), "nothing new");
        assert_eq!(link.addresses, old);
        let new = addresses(&["192.168.2.1:8053", "192.168.2.1:443", "[fd02::1]:8053"]);
        assert!(link.update("Home", &new));
        assert_eq!(link.addresses, [&new[..], &old[..1]].concat());
        assert!(link.update("Router", &new) && !link.update("Router", &new), "a new name once");
        let text = serde_json::to_string(&link).unwrap();
        assert_eq!(serde_json::from_str::<Link>(&text).unwrap(), link);
        assert!(serde_json::from_str::<Link>(&text.replace("AQEB", "")).is_err(), "a short fingerprint");
    }
}
