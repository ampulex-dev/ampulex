use super::{CONNECT_TIMEOUT, Connector, TransportError, random, stream};
use crate::wire::{HEADER, Name, Query, code_name, is_response, is_truncated, response_code};
use ampulex_platform::udp::QuerySocket;
use std::{future::pending, io, net::SocketAddr, slice::Iter, time::Duration};
use tokio::time::{Instant, timeout, timeout_at};

/// UDP loses packets. Without a second try, one lost packet would cost the
/// whole timeout when there is no other upstream to ask.
const RESEND_AFTER: Duration = Duration::from_secs(1);

/// The answer of a server, or why it has none.
type Reply = Result<Vec<u8>, TransportError>;

pub async fn exchange(connector: &Connector, query: &Query) -> Result<Vec<u8>, TransportError> {
    let addresses = connector.addresses().await?;
    let answer = exchange_with(&addresses, query).await?;
    if !is_truncated(&answer) {
        return Ok(answer);
    }
    // Truncated: the full answer needs TCP.
    let over_tcp = async { stream::exchange_once(connector.tcp().await?, query).await };
    let full = Box::pin(timeout(CONNECT_TIMEOUT, over_tcp)).await;
    // Without it, the client still learns what there is, and that there is more.
    // The flag keeps such an answer out of the cache.
    Ok(match full {
        Ok(Ok(full)) => full,
        _ => answer,
    })
}

/// Sends to the first address, and to the next one when that does not answer
/// or cannot be reached. Each query and address has its own socket, so an
/// attacker has to guess the source port as well as the id.
pub async fn exchange_with(servers: &[SocketAddr], query: &Query) -> Result<Vec<u8>, TransportError> {
    let id = random() as u16;
    let request = query.encode(id, false);
    let mut others = servers.iter();
    let mut first = send_to_next(&mut others, &request)?;
    let mut resend_after = RESEND_AFTER;
    let mut resend_at = Instant::now() + resend_after;
    // Anything that does not match may be forged, so keep listening.
    let read = |datagram: &[u8]| read_reply(datagram, id, query);
    loop {
        // The caller limits the whole exchange, so this ends in any case.
        match timeout_at(resend_at, first.receive(read)).await {
            Ok(Ok(Some(reply))) => return reply,
            Ok(Ok(None)) => {}
            // For example, nobody listens at that address.
            Ok(Err(error)) => first = send_to_next(&mut others, &request).map_err(|_| error)?,
            Err(_) => {
                resend_after *= 2;
                resend_at = Instant::now() + resend_after;
                match send_to_next(&mut others, &request) {
                    // Rare: every waiting query would reserve the space.
                    Ok(second) => {
                        let resend = (resend_at, resend_after);
                        return Box::pin(on_two_sockets(
                            [Some(first), Some(second)],
                            others,
                            &request,
                            resend,
                            read,
                        ))
                        .await;
                    }
                    Err(_) => first.send(&request).await?,
                }
            }
        }
    }
}

/// Waits on the first socket, whose answer may still arrive, and on the newest
/// of the later ones, which gets the further tries.
async fn on_two_sockets(
    [mut first, mut later]: [Option<QuerySocket>; 2],
    mut others: Iter<'_, SocketAddr>,
    request: &[u8],
    (mut resend_at, mut resend_after): (Instant, Duration),
    read: impl Fn(&[u8]) -> Option<Reply> + Copy,
) -> Reply {
    loop {
        let either = async {
            tokio::select! {
                received = receive_on(first.as_ref(), read) => (true, received),
                received = receive_on(later.as_ref(), read) => (false, received),
            }
        };
        match timeout_at(resend_at, either).await {
            Ok((_, Ok(Some(reply)))) => return reply,
            Ok((_, Ok(None))) => {}
            Ok((is_first, Err(error))) => {
                let next = send_to_next(&mut others, request).ok();
                if is_first {
                    first = next;
                } else {
                    later = next;
                }
                if first.is_none() && later.is_none() {
                    return Err(error.into());
                }
            }
            Err(_) => {
                match send_to_next(&mut others, request) {
                    Ok(socket) => later = Some(socket),
                    Err(_) => {
                        if let Some(socket) = later.as_ref().or(first.as_ref()) {
                            socket.send(request).await?;
                        }
                    }
                }
                resend_after *= 2;
                resend_at = Instant::now() + resend_after;
            }
        }
    }
}

/// Never ends without a socket.
async fn receive_on<T>(socket: Option<&QuerySocket>, read: impl Fn(&[u8]) -> T) -> io::Result<T> {
    match socket {
        Some(socket) => socket.receive(read).await,
        None => pending().await,
    }
}

/// A socket for the next address that the request can be sent to.
fn send_to_next(servers: &mut Iter<'_, SocketAddr>, request: &[u8]) -> Result<QuerySocket, TransportError> {
    let mut error = TransportError("no address".into());
    for &server in servers {
        match QuerySocket::send_first(server, request) {
            Ok(socket) => return Ok(socket),
            Err(failed) => error = failed.into(),
        }
    }
    Err(error)
}

/// What a datagram means for this exchange; `None` if it is not for it.
fn read_reply(datagram: &[u8], id: u16, query: &Query) -> Option<Reply> {
    let is_reply = datagram.len() >= HEADER && datagram[..2] == id.to_be_bytes() && is_response(datagram);
    if !is_reply {
        return None;
    }
    // Some servers, old ones above all, leave the question out of an error.
    // Such a reply only ends the exchange: it is no answer to pass on.
    let code = response_code(datagram);
    if datagram[4..6] == [0, 0] && code != 0 {
        let error = format!("answered {} without a question", code_name(code));
        return Some(Err(TransportError(error)));
    }
    let is_answer = Name::read(datagram, HEADER).is_ok_and(|(name, _)| name == query.name);
    is_answer.then(|| Ok(datagram.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        transport::Resources,
        wire::{LocalData, qtype, rcode, write_local},
    };
    use std::net::IpAddr;
    use tokio::{net::UdpSocket, task::JoinHandle};

    fn answer_to(request: &[u8]) -> Vec<u8> {
        let query = Query::parse(request).unwrap();
        let mut out = Vec::new();
        write_local(&mut out, request, &query, rcode::NOERROR, LocalData::Empty, 60, 512);
        out
    }

    /// Asks the pinned `addresses` on `port` in the background.
    fn ask(addresses: &[&str], port: u16) -> JoinHandle<Result<Vec<u8>, TransportError>> {
        let pinned = addresses.iter().map(|a| a.parse::<IpAddr>().unwrap()).collect();
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        let url = format!("udp://dns.example:{port}").parse().unwrap();
        let connector = Connector::new(url, pinned, &resources);
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        tokio::spawn(async move { exchange(&connector, &query).await })
    }

    async fn received(server: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0; 512];
        // Longer than an exchange lasts, so that a test fails instead of hanging.
        let received = tokio::time::timeout(Duration::from_secs(60), server.recv_from(&mut buffer)).await;
        let (length, client) = received.expect("no query within 60 s").unwrap();
        (buffer[..length].to_vec(), client)
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_packet_is_sent_again_whatever_else_arrives() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let started = Instant::now();
        let exchange = ask(&["127.0.0.1"], server.local_addr().unwrap().port());
        let (lost, client) = received(&server).await;
        let mut forged = answer_to(&lost);
        forged[0] ^= 0xff;
        for _ in 0..5 {
            server.send_to(&forged, client).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (again, client) = received(&server).await;
        assert_eq!(again, lost, "the same query with the same id");
        let waited = started.elapsed();
        assert!(waited >= RESEND_AFTER && waited < RESEND_AFTER * 2, "second try after {waited:?}");
        assert!(!exchange.is_finished(), "a forged datagram was taken as the answer");
        server.send_to(&answer_to(&again), client).await.unwrap();
        assert_eq!(exchange.await.unwrap().unwrap(), answer_to(&again));
    }

    #[tokio::test(start_paused = true)]
    async fn the_second_try_goes_to_the_next_address_and_the_first_still_listens() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        // Some containers have no IPv6.
        let Ok(second) = UdpSocket::bind(("::1", port)).await else { return };
        let exchange = ask(&["127.0.0.1", "::1"], port);
        let (query, client) = received(&first).await;
        let again = tokio::time::timeout(RESEND_AFTER * 2, received(&second)).await;
        assert_eq!(again.expect("no query at the second address").0, query);
        first.send_to(&answer_to(&query), client).await.unwrap();
        assert_eq!(exchange.await.unwrap().unwrap(), answer_to(&query));
    }

    /// An answer that is cut short: the TC flag is set.
    fn truncated_answer_to(request: &[u8]) -> Vec<u8> {
        let mut answer = answer_to(request);
        answer[2] |= 0x02;
        answer
    }

    #[tokio::test]
    async fn a_truncated_answer_is_returned_when_tcp_fails() {
        // Nobody accepts TCP connections on this port.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exchange = ask(&["127.0.0.1"], server.local_addr().unwrap().port());
        let (query, client) = received(&server).await;
        server.send_to(&truncated_answer_to(&query), client).await.unwrap();
        let answer = exchange.await.unwrap().map_err(|e| e.0);
        assert_eq!(answer, Ok(truncated_answer_to(&query)), "expected: the truncated answer");
    }

    #[tokio::test]
    async fn a_truncated_answer_is_returned_when_tcp_stays_silent() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        // Takes the connection and the query, and never answers.
        let tcp = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let exchange = ask(&["127.0.0.1"], port);
        let (query, client) = received(&server).await;
        server.send_to(&truncated_answer_to(&query), client).await.unwrap();
        let _silent = tcp.accept().await.unwrap();
        tokio::time::pause();
        let started = Instant::now();
        let answer = exchange.await.unwrap().map_err(|e| e.0);
        assert_eq!(answer, Ok(truncated_answer_to(&query)), "expected: the truncated answer");
        let waited = started.elapsed();
        assert!(
            waited < CONNECT_TIMEOUT + RESEND_AFTER,
            "waited {waited:?} | expected: about {CONNECT_TIMEOUT:?}"
        );
    }

    #[tokio::test]
    async fn an_error_without_a_question_ends_the_exchange() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exchange = ask(&["127.0.0.1"], server.local_addr().unwrap().port());
        let (query, client) = received(&server).await;
        let mut reply = [0; HEADER];
        reply[..2].copy_from_slice(&query[..2]);
        reply[2] = 0x80;
        reply[3] = rcode::FORMERR;
        server.send_to(&reply, client).await.unwrap();
        let ended = tokio::time::timeout(RESEND_AFTER / 2, exchange).await;
        let error = ended.expect("still waiting | expected: an error at once").unwrap().map_err(|e| e.0);
        assert_eq!(error, Err("answered FORMERR without a question".to_owned()));
    }

    #[test]
    fn only_an_error_with_the_right_id_counts_without_a_question() {
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let header = |id: u16, flags: u8, code: u8| {
            let mut reply = vec![0; HEADER];
            reply[..2].copy_from_slice(&id.to_be_bytes());
            (reply[2], reply[3]) = (flags, code);
            reply
        };
        let failed = |reply: &[u8]| read_reply(reply, 7, &query).map(|reply| reply.is_err());
        assert_eq!(failed(&header(7, 0x80, rcode::REFUSED)), Some(true));
        for (reply, what) in [
            (header(8, 0x80, rcode::REFUSED), "another id"),
            (header(7, 0, rcode::REFUSED), "a query"),
            (header(7, 0x80, rcode::NOERROR), "no error and no question"),
            (header(7, 0x80, rcode::REFUSED)[..HEADER - 1].to_vec(), "less than a header"),
        ] {
            assert_eq!(failed(&reply), None, "{what}: {reply:?} | expected: ignored");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_cannot_be_sent_to_is_passed_over() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Sending fails at once: to port 0 on Windows, elsewhere to the broadcast
        // address, which needs a permission that the socket does not have.
        let refused = if cfg!(windows) { "127.0.0.1:0" } else { "255.255.255.255:9" };
        let servers = [refused.parse().unwrap(), server.local_addr().unwrap()];
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let exchange = tokio::spawn(async move { exchange_with(&servers, &query).await });
        let request = tokio::time::timeout(RESEND_AFTER, received(&server)).await;
        let (request, client) = request.expect("no query at the second address");
        server.send_to(&answer_to(&request), client).await.unwrap();
        assert_eq!(exchange.await.unwrap().unwrap(), answer_to(&request));
    }
}
