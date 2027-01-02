//! Asks a device itself for its name, over multicast DNS without the multicast:
//! a legacy query (RFC 6762, section 6.7) to its own address.

use crate::{
    transport::random,
    wire::{self, Answer, Name, Query, TtlLimits, qtype, rcode},
};
use ampulex_platform::udp::QuerySocket;
use ampulex_protocol::net::{Cidr, is_private};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::timeout;

const PORT: u16 = 5353;
/// A device on the same network answers within milliseconds, or sleeps.
const TIMEOUT: Duration = Duration::from_secs(1);

/// Whether the address is that of a device beside this machine. Nobody else may
/// learn of the question.
pub fn is_neighbor(address: IpAddr, on_link: &[Cidr]) -> bool {
    is_private(address) && !address.is_loopback() && on_link.iter().any(|network| network.contains(address))
}

/// The name that the device gives for its address, and its TTL.
pub async fn name_of(address: IpAddr) -> Option<(Name, u32)> {
    ask(SocketAddr::new(address, PORT), address).await
}

async fn ask(device: SocketAddr, address: IpAddr) -> Option<(Name, u32)> {
    let query = Query::new(wire::reverse_name(address), qtype::PTR);
    let id = random() as u16;
    // The system drops what does not come from this address and port.
    let socket = QuerySocket::send_first(device, &query.encode(id, false)).ok()?;
    let answer = async {
        loop {
            // Something else may arrive first, so go on until the time is over.
            if let Some(found) = socket.receive(|reply| read(reply, id, &query)).await.ok()? {
                return Some(found);
            }
        }
    };
    timeout(TIMEOUT, answer).await.ok().flatten()
}

/// The name in a reply to this very question.
fn read(reply: &[u8], id: u16, query: &Query) -> Option<(Name, u32)> {
    let limits = TtlLimits { min: 0, max: u32::MAX, negative: 0 };
    let answer = Answer::parse(reply, query, limits).ok()?;
    let is_ours = reply.starts_with(&id.to_be_bytes()) && answer.code == rcode::NOERROR;
    Some((wire::pointer(&answer.message, &query.name).filter(|_| is_ours)?, answer.ttl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::testing::{response, wire_name};
    use tokio::net::UdpSocket;

    const ADDRESS: &str = "192.168.1.7";

    fn named(query: &Query, name: &str) -> Vec<u8> {
        let mut reply = response(query, 0, &[(qtype::PTR, 10, wire_name(name))], &[]);
        reply[..2].copy_from_slice(&query.id.to_be_bytes());
        reply
    }

    /// A device that sends these replies to each question, and the name that
    /// `ask` takes from them.
    async fn name_from(replies: fn(&Query) -> Vec<Vec<u8>>) -> Option<String> {
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = device.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (length, client) = device.recv_from(&mut buffer).await.unwrap();
                let query = Query::parse(&buffer[..length]).unwrap();
                assert_eq!((query.name.as_str(), query.qtype), ("7.1.168.192.in-addr.arpa", qtype::PTR));
                stranger.send_to(&named(&query, "stranger.local"), client).await.unwrap();
                for reply in replies(&query) {
                    device.send_to(&reply, client).await.unwrap();
                }
            }
        });
        // Windows loses some local datagrams.
        let mut found = None;
        for _ in 0..3 {
            found = ask(address, ADDRESS.parse().unwrap()).await;
            if found.is_some() {
                break;
            }
        }
        task.abort();
        found.map(|(name, ttl)| {
            assert_eq!(ttl, 10);
            name.as_str().to_owned()
        })
    }

    #[tokio::test]
    async fn a_device_says_its_name() {
        assert_eq!(name_from(|query| vec![named(query, "TV.local")]).await, Some("tv.local".into()));
        // The top bit of the class, which only multicast answers should have.
        let flushing = |query: &Query| {
            let mut reply = named(query, "tv.local");
            let class = reply.len() - 11 - wire_name("tv.local").len() - 8;
            reply[class] |= 0x80;
            vec![reply]
        };
        assert_eq!(name_from(flushing).await, Some("tv.local".into()));
    }

    #[tokio::test]
    async fn only_a_reply_to_the_question_counts() {
        let wrong: fn(&Query) -> Vec<Vec<u8>> = |query| {
            let other_id = Query { id: query.id ^ 1, ..*query };
            let other_name = Query { name: "8.1.168.192.in-addr.arpa".parse().unwrap(), ..*query };
            let other_type = Query { qtype: qtype::TXT, ..*query };
            let mut question = named(query, "question.local");
            question[2] &= 0x7f;
            let mut failed = named(query, "failed.local");
            failed[3] |= rcode::NXDOMAIN;
            let mut alias = response(query, 0, &[(qtype::TXT, 10, wire_name("text.local"))], &[]);
            alias[..2].copy_from_slice(&query.id.to_be_bytes());
            let cut = named(query, "cut.local")[..50].to_vec();
            let others = [other_id, other_name, other_type].map(|other| named(&other, "other.local"));
            [&others[..], &[question, failed, alias, cut, Vec::new()]].concat()
        };
        assert_eq!(name_from(wrong).await, None);
        // The right one still counts after them.
        let late = |query: &Query| vec![named(&Query { id: !query.id, ..*query }, "x"), named(query, "tv")];
        assert_eq!(name_from(late).await, Some("tv".into()));
    }

    #[test]
    fn only_devices_beside_this_machine_are_asked() {
        let on_link: Vec<Cidr> =
            ["192.168.1.0/24", "203.0.113.0/24", "fd00::/64", "2001:db8::/64", "127.0.0.0/8"]
                .map(|network| network.parse().unwrap())
                .into();
        for (address, expected) in [
            ("192.168.1.7", true),
            ("fd00::7", true),
            ("192.168.2.7", false),
            ("10.0.0.7", false),
            ("fd00:0:0:1::7", false),
            ("203.0.113.7", false),
            ("2001:db8::7", false),
            ("127.0.0.1", false),
            ("::1", false),
        ] {
            assert_eq!(is_neighbor(address.parse().unwrap(), &on_link), expected, "{address}");
        }
        assert!(!is_neighbor("192.168.1.7".parse().unwrap(), &[]), "without a known network");
    }
}
