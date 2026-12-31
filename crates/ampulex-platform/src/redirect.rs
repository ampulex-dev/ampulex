//! Where a connection was going before the firewall redirected it here.

use std::net::SocketAddr;
use tokio::net::TcpStream;

/// `None` when the connection was made to this server directly, or when the
/// system has no redirection.
pub fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    let original = imp::original_destination(stream)?;
    redirected_from(original, stream.local_addr().ok()?)
}

/// The destination `original` of a connection that arrived at `local`, unless
/// nothing was redirected or there is no such destination.
fn redirected_from(original: SocketAddr, local: SocketAddr) -> Option<SocketAddr> {
    let canonical = |address: SocketAddr| SocketAddr::new(address.ip().to_canonical(), address.port());
    let (original, local) = (canonical(original), canonical(local));
    // Without this check, a direct connection would make the proxy call itself.
    // Redirection keeps the family, so an IPv4 destination of an IPv6 connection
    // is one that the client wrote into its packets.
    (original != local && original.is_ipv4() == local.is_ipv4()).then_some(original)
}

#[cfg(target_os = "linux")]
mod imp {
    use socket2::SockRef;
    use std::net::SocketAddr;
    use tokio::net::TcpStream;

    pub fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
        let socket = SockRef::from(stream);
        let is_v4 = stream.local_addr().ok()?.ip().to_canonical().is_ipv4();
        let address = if is_v4 { socket.original_dst_v4() } else { socket.original_dst_v6() };
        address.ok()?.as_socket()
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn original_destination(_: &tokio::net::TcpStream) -> Option<std::net::SocketAddr> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_redirected_connection_has_another_destination() {
        for (original, local, expected) in [
            ("203.0.113.9:80", "192.168.1.1:8443", Some("203.0.113.9:80")),
            ("[::ffff:203.0.113.9]:80", "[::ffff:192.168.1.1]:8443", Some("203.0.113.9:80")),
            ("[2001:db8::9]:443", "[2001:db8::1]:8443", Some("[2001:db8::9]:443")),
            // Made directly.
            ("192.168.1.1:8443", "[::ffff:192.168.1.1]:8443", None),
            // An IPv6 packet to an IPv4 address.
            ("[::ffff:127.0.0.1]:80", "[2001:db8::1]:8443", None),
            ("[::ffff:203.0.113.9]:80", "[fd00::1]:8443", None),
        ] {
            let found = redirected_from(original.parse().unwrap(), local.parse().unwrap());
            let expected = expected.map(|address| address.parse().unwrap());
            assert_eq!(found, expected, "to {original}, arrived at {local}");
        }
    }
}
