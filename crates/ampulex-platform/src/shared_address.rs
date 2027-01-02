//! Addresses that a pair of instances shares: whichever works holds them, so
//! that devices always find one of the two in the same place.
//!
//! The kernel gets each address for a few seconds only. When Ampulex ends
//! without releasing it, the address leaves by itself.

use crate::{
    interfaces,
    netlink::{attribute, confirm, message, open, send},
};
use ampulex_protocol::net::{Cidr, InterfaceAddress, format_mac, is_private, parse_mac};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6},
    time::{Duration, Instant},
};

/// How long the kernel keeps an address that nobody renews: so long does the
/// other instance wait for it when this one is killed. Each renewal looks like a
/// change of the interfaces to whoever watches them, so they are not too often.
const LIFETIME: Duration = Duration::from_secs(10);
const RENEW_AFTER: Duration = Duration::from_secs(4);
/// Whoever wants the addresses repeats it every second. After this long without
/// a word, it counts as frozen and the addresses are released.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// Devices remember which machine had an address. They hear of the change more
/// than once, because nothing confirms it.
const ANNOUNCEMENTS: u8 = 3;
/// How often and how long to ask whether another machine has an address.
const PROBES: u8 = 2;
const PROBE_WAIT: Duration = Duration::from_millis(200);
/// How long an address that could not be taken is left alone. Each try keeps
/// the caller waiting and asks the whole network.
const RETRY_AFTER: Duration = Duration::from_secs(3);
/// How often to ask whether another machine has a held address as well, such as
/// one that took it while the network was in two parts.
const CHECK_AFTER: Duration = Duration::from_secs(60);

struct Held {
    address: IpAddr,
    interface: Interface,
    renewed: Instant,
    checked: Instant,
    announcements: u8,
}

/// Holds addresses for as long as [`Self::hold`] is repeated.
#[derive(Default)]
pub struct AddressHolder {
    held: Vec<Held>,
    /// Addresses that could not be taken, with the time and the reason.
    refused: Vec<(IpAddr, Instant, String)>,
    asked: Option<Instant>,
}

#[derive(Clone, Debug, PartialEq)]
struct Interface {
    name: String,
    index: u32,
}

/// The interface whose network has this address.
fn interface_for(address: IpAddr, own: &[InterfaceAddress]) -> Result<Interface, String> {
    let is_mapped = address.to_canonical() != address;
    if is_mapped
        || !is_private(address)
        || address.is_loopback()
        || address.is_multicast()
        || is_link_local(address)
    {
        return Err(format!("invalid address: {address} | expected: a private one of your network"));
    }
    // It may be one of its own, for example of a tunnel. What a daemon left that
    // was killed is gone after [`LIFETIME`].
    if own.iter().any(|a| a.address == address) {
        return Err(format!("{address} belongs to this machine already | expected: an address that is free"));
    }
    let is_near = |a: &&InterfaceAddress| {
        a.up && !a.address.is_loopback()
            && !is_link_local(a.address)
            && Cidr { address: a.address, prefix: a.prefix }.network().contains(address)
    };
    let near = own.iter().find(is_near);
    let near = near.ok_or_else(|| format!("no interface of this machine is in the network of {address}"))?;
    if is_for_all(address, near.prefix) {
        return Err(format!(
            "invalid address: {address} stands for a whole network | expected: that of a host"
        ));
    }
    Ok(Interface { name: near.interface.clone(), index: near.index })
}

/// Whether it is the first or the last address of its network, which IPv4 uses
/// for the network itself and for broadcasts.
fn is_for_all(address: IpAddr, prefix: u8) -> bool {
    let IpAddr::V4(v4) = address else { return false };
    let host = u32::MAX.checked_shr(prefix.into()).unwrap_or(0);
    prefix < 31 && [0, host].contains(&(v4.to_bits() & host))
}

fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

impl AddressHolder {
    /// Takes the addresses that are not held yet, renews the others and releases
    /// those that are no longer wanted. Each new one can take half a second.
    /// Returns those that this machine does not have, with the reason.
    pub fn hold(&mut self, wanted: &[IpAddr]) -> Vec<(IpAddr, String)> {
        let now = Instant::now();
        self.asked = Some(now);
        self.release_unless(|held| wanted.contains(&held.address));
        self.refused.retain(|(address, at, _)| {
            wanted.contains(address) && now.saturating_duration_since(*at) < RETRY_AFTER
        });
        let mut problems = Vec::new();
        for &address in wanted {
            if let Some((_, _, reason)) = self.refused.iter().find(|(refused, ..)| *refused == address) {
                problems.push((address, reason.clone()));
                continue;
            }
            if let Some(at) = self.held.iter().position(|held| held.address == address) {
                let Err(reason) = self.held[at].keep(now) else { continue };
                // Its interface is another one now, or has left the network, or
                // another machine has it.
                eprintln!("ampulexd: {reason}");
                let lost = self.held.swap_remove(at);
                let _ = change(DELETE_ADDRESS, 0, address, lost.interface.index);
            }
            match Held::take(address, now) {
                Ok(held) => self.held.push(held),
                Err(reason) => {
                    problems.push((address, reason.clone()));
                    self.refused.push((address, Instant::now(), reason));
                }
            }
        }
        problems
    }

    /// Tells the network again that the addresses are here, with the next calls
    /// of [`Self::hold`]. To be used when another machine had them as well.
    pub fn announce(&mut self) {
        for held in &mut self.held {
            held.announcements = ANNOUNCEMENTS;
        }
    }

    pub fn release(&mut self) {
        self.asked = None;
        self.release_unless(|_| false);
    }

    /// Releases everything when nobody has asked for it lately. Call it every
    /// second or so.
    pub fn expire(&mut self) {
        if self.asked.is_some_and(|asked| asked.elapsed() > PATIENCE) {
            self.release();
        }
    }

    pub fn is_idle(&self) -> bool {
        self.held.is_empty()
    }

    fn release_unless(&mut self, is_wanted: impl Fn(&Held) -> bool) {
        self.held.retain(|held| {
            let stays = is_wanted(held);
            if !stays && let Err(error) = change(DELETE_ADDRESS, 0, held.address, held.interface.index) {
                // Gone already, or it leaves by itself.
                if error.raw_os_error() != Some(libc::EADDRNOTAVAIL) {
                    eprintln!("ampulexd: cannot release {}: {error}", held.address);
                }
            }
            stays
        });
    }
}

impl Drop for AddressHolder {
    fn drop(&mut self) {
        self.release();
    }
}

impl Held {
    fn take(address: IpAddr, now: Instant) -> Result<Self, String> {
        let own = interfaces::addresses().map_err(|e| format!("cannot list network interfaces: {e}"))?;
        let interface = interface_for(address, &own)?;
        // The other instance has released it or is gone. Whoever still answers
        // is a device that got the same address, or the other instance after
        // all, when only the way between the two is broken.
        if let Some((mac, _)) = owner_of(address, &interface, true)? {
            return Err(in_use(address, mac));
        }
        change(NEW_ADDRESS, ADD, address, interface.index)
            .map_err(|e| format!("cannot take {address}: {e}"))?;
        let mut held = Self { address, interface, renewed: now, checked: now, announcements: ANNOUNCEMENTS };
        held.announce();
        Ok(held)
    }

    fn keep(&mut self, now: Instant) -> Result<(), String> {
        if self.announcements > 0 {
            self.announce();
        }
        if now.duration_since(self.renewed) < RENEW_AFTER {
            return Ok(());
        }
        self.renewed = now;
        let mut own = interfaces::addresses().map_err(|e| format!("cannot list network interfaces: {e}"))?;
        own.retain(|a| a.address != self.address);
        if interface_for(self.address, &own)? != self.interface {
            return Err(format!("the network of {} is at another interface now", self.address));
        }
        if now.duration_since(self.checked) >= CHECK_AFTER {
            self.checked = now;
            // One of the two has to keep it.
            if let Some((mac, own)) = owner_of(self.address, &self.interface, false)?
                && mac < own
            {
                return Err(in_use(self.address, mac));
            }
        }
        change(NEW_ADDRESS, RENEW, self.address, self.interface.index)
            .map_err(|e| format!("cannot renew {}: {e}", self.address))
    }

    fn announce(&mut self) {
        self.announcements -= 1;
        let sent = match self.address {
            IpAddr::V4(v4) => announce_v4(v4, &self.interface),
            IpAddr::V6(v6) => announce_v6(v6, &self.interface),
        };
        // Devices find the address anyway, only later.
        if let Err(error) = sent {
            eprintln!("ampulexd: cannot announce {}: {error}", self.address);
            self.announcements = 0;
        }
    }
}

// From linux/rtnetlink.h and if_addr.h.
const NEW_ADDRESS: u16 = 20;
const DELETE_ADDRESS: u16 = 21;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_CACHEINFO: u16 = 6;
const SCOPE_UNIVERSE: u8 = 0;
/// Without the second in which IPv6 looks for another owner and nobody can use
/// the address.
const WITHOUT_DETECTION: u8 = 2;
/// Fails when the address is there already.
const ADD: libc::c_int = libc::NLM_F_CREATE | libc::NLM_F_EXCL;
const RENEW: libc::c_int = libc::NLM_F_CREATE | libc::NLM_F_REPLACE;

/// The message that adds or deletes an address. It stands for itself only, so
/// that no route to its network comes or goes with it.
fn change_message(kind: u16, flags: libc::c_int, address: IpAddr, index: u32) -> io::Result<Vec<u8>> {
    let (family, prefix, address_flags, octets) = match address {
        IpAddr::V4(v4) => (libc::AF_INET, 32, 0, v4.octets().to_vec()),
        IpAddr::V6(v6) => (libc::AF_INET6, 128, WITHOUT_DETECTION, v6.octets().to_vec()),
    };
    let header = [family as u8, prefix, address_flags, SCOPE_UNIVERSE];
    let mut body = [&header[..], &index.to_ne_bytes()].concat();
    body.extend(attribute(IFA_LOCAL, &octets)?);
    body.extend(attribute(IFA_ADDRESS, &octets)?);
    if kind == NEW_ADDRESS {
        let seconds = (LIFETIME.as_secs() as u32).to_ne_bytes();
        let times_that_the_kernel_sets = [0; 8];
        let preferred = match address {
            // Connections that this machine opens keep their usual address.
            IpAddr::V6(_) => 0u32.to_ne_bytes(),
            IpAddr::V4(_) => seconds,
        };
        body.extend(attribute(
            IFA_CACHEINFO,
            &[&preferred[..], &seconds, &times_that_the_kernel_sets].concat(),
        )?);
    }
    message(kind, flags | libc::NLM_F_ACK, 1, &body)
}

fn change(kind: u16, flags: libc::c_int, address: IpAddr, index: u32) -> io::Result<()> {
    let socket = open(libc::NETLINK_ROUTE)?;
    send(&socket, &change_message(kind, flags, address, index)?)?;
    confirm(&socket)
}

const ARP_REQUEST: u16 = 1;
const BROADCAST: [u8; 6] = [0xff; 6];

fn arp_packet(operation: u16, mac: [u8; 6], sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let (ethernet, ipv4) = (1u16, 0x0800u16);
    let lengths = [6, 4];
    [
        &ethernet.to_be_bytes()[..],
        &ipv4.to_be_bytes(),
        &lengths,
        &operation.to_be_bytes(),
        &mac,
        &sender.octets(),
        &[0; 6],
        &target.octets(),
    ]
    .concat()
}

/// The machine that an ARP packet names as the owner of `address`.
fn arp_owner(packet: &[u8], address: Ipv4Addr) -> Option<[u8; 6]> {
    let is_ipv4_over_ethernet = packet.get(..6)? == [0, 1, 8, 0, 6, 4];
    let sender = packet.get(14..18)?;
    (is_ipv4_over_ethernet && sender == address.octets()).then(|| packet[8..14].try_into().ok())?
}

/// The machine that is about to take `address` as well (RFC 5227). One of the two
/// has to go on, so it counts only if its MAC address is the lower one.
fn arp_rival(packet: &[u8], address: Ipv4Addr, own: [u8; 6]) -> Option<[u8; 6]> {
    let is_probe = packet.get(..8)? == [0, 1, 8, 0, 6, 4, 0, 1] && packet.get(14..18)? == [0; 4];
    let mac = packet.get(8..14)?.try_into().ok()?;
    (is_probe && packet.get(24..28)? == address.octets() && mac < own).then_some(mac)
}

/// A socket for ARP on one interface, and the MAC address of that.
fn arp_socket(interface: &Interface) -> io::Result<(Socket, [u8; 6])> {
    let protocol = (libc::ETH_P_ARP as u16).to_be();
    let socket = Socket::new(Domain::PACKET, Type::DGRAM, Some(Protocol::from(i32::from(protocol))))?;
    socket.bind(&link_address(interface, BROADCAST))?;
    let bound = socket.local_addr()?;
    let has_link = bound.len() as usize >= std::mem::offset_of!(libc::sockaddr_ll, sll_addr) + 6;
    // SAFETY: the storage behind the pointer is larger than this address and
    // zero where the system wrote nothing.
    let link = unsafe { bound.as_ptr().cast::<libc::sockaddr_ll>().read_unaligned() };
    if !has_link || link.sll_halen != 6 {
        return Err(io::Error::other(format!("{} has no MAC address", interface.name)));
    }
    let [a, b, c, d, e, f, ..] = link.sll_addr;
    Ok((socket, [a, b, c, d, e, f]))
}

fn link_address(interface: &Interface, mac: [u8; 6]) -> SockAddr {
    // SAFETY: the storage is large enough for the address that is written into
    // it, and the length is the one of that address.
    let ((), address) = unsafe {
        SockAddr::try_init(|storage, length| {
            let link = storage.cast::<libc::sockaddr_ll>();
            (*link).sll_family = libc::AF_PACKET as u16;
            (*link).sll_protocol = (libc::ETH_P_ARP as u16).to_be();
            (*link).sll_ifindex = interface.index.cast_signed();
            (*link).sll_halen = 6;
            (&mut (*link).sll_addr)[..6].copy_from_slice(&mac);
            *length = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            Ok(())
        })
    }
    .expect("the closure does not fail");
    address
}

fn in_use(address: IpAddr, mac: [u8; 6]) -> String {
    format!("{address} is in use by {} | expected: an address that is free", format_mac(mac))
}

/// The MAC address of another machine that has an address, and the one here.
type Conflict = ([u8; 6], [u8; 6]);

/// The MAC addresses of all interfaces here. Linux also answers for an address at
/// other interfaces than the one that has it.
fn own_macs() -> Vec<[u8; 6]> {
    let interfaces = std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten();
    let texts = interfaces.filter_map(|entry| std::fs::read_to_string(entry.path().join("address")).ok());
    texts.filter_map(|text| parse_mac(text.trim())).collect()
}

/// Asks the network which other machine has an address. `None` when nobody answers.
/// With `or_wants`, a machine that is about to take it counts too.
fn owner_of(address: IpAddr, interface: &Interface, or_wants: bool) -> Result<Option<Conflict>, String> {
    let owner = match address {
        IpAddr::V4(v4) => owner_of_v4(v4, interface, or_wants),
        IpAddr::V6(v6) => owner_of_v6(v6, interface, or_wants),
    };
    owner.map_err(|e| format!("cannot look for {address}: {e}"))
}

fn owner_of_v4(address: Ipv4Addr, interface: &Interface, or_wants: bool) -> io::Result<Option<Conflict>> {
    let ((socket, own), here) = (arp_socket(interface)?, own_macs());
    // Without a sender address, so that nobody learns a wrong one (RFC 5227).
    let probe = arp_packet(ARP_REQUEST, own, Ipv4Addr::UNSPECIFIED, address);
    ask(&socket, &probe, &link_address(interface, BROADCAST), |packet| {
        let rival = || arp_rival(packet, address, own).filter(|_| or_wants);
        arp_owner(packet, address).or_else(rival).filter(|mac| *mac != own && !here.contains(mac))
    })
    .map(|owner| owner.map(|mac| (mac, own)))
}

/// The same for IPv6, where the kernel looks too late: see [`WITHOUT_DETECTION`].
fn owner_of_v6(address: Ipv6Addr, interface: &Interface, or_wants: bool) -> io::Result<Option<Conflict>> {
    let ((_, own), here) = (arp_socket(interface)?, own_macs());
    let [.., a, b, c] = address.octets();
    let listeners = Ipv6Addr::from([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a, b, c]);
    let to = SocketAddrV6::new(listeners, 0, 0, interface.index).into();
    let question = [neighbor_message(SOLICITATION, address, own), nonce(own)].concat();
    let socket = icmp_socket(interface)?;
    // To hear whoever asks the same.
    socket.join_multicast_v6(&listeners, interface.index)?;
    ask(&socket, &question, &to, |packet| {
        let rival = || solicitor(packet, address, own).filter(|_| or_wants);
        advertiser(packet, address).or_else(rival).filter(|mac| *mac != own && !here.contains(mac))
    })
    .map(|owner| owner.map(|mac| (mac, own)))
}

/// Sends `question` a few times, until `find` has the MAC address in an answer.
fn ask(
    socket: &Socket,
    question: &[u8],
    to: &SockAddr,
    find: impl Fn(&[u8]) -> Option<[u8; 6]>,
) -> io::Result<Option<[u8; 6]>> {
    for _ in 0..PROBES {
        socket.send_to(question, to)?;
        let end = Instant::now() + PROBE_WAIT;
        while let Some(left) = end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) {
            socket.set_read_timeout(Some(left))?;
            let mut packet = [0; 64];
            let mut reader = socket;
            match reader.read(&mut packet) {
                Ok(length) => {
                    if let Some(owner) = find(&packet[..length]) {
                        return Ok(Some(owner));
                    }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(None)
}

/// Tells the network that this machine has the address now (RFC 5227).
fn announce_v4(address: Ipv4Addr, interface: &Interface) -> io::Result<()> {
    let (socket, own) = arp_socket(interface)?;
    let packet = arp_packet(ARP_REQUEST, own, address, address);
    socket.send_to(&packet, &link_address(interface, BROADCAST)).map(drop)
}

const SOLICITATION: u8 = 135;
const ADVERTISEMENT: u8 = 136;
/// The option of an advertisement with the MAC address of the one that has the
/// address, in units of 8 bytes.
const TARGET_LINK_ADDRESS: [u8; 2] = [2, 1];
/// The same of a question, for the one that asks.
const SOURCE_LINK_ADDRESS: [u8; 2] = [1, 1];

/// A question for an address, or an advertisement that nobody asked for
/// (RFC 4861). The kernel adds the checksum.
fn neighbor_message(kind: u8, address: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let (flags, option) = match kind {
        ADVERTISEMENT => (0x20, TARGET_LINK_ADDRESS), // override what others know
        _ => (0, SOURCE_LINK_ADDRESS),
    };
    [&[kind, 0, 0, 0, flags, 0, 0, 0][..], &address.octets(), &option, &mac].concat()
}

/// The machine that says that it has `address`; zeros if it leaves out its MAC
/// address.
fn advertiser(packet: &[u8], address: Ipv6Addr) -> Option<[u8; 6]> {
    let is_answer = *packet.first()? == ADVERTISEMENT && packet.get(8..24)? == address.octets();
    let option = packet.get(24..32).filter(|option| option[..2] == TARGET_LINK_ADDRESS);
    is_answer.then(|| option.and_then(|option| option[2..].try_into().ok()).unwrap_or_default())
}

/// Marks a question of somebody who wants the address and not of a device that
/// looks for its owner. Linux does the same when it looks for duplicates (RFC 7527).
const NONCE: [u8; 2] = [14, 1];

fn nonce(mac: [u8; 6]) -> Vec<u8> {
    [&NONCE[..], &mac].concat()
}

/// As [`arp_rival`]. The MAC address is zeros for a device that leaves it out, as
/// those do that have no address yet.
fn solicitor(packet: &[u8], address: Ipv6Addr, own: [u8; 6]) -> Option<[u8; 6]> {
    let is_question = *packet.first()? == SOLICITATION && packet.get(8..24)? == address.octets();
    let (options, _) = packet.get(24..)?.as_chunks::<8>();
    let has_nonce = options.iter().any(|option| option[..2] == NONCE);
    let mac = options.iter().find(|option| option[..2] == SOURCE_LINK_ADDRESS);
    let mac = mac.and_then(|option| option[2..].try_into().ok()).unwrap_or_default();
    (is_question && has_nonce && mac < own).then_some(mac)
}

fn icmp_socket(interface: &Interface) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    // Others ignore such a message if a router could have passed it on.
    socket.set_multicast_hops_v6(255)?;
    socket.set_multicast_if_v6(interface.index)?;
    Ok(socket)
}

fn announce_v6(address: Ipv6Addr, interface: &Interface) -> io::Result<()> {
    let all_nodes = SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, interface.index);
    let (_, own) = arp_socket(interface)?;
    let message = neighbor_message(ADVERTISEMENT, address, own);
    icmp_socket(interface)?.send_to(&message, &all_nodes.into()).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(interface: &str, address: &str, prefix: u8, up: bool) -> InterfaceAddress {
        InterfaceAddress { interface: interface.into(), address: ip(address), prefix, index: 7, up }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_shared_address_belongs_to_the_interface_of_its_network() {
        let addresses = [
            own("lo", "127.0.0.1", 8, true),
            own("wan", "198.51.100.2", 24, true),
            own("old", "10.0.0.2", 24, false),
            own("br-lan", "10.0.0.1", 24, true),
            own("br-lan", "fd00::1", 64, true),
            own("br-lan", "fe80::1", 64, true),
            own("br-lan", "10.0.0.54", 32, true),
        ];
        for (address, expected) in [
            ("10.0.0.53", Ok("br-lan")),
            ("fd00::53", Ok("br-lan")),
            // Even one that looks like a shared address.
            ("10.0.0.54", Err("belongs to this machine already")),
            ("10.0.0.1", Err("belongs to this machine already")),
            ("10.0.0.0", Err("stands for a whole network")),
            ("10.0.0.255", Err("stands for a whole network")),
            ("::ffff:10.0.0.53", Err("expected: a private one")),
            ("10.0.1.53", Err("no interface of this machine")),
            ("198.51.100.53", Err("expected: a private one")),
            ("127.0.0.53", Err("expected: a private one")),
            ("fe80::53", Err("expected: a private one")),
            ("169.254.1.1", Err("expected: a private one")),
        ] {
            let found = interface_for(ip(address), &addresses);
            let is_expected = match (&found, expected) {
                (Ok(interface), Ok(name)) => interface.name == name && interface.index == 7,
                (Err(error), Err(words)) => error.contains(words),
                _ => false,
            };
            assert!(is_expected, "{address}: {found:?} | expected: {expected:?}");
        }
    }

    #[test]
    fn packets_have_the_bytes_of_their_standards() {
        let (mac, address) = ([2, 0, 0, 0, 0, 9], Ipv4Addr::new(10, 0, 0, 53));
        let packet = arp_packet(ARP_REQUEST, mac, address, address);
        let expected =
            [0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 9, 10, 0, 0, 53, 0, 0, 0, 0, 0, 0, 10, 0, 0, 53];
        assert_eq!(packet, expected);
        assert_eq!(arp_owner(&packet, address), Some(mac));
        assert_eq!(arp_owner(&packet, Ipv4Addr::new(10, 0, 0, 54)), None, "another address");
        assert_eq!(arp_owner(&packet[..17], address), None, "cut off");
        let (lower, higher) = ([2, 0, 0, 0, 0, 8], [2, 0, 0, 0, 0, 10]);
        let probe = arp_packet(ARP_REQUEST, mac, Ipv4Addr::UNSPECIFIED, address);
        assert_eq!(arp_rival(&probe, address, higher), Some(mac));
        assert_eq!(arp_rival(&probe, address, lower), None, "the other one gives way");
        assert_eq!(arp_rival(&probe, address, mac), None, "its own probe");
        assert_eq!(arp_rival(&probe, Ipv4Addr::new(10, 0, 0, 54), higher), None, "another address");
        assert_eq!(arp_rival(&packet, address, higher), None, "not a probe");
        let advertisement = neighbor_message(ADVERTISEMENT, ip_v6("fd00::53"), mac);
        assert_eq!(advertisement[..8], [136, 0, 0, 0, 0x20, 0, 0, 0]);
        assert_eq!(advertisement[8..24], ip_v6("fd00::53").octets());
        assert_eq!(advertisement[24..], [2, 1, 2, 0, 0, 0, 0, 9]);
        assert_eq!(advertiser(&advertisement, ip_v6("fd00::53")), Some(mac));
        assert_eq!(advertiser(&advertisement[..24], ip_v6("fd00::53")), Some([0; 6]), "without its MAC");
        assert_eq!(advertiser(&advertisement, ip_v6("fd00::54")), None, "another address");
        let solicitation = neighbor_message(SOLICITATION, ip_v6("fd00::53"), mac);
        assert_eq!(solicitation[..8], [135, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(solicitation[24..], [1, 1, 2, 0, 0, 0, 0, 9]);
        assert_eq!(advertiser(&solicitation, ip_v6("fd00::53")), None, "a question");
        let rival = [solicitation.clone(), nonce(mac)].concat();
        assert_eq!(solicitor(&rival, ip_v6("fd00::53"), higher), Some(mac));
        assert_eq!(solicitor(&rival, ip_v6("fd00::53"), lower), None, "the other one gives way");
        assert_eq!(solicitor(&rival, ip_v6("fd00::53"), mac), None, "its own question");
        assert_eq!(solicitor(&rival, ip_v6("fd00::54"), higher), None, "another address");
        assert_eq!(solicitor(&solicitation, ip_v6("fd00::53"), higher), None, "a device that looks for it");
        let without_mac = [&solicitation[..24], &nonce(mac)].concat();
        assert_eq!(solicitor(&without_mac, ip_v6("fd00::53"), higher), Some([0; 6]));
    }

    fn ip_v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    fn run(arguments: &str) -> String {
        let done = std::process::Command::new("ip").args(arguments.split(' ')).output().unwrap();
        assert!(done.status.success(), "ip {arguments}: {}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8_lossy(&done.stdout).into_owned()
    }

    #[test]
    #[ignore = "needs a network namespace of its own: unshare -rn <tests> --ignored"]
    fn addresses_are_held_renewed_and_released() {
        let real: Vec<_> =
            interfaces::addresses().unwrap().into_iter().filter(|a| !a.address.is_loopback()).collect();
        assert!(real.is_empty(), "addresses: {real:?} | expected: a network namespace without any");
        run("link add shared0 type veth peer name shared1");
        for interface in ["shared0", "shared1"] {
            run(&format!("link set {interface} up"));
        }
        run("address add 10.9.0.1/24 dev shared0");
        run("address add fd09::1/64 dev shared0 nodad");
        let shared = [ip("10.9.0.53"), ip("fd09::53")];
        let held = || {
            let all = interfaces::addresses().unwrap();
            shared.map(|address| all.iter().any(|a| a.address == address && a.interface == "shared0"))
        };
        let mut holder = AddressHolder::default();
        assert_eq!(holder.hold(&shared), []);
        assert_eq!(held(), [true, true], "after the first time");
        for address in shared {
            std::net::UdpSocket::bind((address, 0)).expect("the address works at once");
        }
        // Another interface of this machine answers for them as well.
        run("address add 10.9.0.2/24 dev shared1");
        run("link set shared1 address 02:00:00:00:00:00");
        for held in &mut holder.held {
            (held.renewed, held.checked) = (held.renewed - CHECK_AFTER, held.checked - CHECK_AFTER);
        }
        assert_eq!(holder.hold(&shared), [], "expected: its own answer does not count");
        run("address delete 10.9.0.2/24 dev shared1");
        let shown = run("address show dev shared0");
        assert!(shown.contains("valid_lft 10sec") || shown.contains("valid_lft 9sec"), "{shown}");
        let to_send =
            |holder: &AddressHolder| holder.held.iter().map(|h| h.announcements).collect::<Vec<_>>();
        while to_send(&holder) != [0, 0] {
            assert_eq!(holder.hold(&shared), []);
        }
        holder.announce();
        assert_eq!(to_send(&holder), [ANNOUNCEMENTS; 2], "after another machine had them, too");
        holder.held.iter_mut().for_each(|held| held.renewed -= RENEW_AFTER);
        assert_eq!(holder.hold(&shared), []);
        assert_eq!(holder.hold(&shared[..1]), []);
        assert_eq!(held(), [true, false], "after one is no longer wanted");
        holder.expire();
        assert_eq!(held(), [true, false], "asked for a moment ago");
        holder.asked = holder.asked.map(|asked| asked - PATIENCE * 2);
        holder.expire();
        assert_eq!(held(), [false, false], "after nobody asked for a while");

        // One of this machine, or of a daemon that was killed: it is left alone.
        change(NEW_ADDRESS, ADD, shared[0], holder_index()).unwrap();
        let error = holder.hold(&shared[..1]).remove(0).1;
        assert!(error.contains("belongs to this machine already"), "{error}");
        assert_eq!(holder.hold(&[]), []);
        assert_eq!(held(), [true, false], "an address that the holder did not add");
        change(DELETE_ADDRESS, 0, shared[0], holder_index()).unwrap();
        assert_eq!(holder.hold(&shared[..1]), []);

        // The interface is made anew, as when a bridge is reconfigured.
        run("link delete shared0");
        run("link add shared0 type veth peer name shared1");
        for interface in ["shared0", "shared1"] {
            run(&format!("link set {interface} up"));
        }
        run("address add 10.9.0.1/24 dev shared0");
        run("address add fd09::1/64 dev shared0 nodad");
        holder.held[0].renewed -= RENEW_AFTER;
        assert_eq!(holder.hold(&shared[..1]), []);
        assert_eq!(held(), [true, false], "on the new interface");
        // It leaves the network.
        run("address delete 10.9.0.1/24 dev shared0");
        holder.held[0].renewed -= RENEW_AFTER;
        let error = holder.hold(&shared[..1]).remove(0).1;
        assert!(error.contains("no interface of this machine"), "{error}");
        assert_eq!(held(), [false, false], "without the network");
        run("address add 10.9.0.1/24 dev shared0");
        holder.refused.clear();
        assert_eq!(holder.hold(&shared[..1]), []);
        drop(holder);
        assert_eq!(held(), [false, false], "after the end");

        // Another machine has the address.
        let mut holder = AddressHolder::default();
        let mut other = std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap();
        let inside = |arguments: &str| {
            let enter = format!("-t {} -n ip {arguments}", other.id());
            let done = std::process::Command::new("nsenter").args(enter.split(' ')).status().unwrap();
            assert!(done.success(), "nsenter {enter}");
        };
        // The namespace is there once it is another one than this.
        let namespace = |process: &str| std::fs::read_link(format!("/proc/{process}/ns/net")).ok();
        while namespace(&other.id().to_string()) == namespace("self") {
            std::thread::sleep(Duration::from_millis(5));
        }
        run(&format!("link set shared1 netns {}", other.id()));
        inside("address add 10.9.0.53/24 dev shared1");
        inside("link set shared1 up");
        inside("address add fd09::53/64 dev shared1 nodad");
        std::thread::sleep(Duration::from_millis(100));
        let error = holder.hold(&shared[1..]).remove(0).1;
        assert!(error.contains("fd09::53 is in use by") && !error.contains("00:00:00:00"), "{error}");
        inside("address delete fd09::53/64 dev shared1");
        holder.refused.clear();
        assert_eq!(holder.hold(&shared[1..]), [], "after the other machine released it");
        let error = holder.hold(&shared[..1]).remove(0).1;
        assert!(error.contains("10.9.0.53 is in use by"), "{error}");
        inside("address delete 10.9.0.53/24 dev shared1");
        let started = Instant::now();
        assert_eq!(holder.hold(&shared[..1]), [(shared[0], error)], "the network was asked a moment ago");
        assert!(started.elapsed() < PROBE_WAIT, "{:?}", started.elapsed());
        holder.refused[0].1 -= RETRY_AFTER;
        assert_eq!(holder.hold(&shared[..1]), [], "after the other machine released it");

        // The other one takes them as well, as after the network was in two parts.
        assert_eq!(holder.hold(&shared), []);
        for (address, device) in [("10.9.0.53/24", "shared1"), ("fd09::53/64", "shared1 nodad")] {
            inside(&format!("address add {address} dev {device}"));
        }
        let mut look = |mac: &str| {
            inside(&format!("link set shared1 address {mac}"));
            std::thread::sleep(Duration::from_millis(100));
            holder.refused.clear();
            for held in &mut holder.held {
                (held.renewed, held.checked) = (held.renewed - CHECK_AFTER, held.checked - CHECK_AFTER);
            }
            holder.hold(&shared).len()
        };
        assert_eq!(look("fe:ff:ff:ff:ff:ff"), 0, "expected: the lower MAC address keeps them");
        assert_eq!(look("02:00:00:00:00:00"), 2, "expected: the higher MAC address gives way");
        drop(holder);
        other.kill().unwrap();
        other.wait().unwrap();
    }

    fn holder_index() -> u32 {
        interfaces::addresses().unwrap().into_iter().find(|a| a.interface == "shared0").unwrap().index
    }
}
