//! Address selectors shared by listeners, access lists and device matching.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// Turns `::ffff:a.b.c.d` into `a.b.c.d`, so one rule covers both forms.
pub fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Loopback, RFC 1918, link-local and IPv6 unique-local addresses.
pub fn is_private(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Addresses with which a public name can lead a browser to devices of the
/// local network. `0.0.0.0` and `::` reach the browser's own machine, and
/// `64:ff9b::/96` is the way to an IPv4 address through NAT64. Tailscale has its
/// devices in `100.64.0.0/10`, and its IPv6 addresses are unique-local.
pub fn is_internal(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => is_private(ip) || matches!(v4.octets(), [0, ..] | [100, 64..=127, ..]),
        IpAddr::V6(v6) => match v6.segments() {
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                is_internal(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)).into())
            }
            _ => is_private(ip) || v6.is_unspecified(),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn host(address: IpAddr) -> Self {
        let address = canonical(address);
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Self { address, prefix }
    }

    /// The same network, written without the bits of one host in it.
    pub fn network(self) -> Self {
        let zeros = |bits: u32| bits - u32::from(self.prefix).min(bits);
        let address = match self.address {
            IpAddr::V4(v4) => {
                let mask = u32::MAX.checked_shl(zeros(32)).unwrap_or(0);
                Ipv4Addr::from(u32::from(v4) & mask).into()
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX.checked_shl(zeros(128)).unwrap_or(0);
                Ipv6Addr::from(u128::from(v6) & mask).into()
            }
        };
        Self { address, ..self }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        Self { address: canonical(ip), ..*self }.network() == self.network()
    }
}

/// The addresses that one device can choose from: a whole /64 of IPv6. Limits
/// for a client count for all of them.
pub fn household(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(_) => Cidr { address: client, prefix: 64 }.network().address,
        v4 => v4,
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid =
            || format!("invalid network: {text:?} | expected: an IP address or CIDR such as 192.168.1.0/24");
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().map_err(|_| invalid())?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.trim().parse::<u8>().map_err(|_| invalid())?,
            None => max,
        };
        if prefix > max {
            return Err(invalid());
        }
        // `contains` sees clients like `::ffff:192.0.2.1` as IPv4.
        match canonical(address) {
            v4 @ IpAddr::V4(_) if address.is_ipv6() && prefix >= 96 => {
                Ok(Self { address: v4, prefix: prefix - 96 })
            }
            _ => Ok(Self { address, prefix }),
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Which clients a listener answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    /// Loopback, private, link-local and unique-local ranges.
    Private,
    /// Networks directly attached to this machine, including public IPv6.
    OnLink,
    Any,
    Cidr(Cidr),
}

impl Network {
    /// `on_link` are the networks attached to this machine; loopback counts as
    /// one of them.
    pub fn contains(&self, ip: IpAddr, on_link: impl IntoIterator<Item = Cidr>) -> bool {
        match self {
            Self::Private => is_private(ip),
            Self::OnLink => ip.is_loopback() || on_link.into_iter().any(|net| net.contains(ip)),
            Self::Any => true,
            Self::Cidr(net) => net.contains(ip),
        }
    }
}

impl FromStr for Network {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        Ok(match text {
            "private" => Self::Private,
            "onlink" => Self::OnLink,
            "any" => Self::Any,
            other => Self::Cidr(other.parse().map_err(|_| {
                format!("invalid network: {text:?} | expected: \"private\", \"onlink\", \"any\", an IP address or a CIDR")
            })?),
        })
    }
}

/// Where a listener binds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BindTarget {
    /// `127.0.0.1` and `::1` only.
    Localhost,
    /// Every address present on loopback interfaces.
    Loopback,
    /// Every private address of non-loopback interfaces, followed as it changes.
    Lan,
    /// Wildcard sockets: `0.0.0.0` and `[::]`.
    All,
    /// Every address of the named interface, followed as it changes.
    Interface(String),
    Address(IpAddr),
}

impl BindTarget {
    /// Whether the resolved addresses can change while the server runs.
    pub fn is_dynamic(&self) -> bool {
        matches!(self, Self::Loopback | Self::Lan | Self::Interface(_))
    }
}

impl FromStr for BindTarget {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Ok(match text {
            "localhost" => Self::Localhost,
            "loopback" => Self::Loopback,
            "lan" => Self::Lan,
            "all" => Self::All,
            _ => match text.strip_prefix("if:") {
                Some(name) if !name.trim().is_empty() => Self::Interface(name.trim().to_owned()),
                _ => Self::Address(text.parse().map_err(|_| {
                    format!("invalid bind target: {text:?} | expected: \"localhost\", \"loopback\", \"lan\", \"all\", \"if:<name>\" or an IP address")
                })?),
            },
        })
    }
}

/// One address on one interface, as reported by the operating system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface: String,
    pub address: IpAddr,
    pub prefix: u8,
    pub index: u32,
    pub up: bool,
}

/// A socket address to listen on. `scope` is set for IPv6 link-local addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub scope: u32,
}

/// Resolves bind targets against the current interfaces. Pure, so the
/// behaviour on any machine can be tested here.
pub fn resolve_bind(targets: &[BindTarget], interfaces: &[InterfaceAddress]) -> Vec<Endpoint> {
    let fixed = |ip: IpAddr| Endpoint { ip, scope: 0 };
    let on_interface = |i: &InterfaceAddress| Endpoint {
        ip: i.address,
        scope: match i.address {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => i.index,
            _ => 0,
        },
    };
    let mut endpoints = Vec::new();
    for target in targets {
        match target {
            BindTarget::Localhost => endpoints
                .extend([fixed(IpAddr::V4(Ipv4Addr::LOCALHOST)), fixed(IpAddr::V6(Ipv6Addr::LOCALHOST))]),
            BindTarget::All => endpoints
                .extend([fixed(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), fixed(IpAddr::V6(Ipv6Addr::UNSPECIFIED))]),
            BindTarget::Address(ip) => {
                // A link-local literal needs the interface it lives on.
                let known = interfaces.iter().find(|i| i.address == *ip);
                endpoints.push(known.map_or_else(|| fixed(*ip), on_interface));
            }
            BindTarget::Loopback => endpoints
                .extend(interfaces.iter().filter(|i| i.up && i.address.is_loopback()).map(on_interface)),
            BindTarget::Lan => endpoints.extend(
                interfaces
                    .iter()
                    .filter(|i| i.up && !i.address.is_loopback() && is_private(i.address))
                    .map(on_interface),
            ),
            BindTarget::Interface(name) => {
                endpoints.extend(interfaces.iter().filter(|i| i.up && i.interface == *name).map(on_interface))
            }
        }
    }
    // A wildcard socket already covers every address of its family.
    let wildcard_v4 = endpoints.iter().any(|e| e.ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let wildcard_v6 = endpoints.iter().any(|e| e.ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    endpoints.retain(|e| e.ip.is_unspecified() || !(if e.ip.is_ipv4() { wildcard_v4 } else { wildcard_v6 }));
    endpoints.sort();
    endpoints.dedup();
    endpoints
}

/// A network interface name as Linux allows it, without characters that mean
/// something in a firewall script, which such names go into.
pub fn is_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

/// Whether a list location is downloaded; otherwise it is the path of a file.
pub fn is_web_address(location: &str) -> bool {
    let scheme = location.split_once("://").map(|(scheme, _)| scheme);
    scheme.is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
}

/// An address without its user and password, for errors and logs. Also for
/// text that is no valid address, so it may leave out more than the login.
pub fn without_login(url: &str) -> String {
    let Some((before, rest)) = url.rsplit_once('@') else { return url.to_owned() };
    let kept = before.find("//").map_or(0, |at| at + 2);
    format!("{}{rest}", &before[..kept])
}

/// Parses `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.split([':', '-']);
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_lose_their_login() {
        for (url, expected) in [
            ("https://ana:secret@a.example/y", "https://a.example/y"),
            ("//ana:sec ret@a.example/y", "//a.example/y"),
            ("htps:ana:secret@a.example", "a.example"),
            ("https://ana:p@ss@a.example", "https://a.example"),
            ("https://a.example/list", "https://a.example/list"),
        ] {
            assert_eq!(without_login(url), expected, "{url}");
        }
    }

    fn interface(name: &str, address: &str, index: u32) -> InterfaceAddress {
        InterfaceAddress {
            interface: name.into(),
            address: address.parse().unwrap(),
            prefix: 24,
            index,
            up: true,
        }
    }

    #[test]
    fn internal_addresses() {
        for ip in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b::0.0.0.0",
            "100.64.0.0",
            "100.127.255.255",
            "fd7a:115c:a1e0::1",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip} is public | expected: internal");
        }
        for ip in [
            "9.9.9.9",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.0",
            "2620:fe::fe",
            "::ffff:9.9.9.9",
            "64:ff9b::9.9.9.9",
        ] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip} is internal | expected: public");
        }
    }

    #[test]
    fn a_network_is_written_without_host_bits() {
        for (text, expected) in [
            ("192.168.1.77/24", "192.168.1.0/24"),
            ("2001:db8:0:1:aaaa::5/64", "2001:db8:0:1::/64"),
            ("203.0.113.7", "203.0.113.7/32"),
            ("203.0.113.7/0", "0.0.0.0/0"),
            ("2001:db8::1/0", "::/0"),
        ] {
            let network = text.parse::<Cidr>().unwrap().network().to_string();
            assert_eq!(network, expected, "{text}");
        }
    }

    #[test]
    fn mapped_networks_are_for_ipv4() {
        for (text, inside, outside) in [
            ("::ffff:192.0.2.1", "192.0.2.1", "192.0.2.2"),
            ("::ffff:192.0.2.0/120", "::ffff:192.0.2.9", "192.0.3.9"),
        ] {
            let network: Cidr = text.parse().unwrap();
            assert!(network.contains(inside.parse().unwrap()), "{text} has no {inside}");
            assert!(!network.contains(outside.parse().unwrap()), "{text} has {outside}");
        }
    }

    #[test]
    fn network_rules() {
        let allows = |rule: &str, ip: &str, on_link: &[Cidr]| {
            rule.parse::<Network>().unwrap().contains(ip.parse().unwrap(), on_link.iter().copied())
        };
        let attached = ["2001:db8::/64".parse().unwrap()];
        assert!(allows("private", "192.168.1.1", &[]) && !allows("private", "2001:db8::1", &attached));
        assert!(allows("onlink", "127.0.0.1", &[]) && allows("onlink", "2001:db8::1", &attached));
        assert!(!allows("onlink", "192.168.1.1", &attached));
        assert!(allows("any", "203.0.113.1", &[]));
        assert!(allows("10.0.0.0/8", "10.1.2.3", &[]) && !allows("10.0.0.0/8", "11.0.0.1", &[]));
    }

    #[test]
    fn interface_names() {
        for name in ["br-lan", "eth0.2", "wg_0", "veth@if2", "a-name-15-chars"] {
            assert!(is_interface_name(name), "{name:?} | expected: accepted");
        }
        for name in ["", "a-name-of-16-chs", "a b", "a\"b", "a;b"] {
            assert!(!is_interface_name(name), "{name:?} | expected: refused");
        }
    }

    fn machine() -> Vec<InterfaceAddress> {
        vec![
            interface("lo", "127.0.0.1", 1),
            interface("lo", "::1", 1),
            interface("eth0", "192.168.1.10", 2),
            interface("eth0", "fe80::10", 2),
            interface("eth0", "2001:db8::10", 2),
            interface("wg0", "10.8.0.1", 3),
            interface("wan", "203.0.113.7", 4),
        ]
    }

    fn resolve(targets: &[&str]) -> Vec<String> {
        let targets: Vec<_> = targets.iter().map(|t| t.parse().unwrap()).collect();
        resolve_bind(&targets, &machine())
            .into_iter()
            .map(|e| if e.scope == 0 { e.ip.to_string() } else { format!("{}%{}", e.ip, e.scope) })
            .collect()
    }

    #[test]
    fn lan_excludes_public_and_loopback_addresses() {
        assert_eq!(resolve(&["lan"]), ["10.8.0.1", "192.168.1.10", "fe80::10%2"]);
    }

    #[test]
    fn targets_combine_without_duplicates() {
        assert_eq!(
            resolve(&["localhost", "loopback", "if:eth0", "192.168.1.10"]),
            ["127.0.0.1", "192.168.1.10", "::1", "2001:db8::10", "fe80::10%2"]
        );
    }

    #[test]
    fn wildcard_absorbs_specific_addresses_of_its_family_only() {
        assert_eq!(resolve(&["all", "lan"]), ["0.0.0.0", "::"]);
        assert_eq!(resolve(&["0.0.0.0", "if:eth0"]), ["0.0.0.0", "2001:db8::10", "fe80::10%2"]);
    }

    #[test]
    fn invalid_bind_target_names_value_and_shape() {
        let error = "eth0".parse::<BindTarget>().unwrap_err();
        assert!(error.contains("\"eth0\"") && error.contains("if:<name>"), "{error}");
        assert!("if:".parse::<BindTarget>().is_err());
    }

    #[test]
    fn a_household_is_one_address_or_a_64() {
        for (client, expected) in [("192.168.1.7", "192.168.1.7"), ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::")]
        {
            assert_eq!(household(client.parse().unwrap()).to_string(), expected, "household of {client}");
        }
    }

    #[test]
    fn cidr_matches_both_families_and_mapped_addresses() {
        let net: Cidr = "192.168.1.0/24".parse().unwrap();
        assert!(net.contains("192.168.1.200".parse().unwrap()));
        assert!(net.contains("::ffff:192.168.1.200".parse().unwrap()));
        assert!(!net.contains("192.168.2.1".parse().unwrap()));
        assert!(!net.contains("fd00::1".parse().unwrap()));
        assert!("::/0".parse::<Cidr>().unwrap().contains("2001:db8::1".parse().unwrap()));
        assert!("0.0.0.0/0".parse::<Cidr>().unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
    }

    #[test]
    fn mac_accepts_both_separators() {
        let mac = parse_mac("AA-bb-cc-dd-ee-0f").unwrap();
        assert_eq!(format_mac(mac), "aa:bb:cc:dd:ee:0f");
        for bad in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "a:b:c:d:e:f", "zz:bb:cc:dd:ee:ff"] {
            assert!(parse_mac(bad).is_none(), "{bad}");
        }
    }
}
