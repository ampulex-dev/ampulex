//! What means something else on the second instance than on the first.

use ampulex_protocol::config::{Config, UpstreamConfig, UpstreamUrl};
use std::net::IpAddr;

/// Settings of the first instance as the second one can use them. `first` is
/// where the second reaches it, and `has_quic` what this build can do.
pub fn fit(mut config: Config, first: IpAddr, has_quic: bool) -> Config {
    // Both on one machine: its own address is the same for both.
    let away = (!first.is_loopback()).then(|| first.to_canonical());
    let moved = |address: &mut String| {
        if let Some(away) = away
            && is_loopback(address)
        {
            *address = away.to_string();
        }
    };
    config.dns.bootstrap.iter_mut().for_each(moved);
    for upstream in config.dns.pool.iter_mut().flat_map(|pool| &mut pool.upstreams) {
        let mut detail = upstream.detail();
        let Ok(mut url) = detail.url.parse::<UpstreamUrl>() else { continue };
        // A server of the first machine, such as the dnsmasq of a router.
        moved(&mut url.host);
        detail.addresses.iter_mut().for_each(moved);
        if url.scheme == "quic" && !has_quic {
            // Servers with the one have the other, under the same name and port.
            url.scheme = "tls";
        }
        if detail.url.parse().as_ref() != Ok(&url) {
            detail.url = url.to_string();
        }
        if detail != upstream.detail() {
            *upstream = match upstream {
                UpstreamConfig::Url(_) => UpstreamConfig::Url(detail.url),
                UpstreamConfig::Detail(_) => UpstreamConfig::Detail(detail),
            };
        }
    }
    config
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|address| address.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::{PoolConfig, Strategy, UpstreamDetail};

    fn upstreams(urls: &[&str]) -> Config {
        let mut config = Config::default();
        let upstreams = urls.iter().map(|&url| UpstreamConfig::Url(url.into())).collect();
        config.dns.pool =
            vec![PoolConfig { name: "main".into(), strategy: Strategy::Hedged, upstreams, fallback: None }];
        config
    }

    #[test]
    fn a_server_on_the_first_machine_is_asked_there() {
        let mut config = upstreams(&["udp://127.0.0.1:54", "[::1]:54", "tcp://localhost", "udp://10.0.0.9"]);
        let pinned = ["127.0.0.1", "9.9.9.9"].map(String::from).to_vec();
        let detail = UpstreamDetail { url: "tls://dns.example".into(), addresses: pinned.clone(), weight: 3 };
        config.dns.pool[0].upstreams.push(UpstreamConfig::Detail(detail.clone()));
        config.dns.bootstrap = pinned;
        assert_eq!(fit(config.clone(), "127.0.0.1".parse().unwrap(), true), config, "on one machine");

        let fitted = fit(config.clone(), "192.168.1.1".parse().unwrap(), true);
        let expected =
            ["udp://192.168.1.1:54", "udp://192.168.1.1:54", "tcp://192.168.1.1:53", "udp://10.0.0.9"];
        let addresses = ["192.168.1.1", "9.9.9.9"].map(String::from).to_vec();
        let mut expected = upstreams(&expected);
        expected.dns.pool[0]
            .upstreams
            .push(UpstreamConfig::Detail(UpstreamDetail { addresses: addresses.clone(), ..detail }));
        expected.dns.bootstrap = addresses;
        assert_eq!(fitted, expected);
        assert_eq!(fitted.validate(), []);

        let fitted = fit(config, "fd00::1".parse().unwrap(), true);
        assert_eq!(fitted.dns.pool[0].upstreams[0], UpstreamConfig::Url("udp://[fd00::1]:54".into()));
        assert_eq!(fitted.validate(), []);
    }

    #[test]
    fn a_build_without_quic_uses_tls() {
        let config = upstreams(&["quic://dns.example", "quic://dns.example:8853", "https://dns.example/id"]);
        let first = "192.168.1.1".parse().unwrap();
        assert_eq!(fit(config.clone(), first, true), config);
        let expected = ["tls://dns.example:853", "tls://dns.example:8853", "https://dns.example/id"];
        assert_eq!(fit(config, first, false), upstreams(&expected));
        assert_eq!(fit(Config::default(), first, false), Config::default());
    }
}
