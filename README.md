# Tipiti

A small, self-hosted filter for a whole network. Tipiti answers DNS queries, blocks ads and trackers with ordinary filter
lists, and has a control panel for every setting. An optional proxy filters connections and, on devices you choose,
inspects HTTPS to block single URLs, hide page elements and run scriptlets.

Everything is one program. DNS needs about 15 MB of memory with 200,000 blocked domains, and nothing you leave off runs.
[Compared with AdGuard Home, Pi-hole, Blocky and other proxies](docs/comparison.md), it needs the least memory and CPU in
almost every measurement.

## Start

The [releases](https://github.com/tipiti-dev/tipiti/releases) have programs for Linux on x86-64 and ARM64 and for Windows.
Until the first one is published, [build Tipiti yourself](#build).

**Linux with systemd**: extract the archive, then in its directory:

```sh
sudo ./install.sh
sudo journalctl -u tipitid | grep setup
```

If the machine has a firewall, let the network reach DNS and the panel. With firewalld, as on Fedora:

```sh
sudo firewall-cmd --permanent --add-service=dns --add-port=8053/tcp
sudo firewall-cmd --reload
```

**Docker**

```sh
docker run -d --name tipiti --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 -p 8080-8082:8080-8082 \
  -v tipiti-config:/etc/tipiti -v tipiti-data:/var/lib ghcr.io/tipiti-dev/tipiti
docker logs tipiti
```

If port 53 is already in use, as on Ubuntu and Fedora, where systemd-resolved listens on 127.0.0.53, publish it on the
address of the server only: `-p 192.168.1.2:53:53/udp -p 192.168.1.2:53:53/tcp`.

**Windows**, as a service: extract the archive, then in its directory, in a terminal of an administrator:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

To only try it, run `tipitid.exe` in a terminal. Configuration and data are in `C:\ProgramData\Tipiti`.

**OpenWrt**: the package in [`packaging/openwrt`](packaging/openwrt/tipiti) contains DNS, lists, API and command line, and
`tipiti-panel` adds the panel. By default dnsmasq keeps port 53. For policies per device, [give Tipiti that port](docs/configuration.md#openwrt).

To check a download, `gh attestation verify <file> --repo tipiti-dev/tipiti` shows that this repository built it.

The daemon prints an address with a one-time token. Open it, choose a password, and point your router's DHCP settings or a
device at the server's address. The panel's certificate is self-signed, so browsers warn once.

## What it does

- **DNS upstreams** over UDP, TCP, TLS, HTTPS and QUIC, in pools with five strategies. By default the best upstream is
  asked first and a second one only when it is unusually slow. Domains can have their own pool that is never left.
- **Lists** in hosts, domain and AdBlock syntax. Every blocked query shows the list and rule responsible.
- **Encrypted DNS for devices**, off by default: DNS over TLS and DNS over HTTPS. See
  [docs/configuration.md](docs/configuration.md#encrypted-queries).
- **Policies per device**, by address, network or MAC address.
- **Listening** on loopback, the local network, everything, or chosen interfaces and addresses. It follows address changes.
- **Limits** for every cache, log and queue, with current use beside each one in the panel.
- **Proxy**, off by default: an explicit proxy with automatic configuration, or transparent on a Linux router. A page for
  devices to install the certificate comes with it. See [docs/proxy.md](docs/proxy.md).
- **API** with an [OpenAPI description](crates/tipiti-protocol/openapi.json), and the `tipiti` command. Live logs and
  statistics need no extra service.

| Level | Filters by | Needs on the device |
|---|---|---|
| `dns` | Domain | DNS setting, usually through DHCP |
| `connection` | Server name of proxied connections | Proxy setting, or a router in transparent mode |
| `inspect` | URL, page elements, scriptlets | The same, and the certificate of this server |

The configuration is one TOML file, by default `/etc/tipiti/tipiti.toml`. The panel edits the same file and keeps your
comments. [docs/configuration.md](docs/configuration.md) lists every setting.

## Build

Needs Rust and, for the panel, [Bun](https://bun.sh).

```sh
cd ui && bun install && bun run build && cd ..
cargo build --release -p tipitid -p tipiti-cli
```

The installers take the directory with the programs: `sudo packaging/systemd/install.sh target/release`, or
`packaging\windows\install.ps1 target\release`. The image is `docker build -f packaging/Dockerfile -t tipiti .`

`cargo build --release -p tipitid --no-default-features` leaves out the proxy, the panel and QUIC.
With `AWS_LC_SYS_NO_JITTER_ENTROPY=1` in the environment, as in the OpenWrt package, that build also starts with a tenth of
the CPU time, see "Randomness" in the [design decisions](docs/decisions.md).

## Documentation

- [Configuration](docs/configuration.md), with how to [back up and move](docs/configuration.md#back-up-and-move)
- [Proxy, certificate and transparent mode](docs/proxy.md)
- [Design decisions and dependencies](docs/decisions.md)
- [What is verified, and what is not yet](docs/acceptance.md)
- [Contributing](CONTRIBUTING.md) and [reporting security problems](SECURITY.md)

## The name

A *tipiti* is a long woven press that squeezes the poisonous juice out of grated cassava and leaves what is good to eat. It
is a technology of Indigenous peoples of the Amazon, who invented it and still make and use it. This project borrows the
name with respect and claims no part in that knowledge.

## License

[GPL-3.0](LICENSE). The `tipiti-protocol` crate, which describes the API, is MIT or Apache-2.0.
