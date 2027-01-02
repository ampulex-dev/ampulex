//! The page where devices install the certificate. Plain HTML over plain HTTP:
//! a device cannot trust our HTTPS before it is enrolled, and the page has to
//! work without JavaScript.

use crate::{
    connection::server_config,
    exchange::{escape, full, message},
    ipc::OtherProxy,
    origin::Body,
    state::{Shared, random_token},
};
use ampulex_platform::{activity::Watched, lock};
use ampulex_protocol::config::is_host_name;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::VecDeque,
    convert::Infallible,
    fmt::Write as _,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const TIMEOUT: Duration = Duration::from_secs(20);
const PAC: &str = include_str!("pac.js");
/// Bytes of names that the proxy configuration holds. Browsers limit its size,
/// and a name that is left out only goes to the proxy.
const PAC_NAMES: usize = 64 << 10;
const TRUSTED: &str = "<svg xmlns='http://www.w3.org/2000/svg' width='260' height='40'><rect width='260' height='40' rx='8' fill='#0a7a2f'/><text x='130' y='26' fill='#fff' font-family='system-ui' font-size='16' text-anchor='middle'>This browser trusts Ampulex</text></svg>";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Platform {
    Android,
    Ios,
    MacOs,
    Windows,
    Linux,
}

/// Addresses that are remembered for the trust test.
const PAGE_ADDRESSES: usize = 8;

/// The addresses under which the enrollment page was opened last. In a
/// container they differ from the one that a connection arrives at.
#[derive(Default)]
pub struct PageAddresses(Mutex<VecDeque<IpAddr>>);

impl PageAddresses {
    /// Notes the address in `host`, if it is one. Names arrive in the handshake.
    fn note(&self, host: &str) {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let Ok(address) = bare.parse::<IpAddr>() else { return };
        let address = address.to_canonical();
        let mut addresses = lock(&self.0);
        addresses.retain(|other| *other != address);
        addresses.push_front(address);
        addresses.truncate(PAGE_ADDRESSES);
    }

    /// Those and `local`, each once and in a fixed order.
    fn with(&self, local: IpAddr) -> Vec<IpAddr> {
        let mut all: Vec<_> = lock(&self.0).iter().copied().collect();
        all.push(local);
        all.sort_unstable();
        all.dedup();
        all
    }
}

/// Order matters: Android names Linux, and iPhones name Mac OS.
fn platform(user_agent: &str) -> Option<Platform> {
    [
        ("Android", Platform::Android),
        ("iPhone", Platform::Ios),
        ("iPad", Platform::Ios),
        ("Macintosh", Platform::MacOs),
        ("Windows", Platform::Windows),
        ("Linux", Platform::Linux),
        ("X11", Platform::Linux),
    ]
    .into_iter()
    .find(|(needle, _)| user_agent.contains(needle))
    .map(|(_, platform)| platform)
}

/// Host names come from the request and go into the page, so only plain ones pass.
fn safe_host(host: &str) -> Option<&str> {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let valid = |b: u8| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b);
    (!name.is_empty() && name.len() <= 253 && name.bytes().all(valid)).then_some(name)
}

fn respond(content_type: &'static str, body: impl Into<bytes::Bytes>) -> Response<Body> {
    let mut response = Response::new(full(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// Proxy settings for automatic configuration. `DIRECT` keeps devices online
/// when the proxy is down.
pub fn pac(shared: &Shared, host: &str) -> Response<Body> {
    let Some(host) = safe_host(host) else { return message(StatusCode::BAD_REQUEST, "Unknown host") };
    let settings = shared.settings.load();
    let port = settings.proxy_port;
    // A website can lead its own name here (DNS rebinding) and read the script
    // as part of itself, so only hosts of this network learn its names.
    let names = if is_of_this_network(host, &settings.local_names, &settings.record_names) {
        pac_names(&settings.local_names, &settings.record_names)
    } else {
        pac_names(&[], &[])
    };
    let choice = pac_choice(&format!("{host}:{port}"), settings.other.as_ref());
    let script = format!("{choice}{names}{PAC}");
    respond("application/x-ns-proxy-autoconfig", script)
}

/// Whether `host` is an address, a name without dots, or one that
/// `dns.local_names` or `dns.record` cover. Others may belong to anyone.
fn is_of_this_network(host: &str, local_names: &[String], record_names: &[String]) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if bare.parse::<IpAddr>().is_ok() || !name.contains('.') {
        return true;
    }
    let is_name = |other: &str, name: &str| other.trim_end_matches('.').eq_ignore_ascii_case(name);
    let is_below = |parent: &str| {
        std::iter::successors(name.split_once('.'), |(_, rest)| rest.split_once('.'))
            .any(|(_, rest)| is_name(parent, rest))
    };
    local_names.iter().any(|local| is_name(local, &name) || is_below(local))
        || record_names.iter().any(|record| match record.strip_prefix("*.") {
            Some(parent) => is_below(parent),
            None => is_name(record, &name),
        })
}

/// The answers of `pac.js` and how many sites get the other one. A browser takes
/// the next proxy of an answer when one does not respond.
fn pac_choice(own: &str, other: Option<&OtherProxy>) -> String {
    let Some(OtherProxy { address, is_preferred, share }) = other else {
        return format!("var proxy = \"PROXY {own}; DIRECT\", other = proxy, share = 0;\n");
    };
    let address = address.to_string();
    let (first, second) = if *is_preferred { (address.as_str(), own) } else { (own, address.as_str()) };
    format!(
        "var proxy = \"PROXY {first}; PROXY {second}; DIRECT\", \
         other = \"PROXY {second}; PROXY {first}; DIRECT\", share = {share};\n"
    )
}

/// The names of this network as the objects that `pac.js` reads. The proxy
/// refuses this server and private addresses, where they lead.
fn pac_names(local_names: &[String], record_names: &[String]) -> String {
    let [mut domains, mut names, mut parents] = [Vec::new(), Vec::new(), Vec::new()];
    let mut room = PAC_NAMES;
    let locals = local_names.iter().map(|name| (true, name.as_str()));
    let records = record_names.iter().map(|name| (false, name.as_str()));
    for (is_local, name) in locals.chain(records) {
        let (table, name) = match name.strip_prefix("*.") {
            Some(parent) if !is_local => (&mut parents, parent),
            _ if is_local => (&mut domains, name),
            _ => (&mut names, name),
        };
        // Only names go into the script, never other text.
        if !is_host_name(name) {
            continue;
        }
        let entry = format!("\"{}\":1", name.trim_end_matches('.').to_ascii_lowercase());
        let Some(left) = room.checked_sub(entry.len() + 1) else { break };
        room = left;
        table.push(entry);
    }
    let [domains, names, parents] = [domains, names, parents].map(|table| table.join(","));
    format!("var domains = {{{domains}}}, names = {{{names}}}, parents = {{{parents}}};\n")
}

/// A profile that installs the root on iPhones, iPads and Macs.
fn mobileconfig(name: &str, der: &[u8]) -> String {
    let uuid = || {
        let token = random_token().to_ascii_uppercase();
        format!("{}-{}-{}-{}-{}", &token[..8], &token[8..12], &token[12..16], &token[16..20], &token[20..])
    };
    let name = escape(name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>PayloadContent</key><array><dict>\n\
<key>PayloadType</key><string>com.apple.security.root</string>\n\
<key>PayloadVersion</key><integer>1</integer>\n\
<key>PayloadIdentifier</key><string>ampulex.ca.root</string>\n\
<key>PayloadUUID</key><string>{}</string>\n\
<key>PayloadDisplayName</key><string>{name} CA</string>\n\
<key>PayloadContent</key><data>{}</data>\n\
</dict></array>\n\
<key>PayloadType</key><string>Configuration</string>\n\
<key>PayloadVersion</key><integer>1</integer>\n\
<key>PayloadIdentifier</key><string>ampulex.ca</string>\n\
<key>PayloadUUID</key><string>{}</string>\n\
<key>PayloadDisplayName</key><string>{name} certificate</string>\n\
<key>PayloadDescription</key><string>Lets {name} inspect the HTTPS traffic of this device.</string>\n\
</dict></plist>\n",
        uuid(),
        BASE64_STANDARD.encode(der),
        uuid()
    )
}

/// A QR code as SVG, for opening this page on another device.
fn qr_code(text: &str) -> String {
    let Ok(code) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium) else {
        return String::new();
    };
    let mut path = String::new();
    for y in 0..code.size() {
        for x in (0..code.size()).filter(|&x| code.get_module(x, y)) {
            let _ = write!(path, "M{},{}h1v1h-1z", x + 2, y + 2);
        }
    }
    let size = code.size() + 4;
    format!(
        "<svg role=img aria-label=\"QR code of this page\" width=180 height=180 viewBox=\"0 0 {size} {size}\">\
         <rect width=100% height=100% fill=\"#fff\"/><path d=\"{path}\"/></svg>"
    )
}

/// `(platform, title, file, install steps, removal steps)`.
type Guide = (Platform, &'static str, &'static str, &'static [&'static str], &'static str);

const GUIDES: [Guide; 5] = [
    (
        Platform::Android,
        "Android",
        "ampulex-ca.crt",
        &[
            "Download the certificate.",
            "Open Settings and search for <b>CA certificate</b>, under Security → Encryption &amp; credentials → Install a certificate.",
            "Choose <b>Install anyway</b> and select the downloaded file.",
            "Most apps other than browsers ignore certificates that users install. They keep working without inspection.",
        ],
        "Settings → Security → Encryption &amp; credentials → Trusted credentials → User. Select the certificate and remove it.",
    ),
    (
        Platform::Ios,
        "iPhone and iPad",
        "ampulex-ca.mobileconfig",
        &[
            "Open this page in Safari and download the profile.",
            "Open Settings → General → VPN &amp; Device Management and install the profile.",
            "Open Settings → General → About → <b>Certificate Trust Settings</b> and turn on full trust for the certificate.",
        ],
        "Settings → General → VPN &amp; Device Management. Select the profile and remove it.",
    ),
    (
        Platform::MacOs,
        "macOS",
        "ampulex-ca.crt",
        &[
            "Download the certificate and open it. Keychain Access adds it to your login keychain.",
            "Double-click the certificate there, open <b>Trust</b> and choose <b>Always Trust</b>.",
        ],
        "In Keychain Access, search for Ampulex and delete the certificate.",
    ),
    (
        Platform::Windows,
        "Windows",
        "ampulex-ca.crt",
        &[
            "Download the certificate and open it.",
            "Choose <b>Install Certificate</b>, then <b>Current User</b>.",
            "Choose <b>Place all certificates in the following store</b> and select <b>Trusted Root Certification Authorities</b>.",
        ],
        "Run <code>certmgr.msc</code>, open Trusted Root Certification Authorities → Certificates and delete the certificate.",
    ),
    (
        Platform::Linux,
        "Linux",
        "ampulex-ca.pem",
        &[
            "Debian and Ubuntu: save the certificate as <code>/usr/local/share/ca-certificates/ampulex-ca.crt</code> and run <code>sudo update-ca-certificates</code>.",
            "Fedora: save it in <code>/etc/pki/ca-trust/source/anchors/</code> and run <code>sudo update-ca-trust</code>.",
            "Chrome and Firefox have their own lists: import it under Settings → Certificates → Authorities.",
        ],
        "Delete the file, run the same command again, and remove the certificate from your browsers.",
    ),
];

/// The colors and shapes of the control panel, which this page cannot load: it is served without it.
const STYLE: &str = "\
:root{color-scheme:light dark;--page:#f5f5f2;--surface:#fff;--line:#dddcd6;--text:#1b1c1a;--muted:#5f615b;\
--accent:#1d6b52;--accent-text:#fff;--warning:#8a5300}\
@media(prefers-color-scheme:dark){:root{--page:#121211;--surface:#1a1a19;--line:#343431;--text:#ececea;--muted:#a3a49e;\
--accent:#58b892;--accent-text:#0c1d16;--warning:#f0b14a}}\
*{box-sizing:border-box}\
body{font:16px/1.55 system-ui,sans-serif;max-width:44rem;margin:0 auto;padding:1.5rem 1rem 3rem;background:var(--page);color:var(--text)}\
h1{font-size:1.5rem;line-height:1.3;margin:0 0 1rem}h2{font-size:1.1rem;margin:0 0 .6rem}p{margin:.6rem 0}\
section,.notice{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:1rem 1.15rem;margin:0 0 1rem}\
.notice{border-left:4px solid var(--warning)}\
section>:last-child{margin-bottom:0}\
details{border-top:1px solid var(--line)}summary{font-weight:600;cursor:pointer;padding:.7rem 0}\
ol{padding-left:1.4rem}li{margin:.35rem 0}\
dl{margin:0}dt{font-weight:600;margin-top:.8rem}dd{margin:.15rem 0 0}dd p{margin:.15rem 0 0}\
code{overflow-wrap:anywhere}img{max-width:100%;color:var(--warning)}svg{display:block;border-radius:8px}\
.help{color:var(--muted);font-size:.9rem}\
.button{display:inline-block;padding:.5rem 1rem;border-radius:8px;background:var(--accent);color:var(--accent-text);text-decoration:none}\
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}";

fn page(shared: &Shared, host: &str, user_agent: &str) -> String {
    let settings = shared.settings.load();
    let fingerprint = shared.authority.load().fingerprint();
    let name = escape(&settings.name);
    let current = platform(user_agent);
    let mut guides = String::new();
    // The visitor's own platform comes first, already open.
    let mut ordered = GUIDES;
    ordered.sort_by_key(|guide| Some(guide.0) != current);
    for (platform, title, file, steps, removal) in ordered {
        let open = if Some(platform) == current { " open" } else { "" };
        let steps = steps.iter().fold(String::new(), |all, step| all + "<li>" + step);
        let _ = write!(
            guides,
            "<details{open}><summary>{title}</summary><p><a class=button href=\"/{file}\">Download for {title}</a>\
             <ol>{steps}</ol><p><b>To remove it:</b> {removal}</details>"
        );
    }
    let port = settings.proxy_port;
    let test = settings.enroll_test_port;
    let qr = qr_code(&format!("http://{host}:{}/", settings.enroll.first().map_or(80, |a| a.port())));
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
<title>{name}: set up this device</title><style>{STYLE}</style>\
<h1>{name}: set up this device</h1>\
<p class=notice>With this certificate, <b>{name} can read the HTTPS traffic of this device</b>, including pages with \
personal content, for as long as it is selected for inspection. Banks, health, government and update services are left out \
by default. Install it only if you trust whoever runs this server.\
<section><h2>1. Compare the fingerprint</h2><p>It must match the one in the control panel, under Proxy:\
<p><code>{fingerprint}</code></section>\
<section><h2>2. Install the certificate</h2>{guides}</section>\
<section><h2>3. Check this browser</h2><p><img src=\"https://{host}:{test}/trust.svg\" width=260 height=40 \
alt=\"Not trusted yet. Finish step 2, restart the browser and reload this page.\">\
<p class=help>The green sign proves trust for this browser only; other apps may use their own list.</section>\
<section><h2>4. Use the proxy</h2><p>In the network settings of the device, enter one of these:\
<dl><dt>Automatic configuration address<dd><code>http://{host}:{port}/proxy.pac</code>\
<p class=help>Recommended: it keeps the device online when the server is down.\
<dt>Proxy and port<dd><code>{host}</code> and <code>{port}</code></dl></section>\
<section><h2>Another device</h2><p>Scan this code with its camera to open this page there.<p>{qr}</section></html>"
    )
}

fn handle(shared: &Shared, request: &Request<Incoming>) -> Response<Body> {
    let text =
        |name| request.headers().get(name).and_then(|v: &HeaderValue| v.to_str().ok()).unwrap_or_default();
    let host = text(header::HOST);
    let Some(host) = safe_host(host) else { return message(StatusCode::BAD_REQUEST, "Unknown host") };
    let authority = shared.authority.load();
    match request.uri().path() {
        "/" => {
            // The page asks for the trust test under the same address.
            shared.page_addresses.note(host);
            let mut response =
                respond("text/html; charset=utf-8", page(shared, host, text(header::USER_AGENT)));
            response.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src https:; form-action 'none'; frame-ancestors 'none'"),
            );
            response
        }
        "/ampulex-ca.crt" => respond("application/x-x509-ca-cert", authority.root_der().to_vec()),
        "/ampulex-ca.pem" => respond("application/x-pem-file", authority.root_pem()),
        "/ampulex-ca.mobileconfig" => respond(
            "application/x-apple-aspen-config",
            mobileconfig(&shared.settings.load().name, authority.root_der()),
        ),
        "/proxy.pac" => pac(shared, host),
        "/trust.svg" => respond("image/svg+xml", TRUSTED),
        _ => message(StatusCode::NOT_FOUND, "There is nothing here"),
    }
}

pub async fn serve_http(shared: Arc<Shared>, stream: impl AsyncRead + AsyncWrite + Unpin) {
    let service = service_fn(move |request| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(handle(&shared, &request)) }
    });
    let (stream, activity) = Watched::new(stream);
    let serve = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .serve_connection(TokioIo::new(stream), service);
    activity.until_idle(2 * TIMEOUT, std::pin::pin!(serve)).await;
}

/// The HTTPS side of the trust test, with a certificate for the name or address
/// that the browser used.
pub async fn serve_test(shared: Arc<Shared>, stream: TcpStream) -> io::Result<()> {
    let local = stream.local_addr()?.ip().to_canonical();
    let (stream, hello) = crate::hello::peek(stream).await?;
    let Some(hello) = hello else { return Ok(()) };
    let authority = shared.authority.load();
    let certificate = match &hello.server_name {
        Some(name) => authority.leaf(name),
        // A browser that used an address names none.
        None => authority.address_leaf(&shared.page_addresses.with(local)),
    }
    .map_err(io::Error::other)?;
    let config = server_config(certificate, vec![b"http/1.1".to_vec()]).map_err(io::Error::other)?;
    let stream = timeout(TIMEOUT, TlsAcceptor::from(config).accept(stream)).await??;
    serve_http(shared, stream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_exceed_the_room_of_the_script_are_left_out() {
        let records: Vec<String> = (0..10_000).map(|n| format!("host{n}.example.org")).collect();
        let script = pac_names(&["home.arpa".into()], &records);
        assert!(script.len() < PAC_NAMES + 100, "{} bytes | expected: about {PAC_NAMES}", script.len());
        for present in ["\"home.arpa\":1", "\"host0.example.org\":1"] {
            assert!(script.contains(present), "missing {present}");
        }
        assert!(!script.contains("host9999."), "a name beyond the limit");
    }

    #[test]
    fn the_script_names_both_proxies_of_a_pair() {
        let own = "192.168.1.1:8080";
        let alone = pac_choice(own, None);
        assert_eq!(alone, "var proxy = \"PROXY 192.168.1.1:8080; DIRECT\", other = proxy, share = 0;\n");
        let pair = |is_preferred| {
            let address = "[fd00::2]:3128".parse().unwrap();
            pac_choice(own, Some(&OtherProxy { address, is_preferred, share: 20 }))
        };
        let own_first = "\"PROXY 192.168.1.1:8080; PROXY [fd00::2]:3128; DIRECT\"";
        let other_first = "\"PROXY [fd00::2]:3128; PROXY 192.168.1.1:8080; DIRECT\"";
        assert_eq!(pair(false), format!("var proxy = {own_first}, other = {other_first}, share = 20;\n"));
        assert_eq!(pair(true), format!("var proxy = {other_first}, other = {own_first}, share = 20;\n"));
    }

    #[test]
    fn platforms() {
        for (agent, expected) in [
            ("Mozilla/5.0 (Linux; Android 15; Pixel 9)", Some(Platform::Android)),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", Some(Platform::Ios)),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", Some(Platform::MacOs)),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", Some(Platform::Windows)),
            ("Mozilla/5.0 (X11; Linux x86_64)", Some(Platform::Linux)),
            ("curl/8", None),
        ] {
            assert_eq!(platform(agent), expected, "{agent}");
        }
    }

    #[test]
    fn the_last_addresses_of_the_page_are_remembered() {
        let pages = PageAddresses::default();
        let local: IpAddr = "172.17.0.2".parse().unwrap();
        for host in ["ampulex.lan", "192.168.1.2", "[fd00::2]", "::ffff:192.168.1.2", "[", ""] {
            pages.note(host);
        }
        let known: Vec<_> = pages.with(local).iter().map(ToString::to_string).collect();
        assert_eq!(known, ["172.17.0.2", "192.168.1.2", "fd00::2"], "expected: addresses, each once");
        for n in 0..PAGE_ADDRESSES {
            pages.note(&format!("10.0.0.{n}"));
        }
        let known = pages.with(local);
        assert_eq!(known.len(), PAGE_ADDRESSES + 1, "{known:?}");
        assert!(!known.contains(&"192.168.1.2".parse().unwrap()), "the oldest stays: {known:?}");
    }

    #[test]
    fn hosts_cannot_inject_markup() {
        assert_eq!(safe_host("192.168.1.2:8081"), Some("192.168.1.2"));
        assert_eq!(safe_host("[fd00::2]:8081"), Some("[fd00::2]"));
        assert_eq!(safe_host("ampulex.lan"), Some("ampulex.lan"));
        for bad in ["", "a\"b", "<script>", "a b", ":80"] {
            assert_eq!(safe_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn profile_and_qr_code() {
        let profile = mobileconfig("A & B", b"der");
        assert!(profile.contains("A &amp; B CA") && profile.contains("ZGVy"));
        assert!(qr_code("http://192.168.1.2:8081/").contains("<path d=\"M2,2h1v1h-1z"));
    }
}
