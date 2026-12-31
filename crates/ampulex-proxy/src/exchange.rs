//! One HTTP request through the proxy: URL rules, forwarding and rewriting.

use crate::{
    ipc::{Selection, ToCore},
    origin::{Body, BoxError, Origin},
    relay::relay,
    state::{Held, Shared},
};
use ampulex_filter::url::UrlEngine;
use ampulex_rewrite::{Encoding, Injection, PageRewriter, charset, csp};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::{Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    net::IpAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, ready},
};

/// Where a request comes from and goes to.
pub struct Route {
    pub client: IpAddr,
    pub scheme: &'static str,
    /// `host` or `host:port`, as in the URL.
    pub authority: String,
    pub host: String,
    /// Apply URL rules and rewriting.
    pub inspect: bool,
    /// Whose URL rules apply.
    pub lists: Selection,
    /// Where pages of this host reach the proxy itself.
    pub page_path: String,
    pub held: Held,
}

const HOP_BY_HOP: [HeaderName; 6] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
];

pub fn full(content: impl Into<Bytes>) -> Body {
    Full::new(content.into()).map_err(|never| match never {}).boxed_unsync()
}

pub fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

pub fn message(status: StatusCode, text: &str) -> Response<Body> {
    let page = format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Ampulex</title>\
         <body style=\"font:16px system-ui;max-width:34em;margin:4em auto;padding:0 1em\"><h1>Ampulex</h1><p>{}",
        escape(text)
    );
    let mut response = Response::new(full(page));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default()
}

/// The request type in the words of filter rules.
fn request_kind(headers: &HeaderMap) -> &'static str {
    // Before the fetch metadata, which calls a WebSocket what its script did.
    if text(headers, "upgrade").eq_ignore_ascii_case("websocket") {
        return "websocket";
    }
    match text(headers, "sec-fetch-dest") {
        "document" => "document",
        "iframe" | "frame" | "fencedframe" => "subdocument",
        "script" | "worker" | "sharedworker" | "serviceworker" | "audioworklet" | "paintworklet" => "script",
        "style" | "xslt" => "stylesheet",
        "image" => "image",
        "font" => "font",
        "audio" | "video" | "track" => "media",
        "object" | "embed" => "object",
        "empty" => "xmlhttprequest",
        // Browsers without fetch metadata ask for HTML first only when navigating.
        _ if text(headers, "accept").starts_with("text/html") => "document",
        _ => "other",
    }
}

/// Path and query as origins expect them: with a `/`, also for an address such
/// as `http://host?x=1` that has no path.
pub fn origin_form(uri: &Uri) -> String {
    uri.path_and_query().map_or_else(|| "/".into(), ToString::to_string)
}

/// Whether the client takes gzip, as `Accept-Encoding` says it.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let values = headers.get_all(header::ACCEPT_ENCODING).iter().filter_map(|value| value.to_str().ok());
    let (mut gzip, mut any) = (None, false);
    for coding in values.flat_map(|value| value.split(',')) {
        let (name, parameters) = coding.split_once(';').unwrap_or((coding, ""));
        let weight = parameters.split_once('=').filter(|(name, _)| name.trim().eq_ignore_ascii_case("q"));
        let is_wanted = weight.is_none_or(|(_, q)| q.trim().parse::<f32>().is_ok_and(|q| q > 0.0));
        match name.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => gzip = Some(is_wanted),
            "*" => any = is_wanted,
            _ => {}
        }
    }
    gzip.unwrap_or(any)
}

fn is_page(kind: &str) -> bool {
    matches!(kind, "document" | "subdocument")
}

/// The page that made a request, as far as the request tells. Rules for third
/// parties and for single sites depend on it.
fn source_of<'a>(headers: &'a HeaderMap, kind: &str, url: &'a str) -> &'a str {
    let referer = text(headers, "referer");
    if !referer.is_empty() {
        return referer;
    }
    // A navigation without a referrer is its own page.
    if is_page(kind) {
        return url;
    }
    // Pages may withhold the referrer and still name their origin.
    match text(headers, "origin") {
        "" | "null" => match text(headers, "sec-fetch-site") {
            "same-origin" | "same-site" => url,
            _ => "",
        },
        origin => origin,
    }
}

fn remove_hop_by_hop(headers: &mut HeaderMap) {
    // gRPC depends on this one value, which is also the only one HTTP/2 allows.
    let wants_trailers = text(headers, "te").eq_ignore_ascii_case("trailers");
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.remove("keep-alive");
    if wants_trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
}

/// An error with everything that led to it; the outermost text alone is often
/// as vague as "http2 error".
fn causes(error: &(dyn std::error::Error + 'static)) -> String {
    let chain = std::iter::successors(Some(error), |e| e.source()).map(ToString::to_string);
    chain.collect::<Vec<_>>().join(": ")
}

/// Handles one request and always produces a response.
pub async fn handle(
    shared: &Arc<Shared>,
    route: &Route,
    origin: &Origin,
    request: Request<Incoming>,
) -> Response<Body> {
    let path = origin_form(request.uri());
    let engine = route.inspect.then(|| shared.engines.load().for_lists(&route.lists).cloned()).flatten();
    let kind = request_kind(request.headers());
    // Rules for WebSockets name their scheme.
    let scheme = match (kind, route.scheme) {
        ("websocket", "https") => "wss",
        ("websocket", _) => "ws",
        (_, scheme) => scheme,
    };
    let url = format!("{scheme}://{}{path}", route.authority);

    let mut target = path;
    if let Some(engine) = &engine {
        if request.uri().path() == route.page_path {
            return generic_rules(engine, request).await;
        }
        let source = source_of(request.headers(), kind, &url);
        let check = engine.check(&url, source, kind, request.method().as_str());
        if let Some(rule) = check.blocked_by {
            shared.totals.blocked.fetch_add(1, Ordering::Relaxed);
            let full_url = shared.settings.load().full_urls.then(|| url.clone());
            shared.link.tell(ToCore::Blocked {
                client: route.client,
                host: route.host.clone(),
                rule: rule.clone(),
                url: full_url,
            });
            return blocked(&rule, kind, check.replacement.as_deref());
        }
        if let Some(cleaned) = check.cleaned_url.and_then(|u| u.parse::<Uri>().ok()) {
            target = origin_form(&cleaned);
        }
    }
    let rewrite = engine.filter(|_| is_page(kind));
    match forward(shared, route, origin, request, target, &url, rewrite).await {
        Ok(response) => response,
        Err(error) => message(
            StatusCode::BAD_GATEWAY,
            &format!("{} cannot be reached: {}", route.host, causes(&*error)),
        ),
    }
}

/// The answer to a blocked request: a harmless replacement if the rule has
/// one, a page that explains it for documents, and nothing otherwise.
fn blocked(rule: &str, kind: &str, replacement: Option<&str>) -> Response<Body> {
    if let Some((content_type, body)) = replacement.and_then(decode_data_url) {
        let mut response = Response::new(full(body));
        if let Ok(value) = HeaderValue::from_str(&content_type) {
            response.headers_mut().insert(header::CONTENT_TYPE, value);
        }
        // Pages may read it as if it came from the original site.
        response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        return response;
    }
    if is_page(kind) {
        return message(StatusCode::FORBIDDEN, &format!("This address is blocked by the rule {rule}"));
    }
    let mut response = Response::new(empty());
    *response.status_mut() = StatusCode::FORBIDDEN;
    response
}

/// Splits `data:<type>;base64,<content>`.
fn decode_data_url(url: &str) -> Option<(String, Vec<u8>)> {
    let (content_type, encoded) = url.strip_prefix("data:")?.split_once(";base64,")?;
    let mut bytes = Vec::with_capacity(encoded.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in encoded.bytes().filter(|b| *b != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = buffer << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Some((content_type.into(), bytes))
}

#[derive(Deserialize)]
struct GenericRequest {
    url: String,
    classes: Vec<String>,
    ids: Vec<String>,
}

/// Answers our own script inside a page.
async fn generic_rules(engine: &UrlEngine, request: Request<Incoming>) -> Response<Body> {
    let body = match Limited::new(request.into_body(), 256 << 10).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return message(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large"),
    };
    let Ok(request) = serde_json::from_slice::<GenericRequest>(&body) else {
        return message(StatusCode::BAD_REQUEST, "The request is not valid");
    };
    let selectors = engine.generic_selectors(&request.url, request.classes, request.ids);
    let mut response = Response::new(full(serde_json::to_vec(&selectors).unwrap_or_default()));
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn forward(
    shared: &Arc<Shared>,
    route: &Route,
    origin: &Origin,
    mut request: Request<Incoming>,
    target: String,
    url: &str,
    rewrite: Option<Arc<UrlEngine>>,
) -> Result<Response<Body>, BoxError> {
    let is_http2 = request.version() == Version::HTTP_2;
    let upgrade = request.headers().get(header::UPGRADE).cloned().filter(|_| !is_http2);
    let client_upgrade = upgrade.is_some().then(|| hyper::upgrade::on(&mut request));
    let (mut parts, body) = request.into_parts();
    remove_hop_by_hop(&mut parts.headers);
    if let Some(upgrade) = upgrade {
        parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(header::UPGRADE, upgrade);
    }
    parts.uri = if is_http2 {
        Uri::builder()
            .scheme(route.scheme)
            .authority(route.authority.as_str())
            .path_and_query(target)
            .build()?
    } else {
        parts.headers.insert(header::HOST, HeaderValue::from_str(&route.authority)?);
        target.parse()?
    };
    if rewrite.is_some() {
        // The rewriter reads gzip. Asking for nothing else keeps pages compressed on the way here.
        // A response that is not rewritten goes on as it came, so only a client that takes gzip
        // may ask for it.
        let encoding = if accepts_gzip(&parts.headers) { "gzip" } else { "identity" };
        parts.headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(encoding));
    }
    let is_head = parts.method == Method::HEAD;
    let wants_part = parts.headers.contains_key(header::RANGE);
    let mut response =
        origin.send(shared, Request::from_parts(parts, body.map_err(Into::into).boxed_unsync())).await?;

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client) = client_upgrade {
            join_upgrade(client, hyper::upgrade::on(&mut response), route.held.clone());
        }
        let (parts, _) = response.into_parts();
        return Ok(Response::from_parts(parts, empty()));
    }
    let (mut parts, body) = response.into_parts();
    remove_hop_by_hop(&mut parts.headers);
    if route.inspect {
        // HTTP/3 would go around the proxy.
        parts.headers.remove("alt-svc");
    }
    if let Some(engine) = rewrite.filter(|_| !is_head && shows_body(parts.status, &parts.headers, wants_part))
        && let Some(rewriter) = prepare_rewrite(shared, route, &engine, url, &mut parts.headers)
    {
        return Ok(Response::from_parts(
            parts,
            RewrittenBody { inner: body, rewriter: Some(rewriter), chunk: Bytes::new() }.boxed_unsync(),
        ));
    }
    Ok(Response::from_parts(parts, body.map_err(Into::into).boxed_unsync()))
}

/// Whether a browser may show the body. `304` has none, and a redirect that it
/// follows is never seen. It does show a `300`, or a redirect without a
/// `location`, so an origin must not escape rewriting with one. A part that was
/// asked for is joined with others, so it has to stay as it is.
fn shows_body(status: StatusCode, headers: &HeaderMap, wants_part: bool) -> bool {
    match status.as_u16() {
        206 => !wants_part,
        304 => false,
        301 | 302 | 303 | 307 | 308 => !headers.contains_key(header::LOCATION),
        _ => true,
    }
}

/// The cache headers of a changed page. The browser asks for it again each
/// time, so the nonce stays fresh, but may show it when the user goes back,
/// which `no-store` would prevent. Without validators, no `304` can join the
/// old page with the policy of a new nonce.
fn ask_again_each_time(headers: &mut HeaderMap) {
    headers.remove(header::ETAG);
    headers.remove(header::LAST_MODIFIED);
    let forbids_storing = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"));
    if !forbids_storing {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    }
}

/// Decides whether an HTML response is rewritten, and adapts its headers.
/// `None` leaves the response as it is.
fn prepare_rewrite(
    shared: &Shared,
    route: &Route,
    engine: &UrlEngine,
    url: &str,
    headers: &mut HeaderMap,
) -> Option<PageRewriter> {
    let settings = shared.settings.load();
    if let Some(extra) = engine.content_security_policy(url)
        && let Ok(value) = HeaderValue::from_str(&extra)
    {
        headers.append(header::CONTENT_SECURITY_POLICY, value);
    }
    let content_type = text(headers, "content-type");
    let is_html = content_type.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"));
    let charset = charset(content_type).filter(|_| is_html)?;
    let encoding = match text(headers, "content-encoding") {
        "" | "identity" => Encoding::Identity,
        "gzip" | "x-gzip" => Encoding::Gzip,
        _ => return None,
    };
    let rules = engine.page(url);
    let injection = Injection {
        nonce: crate::state::random_token(),
        hide: if settings.cosmetics { rules.hide } else { Vec::new() },
        script: if settings.scriptlets { rules.script } else { String::new() },
        generic_url: if settings.cosmetics && rules.generic {
            format!("{}://{}{}", route.scheme, route.authority, route.page_path)
        } else {
            String::new()
        },
    };
    if injection.is_empty() {
        return None;
    }
    let allow = csp::Allowance { nonce: &injection.nonce, connect: &injection.generic_url };
    let policies: Vec<HeaderValue> = headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .map(|value| {
            let adjusted = value.to_str().ok().map(|policy| csp::adjust(policy, allow));
            adjusted.and_then(|p| HeaderValue::from_str(&p).ok()).unwrap_or_else(|| value.clone())
        })
        .collect();
    headers.remove(header::CONTENT_SECURITY_POLICY);
    for policy in policies {
        headers.append(header::CONTENT_SECURITY_POLICY, policy);
    }
    // Length, encoding and checksums describe the original bytes.
    for name in ["content-length", "content-encoding", "content-md5", "digest", "accept-ranges"] {
        headers.remove(name);
    }
    ask_again_each_time(headers);
    let memory = usize::try_from(settings.body_buffer).unwrap_or(usize::MAX);
    Some(PageRewriter::new(injection, encoding, charset, memory))
}

/// Connects both sides after an upgrade. The connection's handler ends now,
/// so the slot has to move along.
fn join_upgrade(client: OnUpgrade, origin: OnUpgrade, held: Held) {
    tokio::spawn(held.run(Box::pin(async move {
        if let (Ok(client), Ok(origin)) = tokio::join!(client, origin) {
            let _ = relay(&mut TokioIo::new(client), &mut TokioIo::new(origin)).await;
        }
    })));
}

/// A response body that is rewritten piece by piece while it is sent.
struct RewrittenBody {
    inner: Incoming,
    rewriter: Option<PageRewriter>,
    /// Received data that was not processed yet.
    chunk: Bytes,
}

impl hyper::body::Body for RewrittenBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            let this = &mut *self;
            let Some(rewriter) = this.rewriter.as_mut() else { return Poll::Ready(None) };
            let output = if this.chunk.is_empty() {
                match ready!(Pin::new(&mut this.inner).poll_frame(context)) {
                    Some(Err(error)) => {
                        this.rewriter = None;
                        return Poll::Ready(Some(Err(error.into())));
                    }
                    Some(Ok(frame)) => {
                        this.chunk = frame.into_data().unwrap_or_default();
                        continue;
                    }
                    None => {
                        let rest = rewriter.finish();
                        this.rewriter = None;
                        rest
                    }
                }
            } else if rewriter.is_done() {
                return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut this.chunk)))));
            } else {
                // Small steps bound how much a compressed page can expand at once.
                let count = this.chunk.len().min(rewriter.step());
                let output = rewriter.write(&this.chunk[..count]);
                this.chunk.advance(count);
                output
            };
            match output {
                Ok(output) if output.is_empty() => {}
                Ok(output) => return Poll::Ready(Some(Ok(Frame::data(output.into())))),
                Err(error) => {
                    this.rewriter = None;
                    return Poll::Ready(Some(Err(error.into())));
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_urls() {
        assert_eq!(
            decode_data_url("data:text/plain;base64,aGVsbG8="),
            Some(("text/plain".into(), b"hello".to_vec()))
        );
        assert_eq!(decode_data_url("data:text/plain,hello"), None);
        assert_eq!(decode_data_url("data:text/plain;base64,!!"), None);
    }

    #[test]
    fn only_bodies_that_a_browser_may_show_are_rewritten() {
        for (status, has_location, expected) in [
            (200, false, true),
            (201, true, true),
            (300, true, true),
            (301, true, false),
            (302, true, false),
            (302, false, true),
            (303, true, false),
            (304, false, false),
            (307, true, false),
            (308, true, false),
            (404, false, true),
        ] {
            let mut headers = HeaderMap::new();
            if has_location {
                headers.insert("location", HeaderValue::from_static("/next"));
            }
            let found = shows_body(StatusCode::from_u16(status).unwrap(), &headers, false);
            assert_eq!(found, expected, "status {status}, with location: {has_location}");
        }
    }

    #[test]
    fn a_part_of_a_page_stays_as_it_is_if_the_client_asked_for_one() {
        for (status, wants_part, expected) in
            [(206, true, false), (206, false, true), (200, true, true), (200, false, true)]
        {
            let found = shows_body(StatusCode::from_u16(status).unwrap(), &HeaderMap::new(), wants_part);
            assert_eq!(found, expected, "status {status}, asked for a part: {wants_part}");
        }
    }

    #[test]
    fn changed_pages_are_revalidated_without_validators() {
        for (origin, expected) in [
            (&[][..], &["private, no-cache"][..]),
            (&["public, max-age=600"], &["private, no-cache"]),
            (&["private", "max-age=0, No-Store"], &["private", "max-age=0, No-Store"]),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("etag", HeaderValue::from_static("\"a\""));
            headers.insert("last-modified", HeaderValue::from_static("Mon, 28 Dec 2026 10:00:00 GMT"));
            for value in origin {
                headers.append("cache-control", HeaderValue::from_static(value));
            }
            ask_again_each_time(&mut headers);
            let sent: Vec<&str> =
                headers.get_all("cache-control").iter().map(|v| v.to_str().unwrap()).collect();
            assert_eq!(sent, expected, "for {origin:?}");
            assert_eq!(headers.len(), expected.len(), "validators are left: {headers:?}");
        }
    }

    #[test]
    fn hop_by_hop_headers_are_removed() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "close, x-private"),
            ("x-private", "1"),
            ("proxy-connection", "x"),
            ("accept", "*/*"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        remove_hop_by_hop(&mut headers);
        assert_eq!(headers.keys().map(HeaderName::as_str).collect::<Vec<_>>(), ["accept"]);
    }

    #[test]
    fn request_kinds() {
        let kind = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, HeaderValue::from_static(value));
            }
            request_kind(&headers)
        };
        assert_eq!(kind(&[("sec-fetch-dest", "iframe")]), "subdocument");
        assert_eq!(kind(&[("sec-fetch-dest", "empty")]), "xmlhttprequest");
        assert_eq!(kind(&[("upgrade", "WebSocket")]), "websocket");
        assert_eq!(kind(&[("sec-fetch-dest", "empty"), ("upgrade", "websocket")]), "websocket");
        assert_eq!(kind(&[("accept", "text/html,*/*")]), "document");
        assert_eq!(kind(&[]), "other");
    }

    #[test]
    fn who_takes_gzip() {
        for (values, expected) in [
            (&["gzip"][..], true),
            (&["br, x-gzip"], true),
            (&["br", "GZIP;q=0.5"], true),
            (&["*"], true),
            (&[], false),
            (&["identity"], false),
            (&["br, deflate"], false),
            (&["gzip;q=0"], false),
            (&["gzip; Q=0.000, *"], false),
            (&["*;q=0"], false),
        ] {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static(value));
            }
            assert_eq!(accepts_gzip(&headers), expected, "{values:?}");
        }
    }

    #[test]
    fn paths_for_origins() {
        for (uri, expected) in [
            ("http://a.example", "/"),
            ("http://a.example?x=1", "/?x=1"),
            ("http://a.example/p?x=1", "/p?x=1"),
            ("/p", "/p"),
            ("*", "*"),
        ] {
            assert_eq!(origin_form(&uri.parse().unwrap()), expected, "{uri}");
        }
    }

    #[test]
    fn sources_of_requests_without_a_referrer() {
        let url = "https://a.example/data";
        let source = |kind: &str, pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, HeaderValue::from_static(value));
            }
            source_of(&headers, kind, url).to_owned()
        };
        let origin = ("origin", "https://b.example");
        assert_eq!(source("image", &[("referer", "https://c.example/p"), origin]), "https://c.example/p");
        assert_eq!(source("xmlhttprequest", &[origin]), "https://b.example");
        for site in ["same-origin", "same-site"] {
            assert_eq!(source("image", &[("sec-fetch-site", site)]), url, "{site}");
        }
        assert_eq!(source("image", &[("origin", "null"), ("sec-fetch-site", "same-origin")]), url);
        assert_eq!(source("image", &[("origin", "null"), ("sec-fetch-site", "cross-site")]), "");
        assert_eq!(source("image", &[]), "");
        assert_eq!(source("document", &[origin]), url, "a document without a referrer");
    }
}
