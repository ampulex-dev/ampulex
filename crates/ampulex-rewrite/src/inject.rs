use crate::csp::{self, Allowance};
use flate2::write::MultiGzDecoder;
use lol_html::{
    AsciiCompatibleEncoding, MemorySettings, element,
    html_content::ContentType,
    send::{HtmlRewriter, Settings},
};
use std::{
    fmt::Write as _,
    io::Write as _,
    sync::{Arc, Mutex, PoisonError},
};

/// Compressed input handled at once. It bounds how much one step can expand.
const STEP: usize = 4096;

/// What goes into a page.
#[derive(Clone, Debug, Default)]
pub struct Injection {
    pub nonce: String,
    /// Selectors to hide.
    pub hide: Vec<String>,
    /// Scriptlets that must run before the page's own code.
    pub script: String,
    /// Absolute URL for generic rules; empty when the page needs none.
    pub generic_url: String,
}

/// The page script that asks for generic rules by class and id.
const GENERIC: &str = include_str!("generic.js");

impl Injection {
    pub fn is_empty(&self) -> bool {
        self.hide.is_empty() && self.script.is_empty() && self.generic_url.is_empty()
    }

    fn html(&self) -> String {
        let mut html = String::new();
        if !self.hide.is_empty() {
            html += &format!("<style nonce=\"{}\">", self.nonce);
            // One bad selector would void a whole group, so each gets its own rule.
            for selector in &self.hide {
                // `<` never occurs in a valid selector, but could close the element.
                if !selector.contains(['<', '{', '}']) && is_balanced(selector) {
                    let selector = ascii(selector, css_escape);
                    html += &format!("{selector}{{display:none!important}}\n");
                }
            }
            html += "</style>";
        }
        if !self.script.is_empty() || !self.generic_url.is_empty() {
            let mut script = String::new();
            // First, so that it keeps the functions that scriptlets replace.
            if !self.generic_url.is_empty() {
                script += &format!("({GENERIC})({:?});\n", self.generic_url);
            }
            if !self.script.is_empty() {
                script += &format!("(()=>{{\n{}\n}})();\n", self.script);
            }
            // `</script` and `<!--` inside strings would end or confuse the element.
            let script = ascii(&script, js_escape).replace("</", "<\\/").replace("<!--", "<\\!--");
            html += &format!(
                "<script nonce=\"{}\">{script}document.currentScript?.remove();</script>",
                self.nonce
            );
        }
        html
    }
}

/// Whether a selector closes every string, bracket and comment that it opens,
/// so that it cannot take the rules after it into its own.
fn is_balanced(selector: &str) -> bool {
    let (mut closers, mut quote) = (Vec::new(), None);
    let mut chars = selector.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            // At the end, it would take the `{` of its own rule.
            ('\\', _) if chars.next().is_none() => return false,
            ('\\', _) => {}
            (c, Some(open)) => quote = (c != open).then_some(open),
            ('"' | '\'', None) => quote = Some(c),
            ('(', None) => closers.push(')'),
            ('[', None) => closers.push(']'),
            (')' | ']', None) if closers.pop() != Some(c) => return false,
            ('/', None) if chars.as_str().starts_with('*') => {
                let Some((_, rest)) = chars.as_str()[1..].split_once("*/") else { return false };
                chars = rest.chars();
            }
            _ => {}
        }
    }
    quote.is_none() && closers.is_empty()
}

/// Writes characters outside ASCII as escapes, which mean the same in strings
/// and names. A page can declare another character set than the one that it is
/// taken for, in a `<meta charset>`.
fn ascii(code: &str, escape: fn(char, &mut String)) -> String {
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                // The escape takes the place of the one before the character.
                Some(next) if !next.is_ascii() => escape(next, &mut out),
                next => {
                    out.push('\\');
                    out.extend(next);
                }
            },
            c if c.is_ascii() => out.push(c),
            c => escape(c, &mut out),
        }
    }
    out
}

/// The space ends the number, so that a digit after it is not part of it.
fn css_escape(c: char, out: &mut String) {
    let _ = write!(out, "\\{:x} ", u32::from(c));
}

/// Two units for a character beyond the basic plane, as JavaScript counts.
fn js_escape(c: char, out: &mut String) {
    for unit in c.encode_utf16(&mut [0; 2]) {
        let _ = write!(out, "\\u{unit:04x}");
    }
}

/// An attribute value as a browser reads it, or `None` if it has a reference
/// that this does not know. Templates write the quotes of a policy as
/// `&#x27;`, which lol_html passes on as it is.
fn without_references(value: &str) -> Option<String> {
    const NAMED: [(&str, char); 5] = [("amp", '&'), ("apos", '\''), ("quot", '"'), ("lt", '<'), ("gt", '>')];
    let mut parts = value.split('&');
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (number, radix) = match part.strip_prefix("#x").or_else(|| part.strip_prefix("#X")) {
            Some(digits) => (Some(digits), 16),
            None => (part.strip_prefix('#'), 10),
        };
        if let Some(digits) = number {
            let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
            if end > 0 {
                let code = u32::from_str_radix(&digits[..end], radix).ok();
                text.push(code.and_then(char::from_u32).unwrap_or(char::REPLACEMENT_CHARACTER));
                text += digits[end..].strip_prefix(';').unwrap_or(&digits[end..]);
                continue;
            }
        }
        let end = part.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(part.len());
        let (name, rest) = part.split_at(end);
        let named = NAMED.iter().find(|(known, _)| *known == name).map(|(_, c)| *c);
        match (named, rest.strip_prefix(';')) {
            (Some(c), Some(rest)) => {
                text.push(c);
                text += rest;
            }
            // Without the `;`, these few count unless a `=` follows.
            (Some(c), None) if c != '\'' && !rest.starts_with('=') => {
                text.push(c);
                text += rest;
            }
            (None, Some(_)) if !name.is_empty() => return None,
            _ => {
                text.push('&');
                text += part;
            }
        }
    }
    Some(text)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Identity,
    Gzip,
}

/// The page's character set, if text can be inserted safely into it.
/// `None` means that the page must stay as it is.
pub fn charset(content_type: &str) -> Option<AsciiCompatibleEncoding> {
    let label = content_type
        .split(';')
        .filter_map(|p| p.split_once('='))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("charset"))
        .map(|(_, value)| value.trim().trim_matches('"'));
    match label {
        None => Some(AsciiCompatibleEncoding::utf_8()),
        Some(label) => AsciiCompatibleEncoding::new(encoding_rs::Encoding::for_label(label.as_bytes())?),
    }
}

/// Elements that can be in a head. Any other one starts the body, whether or
/// not the page has a tag for it. The parser reads `<noscript>` as browsers
/// that run scripts do. In others the head can last longer, but there our
/// script does nothing, and no policy after our style affects it.
const HEAD: [&str; 13] = [
    "html", "head", "title", "meta", "link", "base", "style", "script", "noscript", "template", "noframes",
    "basefont", "bgsound",
];

type Output = Arc<Mutex<Vec<u8>>>;
type Sink = Box<dyn FnMut(&[u8]) + Send>;

/// Rewrites one HTML response as it arrives.
pub struct PageRewriter {
    decoder: Option<MultiGzDecoder<Vec<u8>>>,
    /// Some of the response arrived.
    received: bool,
    /// A header was read, so what is no header after a part is padding, which
    /// browsers ignore too.
    has_header: bool,
    /// Only padding follows.
    ended: bool,
    /// The start of the page until it can be told whether it is UTF-16.
    start: Option<Vec<u8>>,
    rewriter: Option<HtmlRewriter<'static, Sink>>,
    output: Output,
}

fn take(output: &Output) -> Vec<u8> {
    std::mem::take(&mut output.lock().unwrap_or_else(PoisonError::into_inner))
}

impl PageRewriter {
    /// `memory` limits what the parser may buffer. A page that needs more goes
    /// through unchanged from that point on.
    pub fn new(
        injection: Injection,
        encoding: Encoding,
        charset: AsciiCompatibleEncoding,
        memory: usize,
    ) -> Self {
        let output: Output = Arc::default();
        let sink_output = output.clone();
        let sink: Sink = Box::new(move |chunk: &[u8]| {
            sink_output.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(chunk);
        });
        let html = injection.html();
        let mut pending = Some(html);
        let mut has_template = false;
        let settings = Settings::new_send()
            .with_encoding(charset)
            .with_strict(false)
            .with_graceful_bail_out_on_content_handler_error(true)
            .with_memory_settings(
                MemorySettings::new()
                    .with_preallocated_parsing_buffer_size(1024.min(memory))
                    .with_max_allowed_memory_usage(memory)
                    .with_graceful_bail_out_on_memory_limit_exceeded(true),
            )
            .append_element_content_handler(element!("*", move |element| {
                let name = element.tag_name();
                // A template can hold any element without starting the body.
                // Where it ends is hard to tell, so such a page is parsed as a whole.
                has_template |= name == "template";
                if pending.is_none() {
                    if has_template || HEAD.contains(&name.as_str()) {
                        return Ok(());
                    }
                    // Browsers obey a `<meta>` policy only in the head, so
                    // nothing else needs a change. An error is the way to stop
                    // the parser, which costs more than all other work on a page.
                    return Err("the body starts".into());
                }
                // The first place where a script runs before any other.
                match name.as_str() {
                    "html" => {}
                    "head" => element.prepend(&pending.take().unwrap_or_default(), ContentType::Html),
                    _ => element.before(&pending.take().unwrap_or_default(), ContentType::Html),
                }
                Ok(())
            }))
            .append_element_content_handler(element!("meta[http-equiv][content]", move |element| {
                let value = |name| element.get_attribute(name).and_then(|value| without_references(&value));
                let is_policy = value("http-equiv")
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("content-security-policy"));
                if is_policy && let Some(policy) = value("content") {
                    let allow = Allowance { nonce: &injection.nonce, connect: &injection.generic_url };
                    // It escapes the quotes itself.
                    let policy = csp::adjust(&policy, allow).replace('&', "&amp;");
                    element.set_attribute("content", &policy)?;
                }
                Ok(())
            }));
        Self {
            decoder: (encoding == Encoding::Gzip).then(|| MultiGzDecoder::new(Vec::new())),
            received: false,
            has_header: false,
            ended: false,
            start: Some(Vec::new()),
            rewriter: Some(HtmlRewriter::new(settings, sink)),
            output,
        }
    }

    /// How many bytes the next call to [`write`](Self::write) should get at most.
    pub const fn step(&self) -> usize {
        STEP
    }

    /// Whether the rest of the response is sent on as it arrives, so that it
    /// needs no [`write`](Self::write).
    pub const fn is_done(&self) -> bool {
        self.decoder.is_none() && self.rewriter.is_none()
    }

    /// Takes a piece of the response body and returns what can be sent on.
    pub fn write(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        match &mut self.decoder {
            None => self.rewrite(chunk),
            Some(_) if self.ended => {}
            Some(decoder) => {
                // The decoder keeps up to 32 KiB until more arrives, which would
                // hold back the start of a page that the server sends early.
                let result = decode(decoder, chunk, &mut self.has_header);
                let plain = std::mem::take(decoder.get_mut());
                self.received |= !chunk.is_empty();
                match result {
                    Ok(()) => {}
                    // Damaged content fails with other messages.
                    Err(error) if self.has_header && error.to_string().contains("header") => {
                        self.ended = true
                    }
                    Err(error) => return Err(format!("damaged gzip data: {error}")),
                }
                if self.rewriter.is_none() {
                    return Ok(plain);
                }
                self.rewrite(&plain);
            }
        }
        Ok(take(&self.output))
    }

    fn rewrite(&mut self, plain: &[u8]) {
        let Some(start) = &mut self.start else { return self.parse(plain) };
        start.extend_from_slice(plain);
        if start.len() < 2 {
            return;
        }
        let start = self.start.take().unwrap_or_default();
        // With a byte order mark, browsers ignore what the header says. The
        // parser cannot read UTF-16, and would insert bytes in the middle.
        if start.starts_with(&[0xfe, 0xff]) || start.starts_with(&[0xff, 0xfe]) {
            self.rewriter = None;
        }
        self.parse(&start);
    }

    fn parse(&mut self, plain: &[u8]) {
        match &mut self.rewriter {
            Some(rewriter) => {
                if rewriter.write(plain).is_err() {
                    // The body starts, or the page needs too much memory. The
                    // parser has already passed on everything it held, so the
                    // rest of the page can follow as it is.
                    self.rewriter = None;
                }
            }
            None => self.output.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(plain),
        }
    }

    /// Ends the page and returns the rest of it.
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        // Without a header, the decoder is at the start of a part: of the first
        // one if nothing came, else of padding shorter than a header.
        let is_between_parts =
            |d: &MultiGzDecoder<_>| d.header().is_none() && (self.has_header || !self.received);
        if let Some(decoder) = self.decoder.take().filter(|d| !self.ended && !is_between_parts(d)) {
            let rest = decoder.finish().map_err(|e| format!("damaged gzip data: {e}"))?;
            self.rewrite(&rest);
        }
        // A page of one byte.
        if let Some(start) = self.start.take() {
            self.parse(&start);
        }
        if let Some(rewriter) = self.rewriter.take() {
            let _ = rewriter.end();
        }
        Ok(take(&self.output))
    }
}

/// Like `write_all` and `flush`, and notes whether a header was read, which
/// cannot be told afterwards: a decoder for the next part may have taken over.
fn decode(
    decoder: &mut MultiGzDecoder<Vec<u8>>,
    mut chunk: &[u8],
    has_header: &mut bool,
) -> std::io::Result<()> {
    while !chunk.is_empty() {
        let used = decoder.write(chunk)?;
        if used == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        *has_header |= decoder.header().is_some();
        chunk = &chunk[used..];
    }
    decoder.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn injection() -> Injection {
        Injection {
            nonce: "N".into(),
            hide: vec![".ad".into(), "a</style>".into()],
            script: "run('</script>')".into(),
            generic_url: "https://a.example/g".into(),
        }
    }

    fn rewrite(page: &[u8], encoding: Encoding, memory: usize) -> Result<Vec<u8>, String> {
        let mut rewriter = PageRewriter::new(injection(), encoding, charset("text/html").unwrap(), memory);
        let mut out = Vec::new();
        for chunk in page.chunks(7) {
            out.extend(rewriter.write(chunk)?);
        }
        out.extend(rewriter.finish()?);
        Ok(out)
    }

    fn text(page: &str) -> String {
        String::from_utf8(rewrite(page.as_bytes(), Encoding::Identity, 1 << 20).unwrap()).unwrap()
    }

    #[test]
    fn injects_once_before_page_code() {
        for (page, before) in [
            (
                "<!doctype html><html><head><script>x</script></head><body><p>a</p></body></html>",
                "<!doctype html><html><head>",
            ),
            ("<p>no head", ""),
            ("<html><body>x", "<html>"),
        ] {
            let out = text(page);
            assert!(
                out.starts_with(&format!(
                    "{before}<style nonce=\"N\">.ad{{display:none!important}}\n</style><script nonce=\"N\">"
                )),
                "{out}"
            );
            assert_eq!(out.matches("<script nonce").count(), 1);
            assert_eq!(out.replace(&injection().html(), ""), page, "the rest of the page is untouched");
        }
    }

    /// Scriptlets replace functions of the page, such as `fetch`.
    #[test]
    fn the_generic_script_starts_before_the_scriptlets() {
        let html = injection().html();
        let (generic, scriptlets) = (html.find("window.fetch.bind").unwrap(), html.find("run(").unwrap());
        assert!(generic < scriptlets, "the scriptlets come at {scriptlets}, the generic script at {generic}");
    }

    #[test]
    fn injected_strings_cannot_close_their_element() {
        let html = injection().html();
        assert_eq!(html.matches("</style>").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
    }

    /// A byte order mark counts more than the header, and what we insert would
    /// be read as other characters. Some of the text looks like tags in bytes.
    #[test]
    fn a_page_in_utf_16_passes_as_it_is() {
        for (mark, unit) in
            [([0xff, 0xfe], u16::to_le_bytes as fn(u16) -> [u8; 2]), ([0xfe, 0xff], u16::to_be_bytes)]
        {
            let text = "<html><head></head><body><p>\u{683c}\u{3c68}</p></body></html>";
            let page: Vec<u8> = mark.into_iter().chain(text.encode_utf16().flat_map(unit)).collect();
            for (encoding, sent) in [(Encoding::Identity, page.clone()), (Encoding::Gzip, gzip(&page))] {
                // The mark arrives in one piece or byte by byte.
                for size in [1, sent.len()] {
                    let mut rewriter =
                        PageRewriter::new(injection(), encoding, charset("text/html").unwrap(), 1 << 20);
                    let mut out = Vec::new();
                    for part in sent.chunks(size) {
                        out.extend(rewriter.write(part).unwrap());
                    }
                    out.extend(rewriter.finish().unwrap());
                    assert!(
                        out == page,
                        "{mark:?}, {encoding:?}, parts of {size}: {out:?} | expected: {page:?}"
                    );
                }
            }
        }
        // Too short to have a mark.
        for page in [&b""[..], b"x", b"\xff"] {
            assert_eq!(rewrite(page, Encoding::Identity, 1 << 20), Ok(page.to_vec()));
        }
    }

    #[test]
    fn gzip_pages_are_decoded() {
        let packed = gzip(b"<html><head></head>hello");
        let out = rewrite(&packed, Encoding::Gzip, 1 << 20).unwrap();
        assert!(String::from_utf8(out).unwrap().ends_with("</head>hello"));
        assert!(
            rewrite(&packed[..packed.len() - 10], Encoding::Gzip, 1 << 20).is_err(),
            "cut data is an error"
        );
        assert!(rewrite(b"not gzip at all", Encoding::Gzip, 1 << 20).is_err());
        // Several parts make one page, and some servers add padding.
        let parts = [&packed[..], &packed, &[0; 32]].concat();
        let out = String::from_utf8(rewrite(&parts, Encoding::Gzip, 1 << 20).unwrap()).unwrap();
        assert_eq!(out.matches("hello").count(), 2);
        let mut damaged = packed.clone();
        let last = damaged.len() - 6;
        damaged[last] ^= 1;
        assert!(rewrite(&damaged, Encoding::Gzip, 1 << 20).is_err(), "the checksum is verified");
    }

    #[test]
    fn a_page_above_the_memory_limit_passes_unchanged() {
        // One enormous attribute has to be buffered as a whole.
        let page =
            format!("<html><head></head><body><a title=\"{}\">x</a></body></html>", "y".repeat(200_000));
        let out = String::from_utf8(rewrite(page.as_bytes(), Encoding::Identity, 64 << 10).unwrap()).unwrap();
        assert_eq!(out.replace(&injection().html(), ""), page);
    }

    /// A server may send the head of a page long before the rest.
    #[test]
    fn a_flushed_part_of_a_gzip_page_is_passed_on_at_once() {
        // Longer than the decoder's buffer of 32 KiB, and compressible.
        let start = format!("<html><head></head><body>{}", "<p>first part</p>".repeat(4000));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(start.as_bytes()).unwrap();
        encoder.flush().unwrap();
        let mut rewriter =
            PageRewriter::new(injection(), Encoding::Gzip, charset("text/html").unwrap(), 1 << 20);
        let mut out = Vec::new();
        for part in encoder.get_ref().chunks(rewriter.step()) {
            out.extend(rewriter.write(part).unwrap());
        }
        let out = String::from_utf8(out).unwrap().replace(&injection().html(), "");
        assert_eq!(
            out.len(),
            start.len(),
            "bytes of the first part that were passed on before the rest came"
        );
    }

    #[test]
    fn meta_policies_are_adjusted() {
        let out = text(
            "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"></head>",
        );
        assert!(out.contains("content=\"script-src 'self' 'nonce-N'\""), "{out}");
    }

    /// Templates write the quotes of a policy as references, whose `;` does not
    /// end a directive.
    #[test]
    fn references_in_meta_policies_are_read_as_browsers_read_them() {
        for (content, expected) in [
            (
                "script-src &#x27;self&#x27;; object-src &#x27;none&#x27;",
                "script-src 'self' 'nonce-N'; object-src 'none'",
            ),
            (
                "script-src &#39self&#39&#59 img-src &apos;none&apos;",
                "script-src 'self' 'nonce-N'; img-src 'none'",
            ),
            (
                "script-src a.example; report-uri /r?a=1&amp;b=2&c=3",
                "script-src a.example 'nonce-N'; report-uri /r?a=1&amp;b=2&amp;c=3",
            ),
            ("script-src &quot;x&quot &lt &gt;", "script-src &quot;x&quot; < > 'nonce-N'"),
            // What this cannot read stays as it is.
            ("script-src &lpar;a&rpar;", "script-src &lpar;a&rpar;"),
        ] {
            let page = format!("<head><meta http-equiv=\"Content-Security-Policy\" content=\"{content}\">");
            let out = text(&page);
            let expected = format!("content=\"{expected}\">");
            assert!(out.ends_with(&expected), "{content:?} | expected: {expected} | received: {out}");
        }
        let out =
            text("<head><meta http-equiv=Content&#45;Security-Policy content=\"script-src a.example\">");
        assert!(out.contains("a.example 'nonce-N'"), "a name with a reference: {out}");
    }

    #[test]
    fn padding_after_gzip_and_an_empty_response_are_no_damage() {
        for page in ["<body>hello", ""] {
            for padding in 1..=12 {
                let sent = [gzip(page.as_bytes()), vec![b'\n'; padding]].concat();
                // In one piece, and in the pieces of the other tests.
                let mut whole =
                    PageRewriter::new(injection(), Encoding::Gzip, charset("text/html").unwrap(), 1 << 20);
                let in_one = whole.write(&sent).and_then(|mut out| {
                    out.extend(whole.finish()?);
                    Ok(out)
                });
                for out in [rewrite(&sent, Encoding::Gzip, 1 << 20), in_one] {
                    let out = out.unwrap_or_else(|e| panic!("{page:?} with {padding} bytes after it: {e}"));
                    let out = String::from_utf8(out).unwrap().replace(&injection().html(), "");
                    assert_eq!(out, page, "{padding} bytes of padding");
                }
            }
        }
        assert_eq!(rewrite(b"", Encoding::Gzip, 1 << 20), Ok(Vec::new()), "an empty response");
        assert!(rewrite(&gzip(b"x")[..9], Encoding::Gzip, 1 << 20).is_err(), "a cut header is damage");
    }

    #[test]
    fn a_selector_that_stays_open_takes_no_other_rule_with_it() {
        let open =
            ["div:has-text(Don't miss)", "a[title=\"x]", "a:not(.b", "a[href", "a:has(])", "a /* b", "a\\"];
        let hide = open.iter().chain([&".after"]).map(|s| s.to_string()).collect();
        let html = Injection { hide, nonce: "N".into(), ..Injection::default() }.html();
        assert_eq!(html, "<style nonce=\"N\">.after{display:none!important}\n</style>");
    }

    /// A `<meta charset>` can give the page another character set than the one
    /// that it is taken for.
    #[test]
    fn what_is_injected_is_ascii() {
        let injection = Injection {
            nonce: "N".into(),
            hide: vec!["[title=\"Реклама\"]".into(), ".\\é😀 p".into()],
            script: "run('Ре\\é😀', '\\\\é')".into(),
            generic_url: "https://a.example/é".into(),
        };
        let html = injection.html();
        assert!(html.is_ascii(), "{html}");
        for expected in [
            "[title=\"\\420 \\435 \\43a \\43b \\430 \\43c \\430 \"]{",
            ".\\e9 \\1f600  p{",
            "run('\\u0420\\u0435\\u00e9\\ud83d\\ude00', '\\\\\\u00e9')",
            "(\"https://a.example/\\u00e9\");",
        ] {
            assert!(html.contains(expected), "{expected:?} is missing: {html}");
        }
    }

    const POLICY: &str = "<meta http-equiv=Content-Security-Policy content=\"connect-src 'none'\">";

    fn gzip(page: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(page).unwrap();
        encoder.finish().unwrap()
    }

    /// `bench/meta-policies.mjs` checks the same table in real browsers.
    #[test]
    fn every_policy_that_browsers_obey_is_adjusted() {
        let cases: Vec<(String, bool)> =
            serde_json::from_str(include_str!("../tests/meta-policies.json")).unwrap();
        for (page, is_obeyed) in cases {
            let page = page.replace("POLICY", POLICY);
            for (encoding, bytes) in
                [(Encoding::Identity, page.clone().into_bytes()), (Encoding::Gzip, gzip(page.as_bytes()))]
            {
                let out = String::from_utf8(rewrite(&bytes, encoding, 1 << 20).unwrap()).unwrap();
                let is_adjusted = out.contains("connect-src https://a.example/g");
                assert!(is_adjusted || !is_obeyed, "{encoding:?}, missed policy in {page} | received: {out}");
                if !is_adjusted {
                    assert_eq!(out.replace(&injection().html(), ""), page, "{encoding:?}");
                }
            }
        }
    }

    #[test]
    fn parsing_stops_where_the_body_starts() {
        let head = "<!doctype html><html><head><title><p></title><noscript><img></noscript><!--<p>-->";
        for (start, stops) in [
            ("", false),
            ("</head>\n", false),
            ("<template><p></template>", false),
            ("<body>", true),
            ("</head><body>", true),
            ("<p>", true),
            ("<svg>", true),
            ("<x-app>", true),
        ] {
            let page = format!("{head}{start}{POLICY}{}", "<b>rest</b>".repeat(1000));
            // The elements at the end of the last page start the body as well.
            let page = if stops { page } else { page.replace("<b>rest</b>", "<link>") };
            let mut rewriter =
                PageRewriter::new(injection(), Encoding::Identity, charset("text/html").unwrap(), 1 << 20);
            let mut out = rewriter.write(page.as_bytes()).unwrap();
            assert_eq!(rewriter.is_done(), stops, "whether parsing stopped at {start:?}");
            out.extend(rewriter.write(b"<i>").unwrap());
            out.extend(rewriter.finish().unwrap());
            let out = String::from_utf8(out).unwrap();
            assert_eq!(out.contains(POLICY), stops, "whether the policy after {start:?} is as it was");
            if stops {
                assert_eq!(out.replace(&injection().html(), ""), page + "<i>");
            }
        }
    }

    #[test]
    fn gzip_is_read_to_its_end_after_parsing_stops() {
        let page = format!("<body><p>{}", "text <b>x</b>".repeat(20_000));
        let packed = gzip(page.as_bytes());
        let out = String::from_utf8(rewrite(&packed, Encoding::Gzip, 1 << 20).unwrap()).unwrap();
        assert_eq!(out.replace(&injection().html(), ""), page);
        let mut damaged = packed.clone();
        let checksum = damaged.len() - 8;
        damaged[checksum] ^= 1;
        assert!(rewrite(&damaged, Encoding::Gzip, 1 << 20).is_err(), "the checksum is verified");
        assert!(
            rewrite(&packed[..packed.len() - 4], Encoding::Gzip, 1 << 20).is_err(),
            "cut data is an error"
        );
    }

    #[test]
    fn unsafe_charsets_are_refused() {
        assert!(charset("text/html; charset=utf-16").is_none());
        assert!(charset("text/html; charset=nonsense").is_none());
        assert!(charset("text/html; charset=\"Windows-1252\"").is_some());
    }

    #[test]
    fn random_markup_never_panics() {
        let mut state = 0x9e37_79b9u64;
        let pieces = [
            "<", ">", "head", "</", "html", "\"", "=", "<!--", "script", " ", "a", "é", "\0", "<svg>", "]]>",
        ];
        for _ in 0..3_000 {
            let mut page = String::new();
            for _ in 0..40 {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                page += pieces[(state >> 33) as usize % pieces.len()];
            }
            let _ = rewrite(page.as_bytes(), Encoding::Identity, 4096);
        }
    }
}
