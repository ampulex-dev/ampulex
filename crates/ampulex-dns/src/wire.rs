//! The parts of the DNS message format a forwarder needs. Answers stay in
//! their original bytes; only ids, flags, TTLs and EDNS are rewritten.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

pub const HEADER: usize = 12;
/// Largest message with a 16-bit length prefix.
pub const MAX_MESSAGE: usize = 65_535;
/// The media type of DNS messages in HTTP (RFC 8484).
pub const MEDIA_TYPE: &str = "application/dns-message";
/// EDNS size that avoids IP fragmentation.
pub const UDP_PAYLOAD: u16 = 1232;
const MIN_UDP_PAYLOAD: u16 = 512;

pub mod qtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const HINFO: u16 = 13;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const DS: u16 = 43;
    pub const DNSKEY: u16 = 48;
    pub const NAPTR: u16 = 35;
    pub const OPT: u16 = 41;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const CAA: u16 = 257;
    pub const ANY: u16 = 255;
}

/// Keys of the parameters of HTTPS and SVCB records (RFC 9460).
pub mod parameter {
    /// The keys that a client has to know to use the record.
    pub const MANDATORY: u16 = 0;
    pub const ALPN: u16 = 1;
    pub const NO_DEFAULT_ALPN: u16 = 2;
    pub const IPV4HINT: u16 = 4;
    pub const ECH: u16 = 5;
    pub const IPV6HINT: u16 = 6;
}

pub mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
}

/// A message as it goes over a stream: after its length in two bytes.
pub(crate) fn framed(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

/// Whether the header says that this is an answer, not a query.
pub fn is_response(message: &[u8]) -> bool {
    message.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

/// Whether the sender left records out (the TC flag).
pub(crate) fn is_truncated(message: &[u8]) -> bool {
    message.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// The response code in the header; SERVFAIL when the message ends before it.
pub fn response_code(message: &[u8]) -> u8 {
    message.get(3).map_or(rcode::SERVFAIL, |flags| flags & 0x0f)
}

/// Replaces the response code of a message with a whole header.
pub(crate) fn set_response_code(message: &mut [u8], code: u8) {
    message[3] = message[3] & 0xf0 | code;
}

pub fn type_name(qtype: u16) -> String {
    let name = match qtype {
        qtype::A => "A",
        qtype::NS => "NS",
        qtype::CNAME => "CNAME",
        qtype::SOA => "SOA",
        qtype::PTR => "PTR",
        qtype::HINFO => "HINFO",
        qtype::MX => "MX",
        qtype::TXT => "TXT",
        qtype::AAAA => "AAAA",
        qtype::SRV => "SRV",
        qtype::DS => "DS",
        qtype::DNSKEY => "DNSKEY",
        qtype::NAPTR => "NAPTR",
        qtype::SVCB => "SVCB",
        qtype::HTTPS => "HTTPS",
        qtype::CAA => "CAA",
        qtype::ANY => "ANY",
        other => return format!("TYPE{other}"),
    };
    name.into()
}

pub fn code_name(code: u8) -> &'static str {
    match code {
        rcode::NOERROR => "NOERROR",
        rcode::FORMERR => "FORMERR",
        rcode::SERVFAIL => "SERVFAIL",
        rcode::NXDOMAIN => "NXDOMAIN",
        rcode::NOTIMP => "NOTIMP",
        rcode::REFUSED => "REFUSED",
        _ => "OTHER",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    BadName,
    /// Not a standard query with one question.
    Unsupported,
    /// The answer does not belong to the question.
    Mismatch,
    /// EDNS data outside the additional section.
    MisplacedEdns,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "message ends early",
            Self::BadName => "malformed name",
            Self::Unsupported => "not a standard query with one question",
            Self::Mismatch => "answer does not match the question",
            Self::MisplacedEdns => "EDNS record outside the additional section",
        })
    }
}
impl std::error::Error for WireError {}

fn u16_at(message: &[u8], at: usize) -> Result<u16, WireError> {
    match message.get(at..at + 2) {
        Some(b) => Ok(u16::from_be_bytes([b[0], b[1]])),
        None => Err(WireError::Truncated),
    }
}

fn u32_at(message: &[u8], at: usize) -> Result<u32, WireError> {
    match message.get(at..at + 4) {
        Some(b) => Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
        None => Err(WireError::Truncated),
    }
}

/// A lowercase name in dotted form, held inline so that parsing never allocates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; 254],
    len: u8,
}

impl Name {
    pub const ROOT: Self = Self { bytes: [0; 254], len: 0 };

    /// Dotted name without the trailing dot; empty for the root.
    pub fn as_str(&self) -> &str {
        // Only whole labels of UTF-8 are stored, see `push`.
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn push(&mut self, label: &[u8]) -> Result<(), WireError> {
        if !Self::is_text(label) {
            return Err(WireError::BadName);
        }
        self.append(label)
    }

    /// Names of services can have spaces and other scripts. A dot or control
    /// character inside a label could imitate another name.
    fn is_text(label: &[u8]) -> bool {
        std::str::from_utf8(label).is_ok_and(|text| !text.chars().any(|c| c == '.' || c.is_control()))
    }

    /// Like `push`, but a label that is no text keeps its place, with `?` for
    /// each byte that is no visible ASCII character or is a dot.
    fn push_masked(&mut self, label: &[u8]) -> Result<(), WireError> {
        if Self::is_text(label) {
            return self.append(label);
        }
        let mut masked = [b'?'; 63];
        for (slot, &byte) in masked.iter_mut().zip(label) {
            if byte.is_ascii_graphic() && byte != b'.' {
                *slot = byte;
            }
        }
        self.append(masked.get(..label.len()).ok_or(WireError::BadName)?)
    }

    /// Adds a label that is text.
    fn append(&mut self, label: &[u8]) -> Result<(), WireError> {
        let start = usize::from(self.len);
        let dot = usize::from(start > 0);
        let end = start + dot + label.len();
        if end > 253 {
            return Err(WireError::BadName);
        }
        if dot == 1 {
            self.bytes[start] = b'.';
        }
        for (slot, byte) in self.bytes[start + dot..end].iter_mut().zip(label) {
            *slot = byte.to_ascii_lowercase();
        }
        self.len = end as u8;
        Ok(())
    }

    /// Reads a possibly compressed name. Returns it with the offset after it.
    pub fn read(message: &[u8], at: usize) -> Result<(Self, usize), WireError> {
        let mut name = Self::ROOT;
        let after = read_labels(message, at, |label| name.push(label))?;
        Ok((name, after))
    }

    /// Reads the target of an alias for the rules, which have to see where it
    /// leads even if a label is no text: `x?.ads.com` is below `ads.com` like
    /// the name on the wire. Only a broken name is an error.
    pub fn read_alias(message: &[u8], at: usize) -> Result<Self, WireError> {
        let mut name = Self::ROOT;
        read_labels(message, at, |label| name.push_masked(label))?;
        Ok(name)
    }

    /// Appends the uncompressed wire form.
    pub fn write(&self, out: &mut Vec<u8>) {
        write_name(self.as_str(), out);
    }
}

impl std::str::FromStr for Name {
    type Err = WireError;
    fn from_str(text: &str) -> Result<Self, WireError> {
        let mut name = Self::ROOT;
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Ok(name);
        }
        for label in text.split('.') {
            if !(1..=63).contains(&label.len()) {
                return Err(WireError::BadName);
            }
            name.push(label.as_bytes())?;
        }
        Ok(name)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

fn write_name(name: &str, out: &mut Vec<u8>) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Hands each label of a possibly compressed name to `each`. Returns the offset
/// after the name.
fn read_labels(
    message: &[u8],
    mut at: usize,
    mut each: impl FnMut(&[u8]) -> Result<(), WireError>,
) -> Result<usize, WireError> {
    let mut after = None;
    // Each jump must go backwards, so malicious pointers cannot loop.
    let mut limit = at;
    // The longest name has 255 bytes, also the one for the end.
    let mut total = 1;
    loop {
        let length = usize::from(*message.get(at).ok_or(WireError::Truncated)?);
        match length {
            0 => return Ok(after.unwrap_or(at + 1)),
            1..=63 => {
                total += 1 + length;
                if total > 255 {
                    return Err(WireError::BadName);
                }
                each(message.get(at + 1..at + 1 + length).ok_or(WireError::Truncated)?)?;
                at += 1 + length;
            }
            0xc0.. => {
                let target = usize::from(u16_at(message, at)? & 0x3fff);
                if target >= limit {
                    return Err(WireError::BadName);
                }
                after.get_or_insert(at + 2);
                (at, limit) = (target, target);
            }
            _ => return Err(WireError::BadName),
        }
    }
}

/// Appends a name without compression, byte for byte.
fn copy_name(message: &[u8], at: usize, out: &mut Vec<u8>) -> Result<(), WireError> {
    read_labels(message, at, |label| {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
        Ok(())
    })?;
    out.push(0);
    Ok(())
}

fn skip_name(message: &[u8], mut at: usize) -> Result<usize, WireError> {
    loop {
        match *message.get(at).ok_or(WireError::Truncated)? {
            0 => return Ok(at + 1),
            length @ 1..=63 => at += 1 + usize::from(length),
            0xc0.. => return Ok(at + 2),
            _ => return Err(WireError::BadName),
        }
    }
}

/// EDNS facts of a client query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
}

/// A validated client query.
#[derive(Clone, Copy, Debug)]
pub struct Query {
    pub id: u16,
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub authentic_data: bool,
    pub edns: Option<Edns>,
}

impl Query {
    pub fn parse(message: &[u8]) -> Result<Self, WireError> {
        if message.len() < HEADER {
            return Err(WireError::Truncated);
        }
        let flags = u16_at(message, 2)?;
        // QR and opcode must be zero.
        if flags & 0xf800 != 0 || u16_at(message, 4)? != 1 {
            return Err(WireError::Unsupported);
        }
        let (name, at) = Name::read(message, HEADER)?;
        let (qtype, qclass) = (u16_at(message, at)?, u16_at(message, at + 2)?);
        let mut edns = None;
        for record in Records::new(message)? {
            let record = record?;
            if record.section == Section::Additional && record.rtype == qtype::OPT {
                edns = Some(Edns {
                    udp_payload: record.class.max(MIN_UDP_PAYLOAD),
                    dnssec_ok: record.ttl & 0x8000 != 0,
                });
            }
        }
        Ok(Self {
            id: u16_at(message, 0)?,
            name,
            qtype,
            qclass,
            recursion_desired: flags & 0x0100 != 0,
            authentic_data: flags & 0x0020 != 0,
            checking_disabled: flags & 0x0010 != 0,
            edns,
        })
    }

    pub fn new(name: Name, qtype: u16) -> Self {
        Self {
            id: 0,
            name,
            qtype,
            qclass: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data: false,
            edns: None,
        }
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns.is_some_and(|e| e.dnssec_ok)
    }

    /// Largest UDP answer this client accepts.
    pub fn udp_limit(&self) -> usize {
        self.edns.map_or(MIN_UDP_PAYLOAD, |e| e.udp_payload.min(UDP_PAYLOAD)).into()
    }

    /// The query sent upstream. It carries nothing about the client: no
    /// original id, letter case or EDNS options.
    pub fn encode(&self, id: u16, padded: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&id.to_be_bytes());
        // RD, plus AD to ask for the validation result without signatures.
        out.extend_from_slice(&[0x01, 0x20 | u8::from(self.checking_disabled) << 4]);
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
        self.name.write(&mut out);
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&self.qclass.to_be_bytes());
        write_opt(&mut out, self.dnssec_ok());
        if padded {
            // RFC 8467: pad queries to 128 bytes so their size reveals less.
            let missing = (128 - (out.len() + 4) % 128) % 128;
            write_padding(&mut out, missing);
        }
        out
    }
}

/// Length of the EDNS record that [`write_opt`] writes, which has no options.
const OPT_LENGTH: usize = 11;

fn write_opt(out: &mut Vec<u8>, dnssec_ok: bool) {
    out.extend_from_slice(&[0, 0, 41]);
    out.extend_from_slice(&UDP_PAYLOAD.to_be_bytes());
    out.extend_from_slice(&[0, 0, u8::from(dnssec_ok) << 7, 0, 0, 0]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Clone, Copy, Debug)]
pub struct Record {
    pub section: Section,
    /// Offset of the owner name.
    pub start: usize,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    ttl_at: usize,
    pub data: usize,
    pub end: usize,
}

impl Record {
    fn read(message: &[u8], start: usize, section: Section) -> Result<Self, WireError> {
        let at = skip_name(message, start)?;
        let data = at + 10;
        let end = data + usize::from(u16_at(message, at + 8)?);
        if end > message.len() {
            return Err(WireError::Truncated);
        }
        Ok(Self {
            section,
            start,
            rtype: u16_at(message, at)?,
            class: u16_at(message, at + 2)?,
            ttl: u32_at(message, at + 4)?,
            ttl_at: at + 4,
            data,
            end,
        })
    }
}

/// Iterates over the records of a message without copying them.
pub struct Records<'a> {
    message: &'a [u8],
    at: usize,
    remaining: [u16; 3],
}

impl<'a> Records<'a> {
    pub fn new(message: &'a [u8]) -> Result<Self, WireError> {
        let mut at = HEADER;
        for _ in 0..u16_at(message, 4)? {
            at = skip_name(message, at)? + 4;
        }
        if at > message.len() {
            return Err(WireError::Truncated);
        }
        Ok(Self { message, at, remaining: [u16_at(message, 6)?, u16_at(message, 8)?, u16_at(message, 10)?] })
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Record, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        let index = self.remaining.iter().position(|&n| n > 0)?;
        self.remaining[index] -= 1;
        let section = [Section::Answer, Section::Authority, Section::Additional][index];
        let record = Record::read(self.message, self.at, section);
        match &record {
            Ok(record) => self.at = record.end,
            Err(_) => self.remaining = [0; 3],
        }
        Some(record)
    }
}

/// A checked upstream answer, without its EDNS record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Shared by the cache and everyone who waits for it.
    pub message: Arc<[u8]>,
    pub code: u8,
    /// Seconds this answer may be reused.
    pub ttl: u32,
    pub has_cname: bool,
    pub truncated: bool,
    /// The resolver said that DNSSEC validation failed.
    pub bogus: bool,
}

/// Limits applied to the TTLs of stored answers.
#[derive(Clone, Copy, Debug)]
pub struct TtlLimits {
    pub min: u32,
    pub max: u32,
    pub negative: u32,
}

impl Answer {
    /// Checks that `message` answers `query` and extracts what caching needs.
    pub fn parse(message: &[u8], query: &Query, limits: TtlLimits) -> Result<Self, WireError> {
        if message.len() < HEADER {
            return Err(WireError::Truncated);
        }
        if !is_response(message) || u16_at(message, 4)? != 1 {
            return Err(WireError::Mismatch);
        }
        let (name, at) = Name::read(message, HEADER)?;
        if name != query.name
            || u16_at(message, at)? != query.qtype
            || u16_at(message, at + 2)? != query.qclass
        {
            return Err(WireError::Mismatch);
        }
        let mut out = message.to_vec();
        let code = response_code(message);
        let mut answered = false;
        let mut negative = None;
        let (mut ttl, mut has_cname, mut bogus) = (u32::MAX, false, false);
        let mut additional = 0u16;
        // Anything after the last record would corrupt records added later.
        let mut end = at + 4;
        for record in Records::new(message)? {
            let record = record?;
            if record.rtype == qtype::OPT {
                if record.section != Section::Additional {
                    return Err(WireError::MisplacedEdns);
                }
                // With another code, the client has an answer: resolvers add
                // these errors when asked not to validate (CD).
                bogus = code == rcode::SERVFAIL && has_bogus_error(&message[record.data..record.end]);
                // OPT describes one hop, so it is not stored. Anything after
                // it is optional and goes with it, which keeps offsets valid.
                end = record.start;
                out[10..12].copy_from_slice(&additional.to_be_bytes());
                break;
            }
            end = record.end;
            additional += u16::from(record.section == Section::Additional);
            if record.section == Section::Answer {
                if record.rtype == qtype::CNAME {
                    // One that the rules cannot read would pass them unchecked.
                    Name::read_alias(message, record.data)?;
                    has_cname = true;
                }
                answered |= record.rtype == query.qtype || query.qtype == qtype::ANY;
            }
            if record.section == Section::Authority && record.rtype == qtype::SOA {
                let minimum = record.end.checked_sub(4).map_or(Ok(0), |at| u32_at(message, at))?;
                negative = Some(minimum.min(record.ttl));
            }
            // RFC 2181: a TTL with the top bit set counts as zero.
            let clamped =
                if record.ttl > i32::MAX as u32 { 0 } else { record.ttl }.clamp(limits.min, limits.max);
            out[record.ttl_at..record.ttl_at + 4].copy_from_slice(&clamped.to_be_bytes());
            ttl = ttl.min(clamped);
        }
        out.truncate(end);
        let ttl = match code {
            rcode::NOERROR if answered => ttl,
            // Without an SOA record a negative answer must not be cached. An
            // alias before it can change sooner than that record says.
            rcode::NOERROR | rcode::NXDOMAIN => negative.unwrap_or(0).min(limits.negative).min(ttl),
            _ => 0,
        };
        Ok(Self { message: out.into(), code, ttl, has_cname, truncated: is_truncated(message), bogus })
    }

    pub fn addresses(&self) -> Vec<IpAddr> {
        addresses(&self.message)
    }
}

/// The addresses in the answer section of a message.
pub fn addresses(message: &[u8]) -> Vec<IpAddr> {
    let Ok(records) = Records::new(message) else { return Vec::new() };
    records
        .flatten()
        .filter(|r| r.section == Section::Answer)
        .filter_map(|r| {
            let data = &message[r.data..r.end];
            match r.rtype {
                qtype::A => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
                qtype::AAAA => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
                _ => None,
            }
        })
        .collect()
}

/// Where the parameters of an HTTPS or SVCB record begin.
fn parameters_start(message: &[u8], record: &Record) -> Option<usize> {
    skip_name(message, record.data + 2).ok().filter(|&at| at <= record.end)
}

/// The parameters of an HTTPS or SVCB record from `at` on. `None` is one that
/// does not fit, and the last.
fn parameters<'a>(
    message: &'a [u8],
    record: &Record,
    mut at: usize,
) -> impl Iterator<Item = Option<(u16, &'a [u8])>> {
    let record_end = record.end;
    std::iter::from_fn(move || {
        if at >= record_end {
            return None;
        }
        let parameter = (|| {
            let end = at + 4 + usize::from(u16_at(message, at + 2).ok()?);
            let value = message.get(at + 4..end).filter(|_| end <= record_end)?;
            Some((u16_at(message, at).ok()?, value, end))
        })();
        at = parameter.map_or(record_end, |(_, _, end)| end);
        Some(parameter.map(|(key, value, _)| (key, value)))
    })
}

/// The addresses that HTTPS and SVCB records suggest, with which a browser can
/// do without A and AAAA records. Damaged records have none.
pub fn address_hints(message: &[u8]) -> Vec<IpAddr> {
    let mut hints = Vec::new();
    for record in Records::new(message).into_iter().flatten().flatten() {
        if record.section != Section::Answer || !matches!(record.rtype, qtype::HTTPS | qtype::SVCB) {
            continue;
        }
        let Some(start) = parameters_start(message, &record) else { continue };
        for (key, value) in parameters(message, &record, start).map_while(|parameter| parameter) {
            match key {
                parameter::IPV4HINT => {
                    hints.extend(value.as_chunks::<4>().0.iter().map(|bytes| IpAddr::from(*bytes)));
                }
                parameter::IPV6HINT => {
                    hints.extend(value.as_chunks::<16>().0.iter().map(|bytes| IpAddr::from(*bytes)));
                }
                _ => {}
            }
        }
    }
    hints
}

/// Extended DNS Errors (RFC 8914) that mean validation failed.
fn has_bogus_error(mut options: &[u8]) -> bool {
    while let [c0, c1, l0, l1, rest @ ..] = options {
        let length = usize::from(u16::from_be_bytes([*l0, *l1]));
        let Some(data) = rest.get(..length) else { return false };
        if u16::from_be_bytes([*c0, *c1]) == 15
            && let [e0, e1, ..] = data
            && (5..=12).contains(&u16::from_be_bytes([*e0, *e1]))
        {
            return true;
        }
        options = &rest[length..];
    }
    false
}

/// Aliases in an answer, used to catch trackers hidden behind a first-party name.
pub fn cname_targets(message: &[u8]) -> impl Iterator<Item = Name> + '_ {
    Records::new(message)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|r| r.section == Section::Answer && r.rtype == qtype::CNAME)
        .filter_map(|r| Name::read_alias(message, r.data).ok())
}

/// Turns the stored answer in `out` into the reply for one client: its id,
/// letter case, flags and EDNS, with TTLs reduced by `age`. `limit` is the
/// largest message allowed.
pub fn personalize(out: &mut Vec<u8>, request: &[u8], query: &Query, age: Age, limit: usize) {
    finish_reply(out, request, query, Some(age), limit);
}

#[derive(Clone, Copy, Debug)]
pub enum Age {
    /// Seconds since the answer was stored.
    Fresh(u32),
    /// Expired: every TTL becomes this short value.
    Stale(u32),
}

fn finish_reply(out: &mut Vec<u8>, request: &[u8], query: &Query, age: Option<Age>, limit: usize) {
    out[..2].copy_from_slice(&query.id.to_be_bytes());
    let keep_ad = query.authentic_data || query.dnssec_ok();
    // TC stays: an upstream can cut an answer short on any transport.
    out[2] = 0x80 | (out[2] & 0x02) | u8::from(query.recursion_desired);
    out[3] = 0x80 | (out[3] & if keep_ad { 0x2f } else { 0x0f }) | u8::from(query.checking_disabled) << 4;
    // Some clients compare the question byte by byte, including letter case.
    // A name may be compressed in only one of the two messages, so the end
    // comes from the reply.
    let question_end = skip_name(out, HEADER).unwrap_or(HEADER);
    if let (Some(own), Some(asked)) = (out.get_mut(HEADER..question_end), request.get(HEADER..question_end))
        && own.eq_ignore_ascii_case(asked)
    {
        own.copy_from_slice(asked);
    }
    if let Some(age) = age {
        let count: u32 = [6, 8, 10].map(|at| u32::from(u16_at(out, at).unwrap_or(0))).iter().sum();
        let mut at = question_end + 4;
        for _ in 0..count {
            let Ok(record) = Record::read(out, at, Section::Answer) else { break };
            let ttl = match age {
                Age::Fresh(seconds) => record.ttl.saturating_sub(seconds),
                Age::Stale(ttl) => ttl,
            };
            out[record.ttl_at..record.ttl_at + 4].copy_from_slice(&ttl.to_be_bytes());
            at = record.end;
        }
    }
    let opt = if query.edns.is_some() { OPT_LENGTH } else { 0 };
    if out.len() + opt > limit {
        out.truncate((question_end + 4).min(out.len()));
        out[2] |= 0x02;
        out[6..12].fill(0);
    }
    if query.edns.is_some() {
        write_opt(out, query.dnssec_ok());
        let count = u16::from_be_bytes([out[10], out[11]]) + 1;
        out[10..12].copy_from_slice(&count.to_be_bytes());
    }
}

/// Lowers the TTLs of a reply to `longest`.
pub fn cap_ttls(reply: &mut [u8], longest: u32) {
    let Ok(mut at) = Records::new(reply).map(|records| records.at) else { return };
    while let Ok(record) = Record::read(reply, at, Section::Answer) {
        // The TTL of an EDNS record has flags.
        if record.rtype != qtype::OPT && record.ttl > longest {
            reply[record.ttl_at..record.ttl_at + 4].copy_from_slice(&longest.to_be_bytes());
        }
        at = record.end;
    }
}

/// The EDNS option that only fills a message (RFC 7830).
const PADDING: u16 = 12;
/// Answers to clients that pad are filled to a multiple of this (RFC 8467).
const ANSWER_BLOCK: usize = 468;

/// Whether a query asks for a padded answer, by padding itself.
pub fn wants_padding(request: &[u8]) -> bool {
    let Ok(records) = Records::new(request) else { return false };
    records.map_while(Result::ok).filter(|r| r.rtype == qtype::OPT).any(|opt| {
        let mut options = &request[opt.data..opt.end];
        while let [a, b, c, d, rest @ ..] = options {
            if u16::from_be_bytes([*a, *b]) == PADDING {
                return true;
            }
            options = rest.get(usize::from(u16::from_be_bytes([*c, *d]))..).unwrap_or_default();
        }
        false
    })
}

/// Pads a reply to the next block, or as far as a message can go. Only a reply
/// that ends with the empty EDNS record written here can take it.
pub fn pad(reply: &mut Vec<u8>) {
    let Ok(mut records) = Records::new(reply) else { return };
    let end = reply.len();
    let is_last_and_empty = |r: Record| r.rtype == qtype::OPT && r.data == r.end && r.end == end;
    if !records.any(|r| r.is_ok_and(is_last_and_empty)) || end + 4 > MAX_MESSAGE {
        return;
    }
    let missing = ((ANSWER_BLOCK - (end + 4) % ANSWER_BLOCK) % ANSWER_BLOCK).min(MAX_MESSAGE - end - 4);
    write_padding(reply, missing);
}

/// Appends an option of `length` zeros to a message that ends with an EDNS
/// record without options.
fn write_padding(message: &mut Vec<u8>, length: usize) {
    let end = message.len();
    // The length of the record's data: this option alone.
    message[end - 2..].copy_from_slice(&(length as u16 + 4).to_be_bytes());
    message.extend_from_slice(&PADDING.to_be_bytes());
    message.extend_from_slice(&(length as u16).to_be_bytes());
    message.resize(end + 4 + length, 0);
}

/// Seconds a reply stays good, for caches that only see the message around it:
/// its smallest TTL. 0 for errors and replies without records.
pub fn freshness(reply: &[u8]) -> u32 {
    if reply.len() < HEADER || !matches!(response_code(reply), rcode::NOERROR | rcode::NXDOMAIN) {
        return 0;
    }
    let Ok(records) = Records::new(reply) else { return 0 };
    let ttls = records.map_while(Result::ok).filter(|r| r.rtype != qtype::OPT).map(|record| {
        // "Nothing here" lasts no longer than the minimum of the SOA.
        let is_soa = record.section == Section::Authority && record.rtype == qtype::SOA;
        let minimum = is_soa.then(|| u32_at(reply, record.end.saturating_sub(4)).ok()).flatten();
        minimum.map_or(record.ttl, |minimum| minimum.min(record.ttl))
    });
    ttls.min().unwrap_or(0)
}

/// Data of a locally generated answer.
#[derive(Clone, Copy, Debug)]
pub enum LocalData<'a> {
    /// Addresses of the wrong family for the question are left out.
    Addresses(&'a [IpAddr]),
    Name(&'a Name),
    /// "This exists, but there is no such record" or an error code.
    Empty,
}

/// Writes an answer generated here: blocks, records and errors.
pub fn write_local(
    out: &mut Vec<u8>,
    request: &[u8],
    query: &Query,
    code: u8,
    data: LocalData<'_>,
    ttl: u32,
    limit: usize,
) {
    out.clear();
    out.extend_from_slice(&[0, 0, 0, code]);
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    query.name.write(out);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    let mut answers = 0u16;
    let mut record = |out: &mut Vec<u8>, rtype: u16, data: &[u8]| {
        // The owner is always the question name, at offset 12.
        out.extend_from_slice(&[0xc0, 12]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        answers += 1;
    };
    match data {
        LocalData::Addresses(addresses) => {
            for address in addresses {
                match (address, query.qtype) {
                    (IpAddr::V4(v4), qtype::A) => record(out, qtype::A, &v4.octets()),
                    (IpAddr::V6(v6), qtype::AAAA) => record(out, qtype::AAAA, &v6.octets()),
                    _ => {}
                }
            }
        }
        LocalData::Name(name) => {
            let rtype = if query.qtype == qtype::PTR { qtype::PTR } else { qtype::CNAME };
            let mut target = Vec::with_capacity(64);
            name.write(&mut target);
            record(out, rtype, &target);
        }
        LocalData::Empty => {}
    }
    out[6..8].copy_from_slice(&answers.to_be_bytes());
    if answers == 0 && matches!(code, rcode::NOERROR | rcode::NXDOMAIN) {
        // An SOA record lets clients cache "nothing here" for `ttl` seconds.
        out[9] = 1;
        out.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 22, 0, 0]);
        for value in [1, 3600, 600, 86_400, ttl] {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
    finish_reply(out, request, query, None, limit);
}

/// Error reply for a message that could not be parsed; `None` when even that
/// would be unsafe, for example for another server's answer.
pub fn write_format_error(out: &mut Vec<u8>, request: &[u8], error: WireError) -> Option<()> {
    if request.len() < HEADER || is_response(request) {
        return None;
    }
    let code = if error == WireError::Unsupported { rcode::NOTIMP } else { rcode::FORMERR };
    out.clear();
    out.extend_from_slice(&request[..2]);
    out.extend_from_slice(&[0x80 | (request[2] & 0x79), 0x80 | code, 0, 0, 0, 0, 0, 0, 0, 0]);
    Some(())
}

/// What a client must not learn from HTTPS and SVCB records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unwanted {
    pub ech: bool,
    pub ipv6_hints: bool,
    pub http3: bool,
}

/// The protocols without HTTP/3 and its drafts, or `None` if it is not there.
fn without_http3(protocols: &[u8]) -> Option<Vec<u8>> {
    let mut kept = Vec::new();
    let mut rest = protocols;
    while let Some((&length, after)) = rest.split_first() {
        let (id, next) = after.split_at_checked(length.into())?;
        if id != b"h3" && !id.starts_with(b"h3-") {
            kept.push(length);
            kept.extend_from_slice(id);
        }
        rest = next;
    }
    (kept.len() < protocols.len()).then_some(kept)
}

/// The parameters of one record without the unwanted ones. `None` if nothing is
/// left with which a client could connect.
fn wanted_parameters(parameters: &[(u16, &[u8])], unwanted: Unwanted) -> Option<Vec<u8>> {
    let protocols = parameters.iter().find(|(key, _)| unwanted.http3 && *key == parameter::ALPN);
    let protocols = protocols.and_then(|(_, value)| without_http3(value));
    let has_default = !parameters.iter().any(|(key, _)| *key == parameter::NO_DEFAULT_ALPN);
    let only_http3 = protocols.as_ref().is_some_and(Vec::is_empty);
    if only_http3 && !has_default {
        return None;
    }
    let is_removed = |key: u16| match key {
        parameter::ECH => unwanted.ech,
        parameter::IPV6HINT => unwanted.ipv6_hints,
        // An empty list is not allowed. Without one, HTTP/1.1 is meant.
        parameter::ALPN => only_http3,
        _ => false,
    };
    let mut data = Vec::new();
    for &(key, value) in parameters {
        // A record is invalid when a mandatory key is missing.
        let mandatory: Vec<u8>;
        let value = match key {
            _ if is_removed(key) => continue,
            parameter::ALPN => protocols.as_deref().unwrap_or(value),
            parameter::MANDATORY => {
                let keys = value.as_chunks::<2>().0.iter();
                mandatory =
                    keys.filter(|key| !is_removed(u16::from_be_bytes(**key))).flatten().copied().collect();
                // The list of them must not be empty.
                if mandatory.is_empty() {
                    continue;
                }
                &mandatory
            }
            _ => value,
        };
        data.extend_from_slice(&key.to_be_bytes());
        data.extend_from_slice(&(value.len() as u16).to_be_bytes());
        data.extend_from_slice(value);
    }
    Some(data)
}

/// Removes what is unwanted from HTTPS and SVCB records, also from the list of
/// mandatory keys. Returns `None` when there is nothing to remove.
pub fn strip_parameters(message: &[u8], unwanted: Unwanted) -> Option<Vec<u8>> {
    let mut found = false;
    let mut kept = Vec::new();
    for record in Records::new(message).ok()? {
        let record = record.ok()?;
        if record.section != Section::Answer {
            break;
        }
        let mut data = Vec::new();
        if matches!(record.rtype, qtype::HTTPS | qtype::SVCB) {
            let start = parameters_start(message, &record)?;
            let all: Vec<_> = parameters(message, &record, start).collect::<Option<_>>()?;
            let wanted = wanted_parameters(&all, unwanted);
            found |= wanted.as_deref() != Some(&message[start..record.end]);
            let Some(wanted) = wanted else { continue };
            data.extend_from_slice(&message[record.data..start]);
            data.extend_from_slice(&wanted);
        } else if record.rtype == qtype::CNAME {
            copy_name(message, record.data, &mut data).ok()?;
        } else {
            // Signatures no longer match the changed records.
            continue;
        }
        kept.push((record, data));
    }
    if !found {
        return None;
    }
    let question_end = skip_name(message, HEADER).ok()? + 4;
    let mut out = message.get(..question_end)?.to_vec();
    // The answer changed, so it can no longer claim to be authenticated.
    out[3] &= !0x20;
    out[6..12].fill(0);
    out[6..8].copy_from_slice(&(kept.len() as u16).to_be_bytes());
    for (record, data) in kept {
        // Names are written in full because removing bytes moved every offset.
        copy_name(message, record.start, &mut out).ok()?;
        out.extend_from_slice(&record.rtype.to_be_bytes());
        out.extend_from_slice(&record.class.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    Some(out)
}

/// The first address of the range that a name of a reverse zone is about:
/// `1.168.192.in-addr.arpa`, and names below it such as those of service
/// discovery, are about addresses that begin with `192.168.1`.
pub fn reverse_range(name: &str) -> Option<IpAddr> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let mut octets = [0u8; 4];
        let numbers = labels.rsplit('.').map_while(|label| label.parse().ok());
        octets.iter_mut().zip(numbers).for_each(|(octet, number)| *octet = number);
        return Some(IpAddr::from(octets));
    }
    let labels = name.strip_suffix(".ip6.arpa")?;
    let mut address = 0u128;
    let nibbles =
        labels.rsplit('.').map_while(|label| u8::from_str_radix(label, 16).ok().filter(|_| label.len() == 1));
    for (place, nibble) in nibbles.take(32).enumerate() {
        address |= u128::from(nibble) << (124 - 4 * place);
    }
    Some(Ipv6Addr::from(address).into())
}

/// The address a reverse-lookup name stands for.
pub fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let mut octets = [0u8; 4];
        let mut parts = labels.split('.');
        for octet in octets.iter_mut().rev() {
            *octet = parts.next()?.parse().ok()?;
        }
        return parts.next().is_none().then(|| IpAddr::from(octets));
    }
    let labels = name.strip_suffix(".ip6.arpa")?;
    let mut octets = [0u8; 16];
    let mut count = 0;
    for label in labels.split('.') {
        let nibble = u8::from_str_radix(label, 16).ok().filter(|_| label.len() == 1)?;
        let octet = octets.get_mut(15usize.checked_sub(count / 2)?)?;
        *octet |= if count % 2 == 0 { nibble } else { nibble << 4 };
        count += 1;
    }
    (count == 32).then(|| IpAddr::from(octets))
}

/// The name with which a reverse lookup asks about an address.
pub fn reverse_name(address: IpAddr) -> Name {
    use fmt::Write;
    let mut text = String::with_capacity(72);
    // Writing to a string cannot fail.
    let _ = match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            write!(text, "{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            for octet in v6.octets().into_iter().rev() {
                let _ = write!(text, "{:x}.{:x}.", octet & 15, octet >> 4);
            }
            write!(text, "ip6.arpa")
        }
    };
    text.parse().unwrap_or(Name::ROOT)
}

/// The name that an answer gives for the reverse name `asked`, also behind
/// aliases, with which a provider hands on a part of its zone (RFC 2317).
pub fn pointer(message: &[u8], asked: &Name) -> Option<Name> {
    let mut owner = *asked;
    for record in Records::new(message).ok()?.map_while(Result::ok) {
        // The top bit of the class has another meaning in multicast DNS.
        if record.section != Section::Answer
            || record.class & 0x7fff != 1
            || !matches!(record.rtype, qtype::PTR | qtype::CNAME)
            || Name::read(message, record.start).ok()?.0 != owner
        {
            continue;
        }
        let (target, _) = Name::read(message, record.data).ok().filter(|(_, end)| *end == record.end)?;
        if record.rtype == qtype::PTR {
            return Some(target);
        }
        owner = target;
    }
    None
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Builds an upstream-style answer. Records are `(type, ttl, data)`.
    pub fn response(
        query: &Query,
        code: u8,
        records: &[(u16, u32, Vec<u8>)],
        authority: &[(u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = vec![0, 0, 0x81, 0x80 | code, 0, 1];
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        query.name.write(&mut out);
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&query.qclass.to_be_bytes());
        for (rtype, ttl, data) in records.iter().chain(authority) {
            out.extend_from_slice(&[0xc0, 12]);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&[0, 1]);
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        write_opt(&mut out, false);
        out
    }

    pub fn soa(minimum: u32) -> Vec<u8> {
        let mut data = vec![0, 0];
        for value in [1, 2, 3, 4, minimum] {
            data.extend_from_slice(&value.to_be_bytes());
        }
        data
    }

    pub fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_name(name, &mut out);
        out
    }

    pub const LIMITS: TtlLimits = TtlLimits { min: 0, max: 86_400, negative: 900 };
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};

    #[test]
    fn a_frame_starts_with_the_length_in_two_bytes() {
        assert_eq!(framed(&[7; 258])[..3], [1, 2, 7]);
        assert_eq!(framed(&[7; 258]).len(), 260);
    }

    fn write_reply(out: &mut Vec<u8>, stored: &[u8], request: &[u8], query: &Query, age: Age, limit: usize) {
        out.clear();
        out.extend_from_slice(stored);
        personalize(out, request, query, age, limit);
    }

    fn query(name: &str, qtype: u16) -> Query {
        Query {
            id: 0xbeef,
            edns: Some(Edns { udp_payload: 1232, dnssec_ok: false }),
            ..Query::new(name.parse().unwrap(), qtype)
        }
    }

    fn ttls(message: &[u8]) -> Vec<u32> {
        Records::new(message)
            .unwrap()
            .map(|r| r.unwrap())
            .filter(|r| r.rtype != qtype::OPT)
            .map(|r| r.ttl)
            .collect()
    }

    /// A query for `name` whose EDNS record carries `options`.
    fn with_options(name: &str, options: &[u8]) -> Vec<u8> {
        let mut request = query(name, qtype::A).encode(7, false);
        let at = request.len() - 2;
        request[at..].copy_from_slice(&(options.len() as u16).to_be_bytes());
        request.extend_from_slice(options);
        request
    }

    #[test]
    fn only_a_query_with_padding_asks_for_a_padded_answer() {
        assert!(wants_padding(&query("example.com", qtype::A).encode(7, true)));
        // Behind a cookie option.
        assert!(wants_padding(&with_options("example.com", &[0, 10, 0, 1, 9, 0, 12, 0, 0])));
        assert!(!wants_padding(&query("example.com", qtype::A).encode(7, false)));
        assert!(!wants_padding(&with_options("example.com", &[0, 10, 0, 1, 12])));
        assert!(!wants_padding(&with_options("example.com", &[0, 10, 255, 255])), "cut off");
        assert!(!wants_padding(&[0; 4]));
    }

    #[test]
    fn answers_are_padded_to_whole_blocks() {
        let request = query("example.com", qtype::A).encode(7, true);
        let parsed = Query::parse(&request).unwrap();
        // Around the sizes at which a second block begins, and a large one.
        for count in [1, 24, 25, 26, 27, 4000] {
            let addresses = vec![IpAddr::from([192, 0, 2, 1]); count];
            let mut reply = Vec::new();
            write_local(&mut reply, &request, &parsed, 0, LocalData::Addresses(&addresses), 60, MAX_MESSAGE);
            let plain = reply.len();
            pad(&mut reply);
            let expected = (plain + 4).next_multiple_of(ANSWER_BLOCK).min(MAX_MESSAGE);
            assert_eq!(reply.len(), expected, "{count} addresses, {plain} bytes");
            let records: Vec<_> = Records::new(&reply).unwrap().map(Result::unwrap).collect();
            assert_eq!(records.last().unwrap().end, reply.len(), "{count} addresses");
        }
        // Without EDNS there is no place for it.
        let mut reply = Vec::new();
        let bare = Query::new("example.com".parse().unwrap(), qtype::A);
        write_local(&mut reply, &request, &bare, 0, LocalData::Empty, 60, MAX_MESSAGE);
        let plain = reply.clone();
        pad(&mut reply);
        assert_eq!(reply, plain);
    }

    #[test]
    fn capped_ttls_leave_shorter_ones_and_edns_alone() {
        let query =
            Query { edns: Some(Edns { udp_payload: 1232, dnssec_ok: true }), ..query("a.b", qtype::A) };
        let addresses = ["10.0.0.1", "10.0.0.2"].map(|address| address.parse().unwrap());
        for (ttl, data, count) in [(300, LocalData::Addresses(&addresses), 2), (300, LocalData::Empty, 1)] {
            let mut reply = Vec::new();
            write_local(&mut reply, &query.encode(1, false), &query, rcode::NOERROR, data, ttl, MAX_MESSAGE);
            let before = reply.clone();
            cap_ttls(&mut reply, 301);
            assert_eq!(reply, before, "TTLs that are not longer");
            cap_ttls(&mut reply, 20);
            let found: Vec<_> = Records::new(&reply).unwrap().map(|r| r.unwrap()).collect();
            let (edns, others) = found.split_last().unwrap();
            assert_eq!(edns.ttl, 1 << 15, "the flag of DNSSEC in {data:?}");
            assert_eq!(others.iter().map(|r| r.ttl).collect::<Vec<_>>(), vec![20; count], "{data:?}");
            assert_eq!(freshness(&reply), 20, "{data:?}");
        }
        cap_ttls(&mut [0; 5], 1);
    }

    #[test]
    fn an_answer_stays_good_as_long_as_its_shortest_record() {
        let request = query("example.com", qtype::A).encode(7, false);
        let parsed = Query::parse(&request).unwrap();
        let local = |code, data, ttl| {
            let mut reply = Vec::new();
            write_local(&mut reply, &request, &parsed, code, data, ttl, MAX_MESSAGE);
            reply
        };
        let address = [IpAddr::from([192, 0, 2, 1])];
        assert_eq!(freshness(&local(rcode::NOERROR, LocalData::Addresses(&address), 60)), 60);
        assert_eq!(freshness(&local(rcode::NXDOMAIN, LocalData::Empty, 90)), 90);
        assert_eq!(freshness(&local(rcode::SERVFAIL, LocalData::Empty, 90)), 0);
        assert_eq!(freshness(&[0; 4]), 0);
        // The minimum of an SOA is smaller than its TTL.
        let mut negative = local(rcode::NOERROR, LocalData::Empty, 300);
        let at = negative.len() - OPT_LENGTH - 4;
        negative[at..at + 4].copy_from_slice(&30u32.to_be_bytes());
        assert_eq!(freshness(&negative), 30);
    }

    #[test]
    fn an_edns_record_in_the_wrong_section_is_refused() {
        let query = query("example.com", qtype::A);
        // The response ends with an EDNS record; count it as an answer.
        let mut message = response(&query, rcode::NOERROR, &[], &[]);
        (message[7], message[11]) = (1, 0);
        assert_eq!(Answer::parse(&message, &query, LIMITS), Err(WireError::MisplacedEdns));
    }

    #[test]
    fn bytes_after_the_last_record_are_dropped() {
        let query = query("example.com", qtype::A);
        let clean = Answer::parse(
            &response(&query, rcode::NOERROR, &[(qtype::A, 60, vec![192, 0, 2, 1])], &[]),
            &query,
            LIMITS,
        )
        .unwrap();
        // The stored form has no EDNS record that would end it.
        let mut message = clean.message.to_vec();
        message.extend_from_slice(b"junk");
        let answer = Answer::parse(&message, &query, LIMITS).unwrap();
        assert_eq!(answer.message, clean.message);
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &query.encode(1, false), &query, Age::Fresh(0), 512);
        assert!(Records::new(&out).unwrap().all(|r| r.is_ok()), "{out:?}");
    }

    #[test]
    fn a_question_that_points_into_the_header_gets_an_intact_reply() {
        // The id doubles as the name "a": a label of one byte, ended by the flags.
        let request = [1, b'a', 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 1, 0, 1];
        let query = Query::parse(&request).unwrap();
        assert_eq!(query.name.as_str(), "a");
        let message = response(&query, rcode::NOERROR, &[(qtype::A, 60, vec![192, 0, 2, 1])], &[]);
        let answer = Answer::parse(&message, &query, LIMITS).unwrap();
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &request, &query, Age::Fresh(10), 512);
        assert_eq!(ttls(&out), [50]);
        write_reply(&mut out, &answer.message, &request, &query, Age::Fresh(10), 20);
        assert_eq!(Name::read(&out, HEADER).unwrap(), (query.name, 15), "{out:?}");
        assert_eq!(out.len(), 19, "a truncated reply keeps the whole question");
    }

    #[test]
    fn encoded_query_parses_back_and_padding_hides_length() {
        for name in ["a.b", "www.example.com", "x"] {
            let original = query(name, qtype::AAAA);
            let bytes = original.encode(7, true);
            assert_eq!(bytes.len() % 128, 0, "{name}");
            let parsed = Query::parse(&bytes).unwrap();
            assert_eq!((parsed.id, parsed.name, parsed.qtype), (7, original.name, qtype::AAAA));
            assert_eq!(parsed.edns, Some(Edns { udp_payload: UDP_PAYLOAD, dnssec_ok: false }));
        }
    }

    #[test]
    fn names_are_lowercased_and_hostile_ones_rejected() {
        let mut message = vec![0; HEADER];
        message.extend_from_slice(b"\x03WwW\x07ExAmple\x00");
        assert_eq!(Name::read(&message, HEADER).unwrap().0.as_str(), "www.example");
        // A pointer to itself, a dot inside a label, and a name that ends early.
        for bad in [&b"\xc0\x0c"[..], b"\x03a.b\x00", b"\x05ab"] {
            let mut message = vec![0; HEADER];
            message.extend_from_slice(bad);
            assert!(Name::read(&message, HEADER).is_err(), "{bad:?}");
        }
        assert!("a..b".parse::<Name>().is_err());
        assert!("a".repeat(64).parse::<Name>().is_err());
    }

    #[test]
    fn answer_ttls_are_clamped_aged_and_edns_removed() {
        let query = query("example.com", qtype::A);
        let raw = response(
            &query,
            0,
            &[(qtype::A, 300, vec![1, 2, 3, 4]), (qtype::A, 90_000, vec![5, 6, 7, 8])],
            &[],
        );
        let answer = Answer::parse(&raw, &query, LIMITS).unwrap();
        assert_eq!((answer.ttl, answer.code, answer.truncated), (300, 0, false));
        assert_eq!(ttls(&answer.message), [300, 86_400]);
        assert_eq!(answer.addresses(), ["1.2.3.4".parse::<IpAddr>().unwrap(), "5.6.7.8".parse().unwrap()]);

        let request = query.encode(0, false);
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &request, &query, Age::Fresh(100), 1232);
        assert_eq!(ttls(&out), [200, 86_300]);
        assert_eq!(out[..2], [0xbe, 0xef]);
        assert_eq!(out[10..12], [0, 1], "client with EDNS gets an OPT record");
        write_reply(&mut out, &answer.message, &request, &query, Age::Stale(30), 1232);
        assert_eq!(ttls(&out), [30, 30]);
    }

    #[test]
    fn many_records_are_all_aged() {
        let query = query("example.com", qtype::A);
        let records: Vec<_> = (0..100).map(|n| (qtype::A, 100, vec![10, 0, 0, n])).collect();
        let answer = Answer::parse(&response(&query, 0, &records, &[]), &query, LIMITS).unwrap();
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &query.encode(0, false), &query, Age::Fresh(1), MAX_MESSAGE);
        assert_eq!(ttls(&out), vec![99; 100]);
    }

    #[test]
    fn letter_case_of_the_question_is_echoed() {
        let query = query("example.com", qtype::A);
        let answer =
            Answer::parse(&response(&query, 0, &[(qtype::A, 60, vec![1; 4])], &[]), &query, LIMITS).unwrap();
        let mut request = query.encode(0, false);
        request[13] = b'E';
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &request, &query, Age::Fresh(0), 1232);
        assert_eq!(&out[12..25], b"\x07Example\x03com\x00");
    }

    #[test]
    fn oversized_reply_is_truncated_but_valid() {
        let query = Query { edns: None, ..query("example.com", qtype::A) };
        let records: Vec<_> = (0..60).map(|n| (qtype::A, 100, vec![10, 0, 0, n])).collect();
        let answer = Answer::parse(&response(&query, 0, &records, &[]), &query, LIMITS).unwrap();
        let mut out = Vec::new();
        write_reply(
            &mut out,
            &answer.message,
            &query.encode(0, false),
            &query,
            Age::Fresh(0),
            query.udp_limit(),
        );
        assert_eq!(out.len(), HEADER + 13 + 4);
        assert_eq!(out[2] & 2, 2, "TC flag");
        assert_eq!(Records::new(&out).unwrap().count(), 0);
    }

    #[test]
    fn negative_answers_use_the_soa_and_errors_are_not_cached() {
        let query = query("nope.example.com", qtype::A);
        let ttl = |code, authority: &[_]| {
            Answer::parse(&response(&query, code, &[], authority), &query, LIMITS).unwrap().ttl
        };
        assert_eq!(ttl(rcode::NXDOMAIN, &[(qtype::SOA, 3600, soa(120))]), 120);
        assert_eq!(ttl(rcode::NOERROR, &[(qtype::SOA, 60, soa(120))]), 60);
        assert_eq!(ttl(rcode::NXDOMAIN, &[(qtype::SOA, 9999, soa(9999))]), 900);
        assert_eq!(ttl(rcode::NXDOMAIN, &[]), 0);
        assert_eq!(ttl(rcode::SERVFAIL, &[(qtype::SOA, 3600, soa(120))]), 0);
    }

    #[test]
    fn answers_to_other_questions_are_rejected() {
        let asked = query("example.com", qtype::A);
        for other in [query("example.net", qtype::A), query("example.com", qtype::AAAA)] {
            let raw = response(&other, 0, &[], &[]);
            assert_eq!(Answer::parse(&raw, &asked, LIMITS), Err(WireError::Mismatch));
        }
        assert!(Answer::parse(&asked.encode(1, false), &asked, LIMITS).is_err(), "a query is not an answer");
    }

    #[test]
    fn validation_errors_count_only_with_servfail() {
        let query = query("example.com", qtype::A);
        let is_bogus = |raw: &[u8]| Answer::parse(raw, &query, LIMITS).unwrap().bogus;
        // Resolvers also add them to answers they did not validate, as asked.
        for (code, expected) in [(rcode::SERVFAIL, true), (rcode::NOERROR, false), (rcode::NXDOMAIN, false)] {
            let mut raw = response(&query, code, &[], &[]);
            assert!(!is_bogus(&raw), "{} without an error", code_name(code));
            let length_at = raw.len() - 2;
            raw[length_at..].copy_from_slice(&[0, 6]);
            raw.extend_from_slice(&[0, 15, 0, 2, 0, 6]);
            assert_eq!(is_bogus(&raw), expected, "{}", code_name(code));
        }
    }

    #[test]
    fn a_negative_answer_behind_an_alias_lasts_no_longer_than_the_alias() {
        let query = query("www.example.com", qtype::A);
        for code in [rcode::NOERROR, rcode::NXDOMAIN] {
            let alias = [(qtype::CNAME, 30, wire_name("gone.example.com"))];
            let raw = response(&query, code, &alias, &[(qtype::SOA, 3600, soa(600))]);
            assert_eq!(Answer::parse(&raw, &query, LIMITS).unwrap().ttl, 30, "{}", code_name(code));
        }
    }

    #[test]
    fn the_truncation_flag_of_an_upstream_answer_stays() {
        let query = query("example.com", qtype::A);
        let mut raw = response(&query, rcode::NOERROR, &[(qtype::A, 60, vec![192, 0, 2, 1])], &[]);
        raw[2] |= 0x02;
        let answer = Answer::parse(&raw, &query, LIMITS).unwrap();
        let mut out = Vec::new();
        write_reply(&mut out, &answer.message, &query.encode(1, false), &query, Age::Fresh(0), 1232);
        assert_eq!(out[2] & 0x02, 0x02, "TC flag | received flags: {:#04x}", out[2]);
    }

    #[test]
    fn spaces_and_utf8_are_part_of_names() {
        for (label, expected) in [("My Printer", "my printer.lan"), ("Caf\u{e9}", "caf\u{e9}.lan")] {
            let mut message = vec![0; HEADER];
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
            message.extend_from_slice(b"\x03lan\x00");
            let name = Name::read(&message, HEADER).map(|(name, _)| name);
            assert_eq!(name.as_ref().map(Name::as_str), Ok(expected), "{label:?}");
        }
        // Control characters, also those of two bytes, and bytes that are no UTF-8.
        for bad in
            [&b"\x01\x00\x00"[..], b"\x01\x1f\x00", b"\x01\x7f\x00", b"\x02\xc2\x85\x00", b"\x01\xff\x00"]
        {
            let mut message = vec![0; HEADER];
            message.extend_from_slice(bad);
            assert_eq!(Name::read(&message, HEADER), Err(WireError::BadName), "{bad:?}");
        }
    }

    #[test]
    fn local_answers() {
        let query = query("nas.lan", qtype::A);
        let request = query.encode(0, false);
        let mut out = Vec::new();
        let addresses = ["192.168.1.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        write_local(&mut out, &request, &query, 0, LocalData::Addresses(&addresses), 60, 1232);
        assert_eq!(Answer::parse(&out, &query, LIMITS).unwrap().addresses(), [addresses[0]]);
        write_local(&mut out, &request, &query, rcode::NXDOMAIN, LocalData::Empty, 60, 1232);
        let answer = Answer::parse(&out, &query, LIMITS).unwrap();
        assert_eq!((answer.code, answer.ttl), (rcode::NXDOMAIN, 60));
        let target = "server.lan".parse().unwrap();
        write_local(&mut out, &request, &query, 0, LocalData::Name(&target), 60, 1232);
        assert_eq!(cname_targets(&out).collect::<Vec<_>>(), [target]);
    }

    const NO_ECH: Unwanted = Unwanted { ech: true, ipv6_hints: false, http3: false };

    #[test]
    fn http3_is_removed_from_the_protocols() {
        let query = query("www.example.com", qtype::HTTPS);
        let port = [0, 3, 0, 2, 1, 187];
        // The parameters before and after; `None` when the record leaves.
        for (parameters, expected) in [
            (&b"\0\x01\0\x06\x02h3\x02h2"[..], Some(&b"\0\x01\0\x03\x02h2"[..])),
            (b"\0\x01\0\x0c\x05h3-29\x02h2\x02h3", Some(b"\0\x01\0\x03\x02h2")),
            // Only HTTP/3, beside the HTTP/1.1 that is always meant.
            (b"\0\x01\0\x03\x02h3", Some(b"")),
            // mandatory=alpn: the key leaves with the parameter.
            (b"\0\0\0\x02\0\x01\0\x01\0\x03\x02h3", Some(b"")),
            (b"\0\0\0\x02\0\x01\0\x01\0\x06\x02h2\x02h3", Some(b"\0\0\0\x02\0\x01\0\x01\0\x03\x02h2")),
            // no-default-alpn: nothing but HTTP/3.
            (b"\0\x01\0\x03\x02h3\0\x02\0\0", None),
        ] {
            let data = [&[0, 1, 0][..], parameters, &port].concat();
            let raw = response(&query, 0, &[(qtype::HTTPS, 60, data)], &[]);
            let unwanted = Unwanted { http3: true, ..Unwanted::default() };
            let stripped = strip_parameters(&raw, unwanted).expect("expected: HTTP/3 removed");
            let mut records = Records::new(&stripped).unwrap().map(|r| r.unwrap());
            let received = records.next().map(|r| stripped[r.data..r.end].to_vec());
            assert_eq!(received, expected.map(|e| [&[0, 1, 0], e, &port].concat()), "{parameters:?}");
            assert_eq!(strip_parameters(&stripped, unwanted), None, "nothing is left to remove");
            assert_eq!(strip_parameters(&raw, NO_ECH), None, "only what is asked");
        }
        // Other protocols, and a list that cannot be read.
        for parameters in [&b"\0\x01\0\x07\x02h2\x03doq"[..], b"\0\x01\0\x04\x02h3\x09"] {
            let data = [&[0, 1, 0][..], parameters].concat();
            let raw = response(&query, 0, &[(qtype::HTTPS, 60, data)], &[]);
            assert_eq!(strip_parameters(&raw, Unwanted { http3: true, ..NO_ECH }), None, "{parameters:?}");
        }
    }

    #[test]
    fn ech_is_removed_and_other_parameters_survive() {
        let query = query("www.example.com", qtype::HTTPS);
        let service = |parameters: &[u8]| {
            let mut data = vec![0, 1, 0];
            data.extend_from_slice(parameters);
            data
        };
        let alpn = [0, 1, 0, 3, 2, b'h', b'2'];
        let hint = [0, 4, 0, 4, 1, 2, 3, 4];
        let ech = [0, 5, 0, 3, 9, 9, 9];
        let records = [
            (qtype::CNAME, 60, wire_name("cdn.example.net")),
            (qtype::HTTPS, 60, service(&[&alpn[..], &hint, &ech].concat())),
        ];
        let answer = Answer::parse(&response(&query, 0, &records, &[]), &query, LIMITS).unwrap();
        let stripped = strip_parameters(&answer.message, NO_ECH).unwrap();
        let expected = service(&[&alpn[..], &hint].concat());
        let records: Vec<_> = Records::new(&stripped).unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(records.len(), 2);
        assert_eq!(&stripped[records[1].data..records[1].end], expected);
        assert_eq!(cname_targets(&stripped).next().unwrap().as_str(), "cdn.example.net");
        assert_eq!(address_hints(&stripped), ["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(strip_parameters(&stripped, NO_ECH), None);
    }

    #[test]
    fn an_alias_that_is_no_text_shows_the_domains_above_it() {
        let query = query("metrics.shop.com", qtype::A);
        for (label, expected) in [
            (&b"x\x01"[..], "x?.ads.com"),
            (b"a.b", "a?b.ads.com"),
            (b"\xffY \x00", "?y??.ads.com"),
            ("Caf\u{e9}_1".as_bytes(), "caf\u{e9}_1.ads.com"),
        ] {
            let target = [&[label.len() as u8][..], label, &wire_name("ads.com")].concat();
            let raw = response(&query, 0, &[(qtype::CNAME, 60, target)], &[]);
            let answer = Answer::parse(&raw, &query, LIMITS).unwrap();
            let targets: Vec<_> = cname_targets(&answer.message).collect();
            assert_eq!(targets.iter().map(Name::as_str).collect::<Vec<_>>(), [expected], "{label:?}");
        }
    }

    #[test]
    fn an_answer_with_a_broken_alias_is_rejected() {
        let query = query("metrics.shop.com", qtype::A);
        // A pointer forwards, a label type that does not exist, and too long a name.
        let long = [&[63; 1][..], &[b'a'; 63]].concat().repeat(4);
        for target in [vec![0xc0, 0xff], vec![0x40, 0], [long, vec![0]].concat()] {
            let raw = response(&query, 0, &[(qtype::CNAME, 60, target.clone())], &[]);
            let parsed = Answer::parse(&raw, &query, LIMITS).map(|answer| answer.has_cname);
            assert_eq!(parsed, Err(WireError::BadName), "{target:?}");
        }
    }

    #[test]
    fn a_record_that_ends_too_early_is_not_changed_but_its_hints_count() {
        let query = query("www.example.com", qtype::HTTPS);
        // ipv4hint=1.2.3.4, and an ECH parameter that is longer than the record.
        let data = vec![0, 1, 0, 0, 4, 0, 4, 1, 2, 3, 4, 0, 5, 0, 9, 1];
        let raw = response(&query, 0, &[(qtype::HTTPS, 60, data)], &[]);
        assert_eq!(address_hints(&raw), ["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(strip_parameters(&raw, NO_ECH), None);
    }

    #[test]
    fn ech_is_removed_behind_an_alias_that_is_no_text() {
        let query = query("www.example.com", qtype::HTTPS);
        let target = [&b"\x02X\x01"[..], &wire_name("example.net")].concat();
        let ech = [0, 1, 0, 0, 5, 0, 1, 9];
        let records = [(qtype::CNAME, 60, target.clone()), (qtype::HTTPS, 60, ech.to_vec())];
        let raw = response(&query, 0, &records, &[]);
        let stripped = strip_parameters(&raw, NO_ECH).expect("expected: the ECH key removed");
        let records: Vec<_> = Records::new(&stripped).unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(&stripped[records[0].data..records[0].end], target, "the alias, byte for byte");
        assert_eq!(&stripped[records[1].data..records[1].end], [0, 1, 0]);
    }

    #[test]
    fn a_removed_parameter_is_no_longer_mandatory() {
        let query = query("www.example.com", qtype::HTTPS);
        let service = |parameters: &[u8]| [&[0, 1, 0][..], parameters].concat();
        let alpn = [0, 1, 0, 3, 2, b'h', b'2'];
        let ech = [0, 5, 0, 1, 9];
        // mandatory=alpn,ech and mandatory=ech.
        for (mandatory, expected) in
            [(&[0, 0, 0, 4, 0, 1, 0, 5][..], &[0, 0, 0, 2, 0, 1][..]), (&[0, 0, 0, 2, 0, 5][..], &[][..])]
        {
            let data = service(&[mandatory, &alpn, &ech].concat());
            let raw = response(&query, 0, &[(qtype::HTTPS, 60, data)], &[]);
            let stripped = strip_parameters(&raw, NO_ECH).unwrap();
            let record = Records::new(&stripped).unwrap().next().unwrap().unwrap();
            assert_eq!(
                &stripped[record.data..record.end],
                service(&[expected, &alpn].concat()),
                "{mandatory:?}"
            );
        }
    }

    #[test]
    fn ranges_of_reverse_names() {
        for (name, expected) in [
            ("1.168.192.in-addr.arpa", "192.168.1.0"),
            ("lb._dns-sd._udp.0.1.168.192.in-addr.arpa", "192.168.1.0"),
            ("x.4.3.2.1.in-addr.arpa", "1.2.3.4"),
            ("10.in-addr.arpa", "10.0.0.0"),
            ("d.f.ip6.arpa", "fd00::"),
            ("lb._udp.8.e.f.ip6.arpa", "fe80::"),
        ] {
            assert_eq!(reverse_range(name), Some(expected.parse().unwrap()), "{name}");
        }
        assert_eq!(reverse_range("example.com"), None);
        assert_eq!(reverse_range("in-addr.arpa"), None);
    }

    #[test]
    fn address_hints_of_both_families_are_found() {
        let query = query("www.example.com", qtype::HTTPS);
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let hints = [&[0, 1, 0, 0, 4, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 6, 0, 16][..], &v6.octets()].concat();
        let expected: Vec<IpAddr> = vec!["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap(), v6.into()];
        for (data, expected) in [
            (hints.clone(), &expected[..]),
            (hints[..hints.len() - 1].to_vec(), &expected[..2]),
            (vec![0, 1, 0, 0, 4, 0, 3, 1, 2, 3], &[]),
            (vec![0], &[]),
        ] {
            let message = response(&query, 0, &[(qtype::HTTPS, 60, data.clone())], &[]);
            assert_eq!(address_hints(&message), expected, "hints of {data:?}");
        }
    }

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_address("4.3.2.1.in-addr.arpa"), Some("1.2.3.4".parse().unwrap()));
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
        assert_eq!(reverse_address(v6), Some("fd00::1".parse().unwrap()));
        assert_eq!(reverse_name("fd00::1".parse().unwrap()).as_str(), v6);
        for address in ["1.2.3.4", "::ffff:1.2.3.4"] {
            assert_eq!(reverse_name(address.parse().unwrap()).as_str(), "4.3.2.1.in-addr.arpa");
        }
        for bad in ["1.in-addr.arpa", "5.4.3.2.1.in-addr.arpa", "x.ip6.arpa", "example.com"] {
            assert_eq!(reverse_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_pointer_belongs_to_the_address_asked_about() {
        let asked = query("5.1.168.192.in-addr.arpa", qtype::PTR);
        let pointer_in = |records: &[(u16, u32, Vec<u8>)]| {
            let found = pointer(&response(&asked, 0, records, &[]), &asked.name);
            found.map(|name| name.as_str().to_owned())
        };
        let target = |rtype, name| (rtype, 60, wire_name(name));
        assert_eq!(pointer_in(&[target(qtype::PTR, "TV.lan")]), Some("tv.lan".into()));
        assert_eq!(pointer_in(&[target(qtype::NS, "tv.lan")]), None, "another type");
        assert_eq!(pointer_in(&[]), None, "no records");
        // The alias leads to another name, and the record is still about the first.
        assert_eq!(pointer_in(&[target(qtype::CNAME, "5.office.example"), target(qtype::PTR, "x")]), None);
        let mut longer = wire_name("tv");
        longer.push(0);
        assert_eq!(pointer_in(&[(qtype::PTR, 60, longer)]), None, "data after the name");

        // An alias to the question of another message, whose name the record has.
        let owner = wire_name("5.office.example");
        let mut message = response(&asked, 0, &[(qtype::CNAME, 60, owner.clone())], &[]);
        message.truncate(message.len() - OPT_LENGTH);
        message[6..12].copy_from_slice(&[0, 2, 0, 0, 0, 0]);
        message.extend_from_slice(&owner);
        message.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 60, 0, 4, 2, b't', b'v', 0]);
        assert_eq!(pointer(&message, &asked.name).unwrap().as_str(), "tv", "behind an alias");
        assert_eq!(pointer(&message, &"6.in-addr.arpa".parse().unwrap()), None, "another question");
    }

    /// Mutates valid messages with a fixed-seed generator. Parsers may reject
    /// the result, but must never panic or read out of bounds.
    #[test]
    fn mutated_messages_never_panic() {
        let query = query("www.example.com", qtype::HTTPS);
        let seed = response(
            &query,
            0,
            &[(qtype::CNAME, 60, wire_name("a.example")), (qtype::HTTPS, 60, vec![0, 1, 0, 0, 5, 0, 1, 7])],
            &[(qtype::SOA, 60, soa(9))],
        );
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        let mut out = Vec::new();
        for _ in 0..200_000 {
            let mut message = seed.clone();
            for _ in 0..1 + random() % 4 {
                let at = random() % message.len();
                message[at] = random() as u8;
            }
            message.truncate(1 + random() % message.len());
            if let Ok(parsed) = Query::parse(&message) {
                write_local(&mut out, &message, &parsed, 0, LocalData::Empty, 1, 512);
            }
            let _ = write_format_error(&mut out, &message, WireError::BadName);
            if let Ok(answer) = Answer::parse(&message, &query, LIMITS) {
                write_reply(&mut out, &answer.message, &seed, &query, Age::Fresh(1), 1232);
                let _ =
                    strip_parameters(&answer.message, Unwanted { ech: true, ipv6_hints: true, http3: true });
                let _ = address_hints(&answer.message);
                let _ = pointer(&answer.message, &query.name);
                let _ = cname_targets(&answer.message).count();
            }
        }
    }
}
