//! The code that one instance shows and the other one gets, to pair them.

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use std::net::{IpAddr, SocketAddr};

const VERSION: u8 = 1;
const SECRET: usize = 16;
pub const FINGERPRINT: usize = 32;
/// More would only make the code longer.
pub const MAX_ADDRESSES: usize = 4;

/// SHA-256 of a certificate.
pub type Fingerprint = [u8; FINGERPRINT];

#[derive(Clone, Debug, PartialEq)]
pub struct Code {
    /// Proves once that the other instance got the code.
    pub secret: [u8; SECRET],
    /// Of the certificate that the instance with the code shows.
    pub fingerprint: Fingerprint,
    /// Where its panel listens.
    pub addresses: Vec<SocketAddr>,
}

impl Code {
    pub fn encode(&self) -> String {
        let mut bytes = vec![VERSION];
        bytes.extend(self.secret);
        bytes.extend(self.fingerprint);
        for address in self.addresses.iter().take(MAX_ADDRESSES) {
            match address.ip() {
                IpAddr::V4(v4) => bytes.extend([&[4][..], &v4.octets()].concat()),
                IpAddr::V6(v6) => bytes.extend([&[6][..], &v6.octets()].concat()),
            }
            bytes.extend(address.port().to_be_bytes());
        }
        BASE64_URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Reads a code that someone copied, perhaps with spaces or line breaks.
    pub fn decode(text: &str) -> Result<Self, String> {
        let text: String = text.split_whitespace().collect();
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(text).unwrap_or_default();
        if bytes.first().is_some_and(|version| *version != VERSION) {
            return Err("invalid code: it is from another version of Ampulex | expected: the same version \
                        on both machines"
                .into());
        }
        Self::parse(bytes.get(1..).unwrap_or_default()).ok_or_else(|| {
            "invalid code | expected: the whole text that the other instance shows under Pairing".into()
        })
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let (secret, rest) = bytes.split_first_chunk()?;
        let (fingerprint, mut rest) = rest.split_first_chunk()?;
        let mut addresses = Vec::new();
        while let Some((family, after)) = rest.split_first() {
            let (ip, after) = match family {
                4 => after.split_first_chunk::<4>().map(|(octets, after)| (IpAddr::from(*octets), after))?,
                6 => after.split_first_chunk::<16>().map(|(octets, after)| (IpAddr::from(*octets), after))?,
                _ => return None,
            };
            let (port, after) = after.split_first_chunk()?;
            addresses.push(SocketAddr::new(ip, u16::from_be_bytes(*port)));
            rest = after;
        }
        let is_usable = (1..=MAX_ADDRESSES).contains(&addresses.len());
        is_usable.then_some(Self { secret: *secret, fingerprint: *fingerprint, addresses })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(addresses: usize) -> Code {
        let all = ["192.168.1.1:8053", "[fd00::1]:8053", "10.0.0.1:443", "[fd01::1]:1", "10.0.0.2:2"];
        let addresses = all[..addresses].iter().map(|a| a.parse().unwrap()).collect();
        Code { secret: [7; SECRET], fingerprint: [9; FINGERPRINT], addresses }
    }

    #[test]
    fn a_code_survives_copying() {
        for addresses in 1..=MAX_ADDRESSES {
            let (code, text) = (code(addresses), code(addresses).encode());
            assert_eq!(Code::decode(&text), Ok(code.clone()));
            let (start, end) = text.split_at(20);
            assert_eq!(Code::decode(&format!(" {start}\r\n  {end}\n")), Ok(code), "with line breaks");
        }
        assert_eq!(Code::decode(&code(5).encode()).unwrap().addresses.len(), MAX_ADDRESSES);
    }

    #[test]
    fn damaged_codes_are_refused() {
        let whole = code(2).encode();
        for text in ["", "not a code!", &whole[..whole.len() - 2], &whole[..40], &code(0).encode()] {
            let error = Code::decode(text).unwrap_err();
            assert!(error.contains("expected: the whole text"), "{text:?}: {error}");
        }
        let later = BASE64_URL_SAFE_NO_PAD.encode([2; 80]);
        assert!(Code::decode(&later).unwrap_err().contains("another version"));
    }
}
