//! Certificates on machines whose clock is behind.
//!
//! Routers and small boards have no battery for their clock. After a power cut
//! they start at some earlier date and ask a time server, whose name needs DNS.
//! If every newer certificate were "not valid yet", neither would ever work.

use rustls::{
    CertificateError, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::sync::Arc;

/// Checks certificates like the verifier inside, but never at a time before
/// they were issued. Authorities do not issue certificates for the future, so a
/// chain that they signed proves that the clock is behind. Everything else is
/// checked as usual, also that no certificate had expired at that later time.
#[derive(Debug)]
pub struct IssuedMeansStarted(pub Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for IssuedMeansStarted {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        mut now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verify =
            |now| self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
        let mut result = verify(now);
        // Each certificate can move the time forward once.
        for _ in 0..=intermediates.len() {
            match result {
                Err(Error::InvalidCertificate(CertificateError::NotValidYetContext {
                    not_before, ..
                })) if not_before > now => now = not_before,
                _ => break,
            }
            result = verify(now);
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, date_time_ymd};
    use rustls::RootCertStore;
    use std::time::Duration;

    const NAME: &str = "dns.test";
    const YEAR: u64 = 31_556_952;

    /// The beginning of a year, near enough.
    fn year(year: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs((year - 1970) * YEAR + YEAR / 100))
    }

    fn params(names: &[&str], years: (i32, i32)) -> CertificateParams {
        let names: Vec<_> = names.iter().map(ToString::to_string).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.not_before = date_time_ymd(years.0, 1, 1);
        params.not_after = date_time_ymd(years.1, 1, 1);
        params
    }

    fn authority(years: (i32, i32)) -> CertifiedIssuer<'static, KeyPair> {
        let mut params = params(&[], years);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    /// Verifies a chain of root, intermediate and leaf.
    fn verify(intermediate: (i32, i32), leaf: (i32, i32), name: &str, now: UnixTime) -> Result<(), Error> {
        let root = authority((2000, 2090));
        let mut middle = params(&[], intermediate);
        middle.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let middle = CertifiedIssuer::signed_by(middle, KeyPair::generate().unwrap(), &root).unwrap();
        let end = params(&[NAME], leaf).signed_by(&KeyPair::generate().unwrap(), &middle).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(roots.into(), provider).build().unwrap();
        let name = ServerName::try_from(name.to_owned()).unwrap();
        IssuedMeansStarted(inner)
            .verify_server_cert(end.der(), &[middle.der().clone()], &name, &[], now)
            .map(drop)
    }

    #[test]
    fn a_certificate_from_after_the_clock_is_valid() {
        verify((2020, 2040), (2025, 2030), NAME, year(2026)).expect("the right time");
        verify((2020, 2040), (2025, 2030), NAME, year(2022)).expect("before the leaf");
        verify((2020, 2040), (2025, 2030), NAME, year(1971)).expect("before every certificate");
        verify((2025, 2040), (2020, 2030), NAME, year(1971)).expect("an intermediate newer than the leaf");
    }

    #[test]
    fn a_clock_that_is_behind_excuses_nothing_else() {
        let refused = |intermediate, leaf, name, now| {
            let error = verify(intermediate, leaf, name, now).expect_err("a refused certificate");
            format!("{error:?}")
        };
        let expired = refused((2020, 2040), (2025, 2030), NAME, year(2031));
        assert!(expired.contains("Expired"), "{expired}");
        // It ended before the intermediate that signed it was issued.
        let never_valid = refused((2025, 2040), (2020, 2024), NAME, year(2019));
        assert!(never_valid.contains("Expired"), "{never_valid}");
        let other_name = refused((2020, 2040), (2025, 2030), "other.test", year(2022));
        assert!(other_name.contains("NotValidForName"), "{other_name}");
    }
}
