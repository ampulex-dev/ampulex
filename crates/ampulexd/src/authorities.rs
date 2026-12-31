//! The user's own certificate authorities, which encrypted upstreams and list
//! downloads accept in addition to the public ones.

use ampulex_dns::Resources;
use ampulex_protocol::config::ConfigIssue;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{
    fs::{self, File},
    io::Read,
};

/// Enough for a whole system store in one file.
const MAX_FILE: u64 = 1 << 20;

/// The certificates of `server.extra_authorities` that are in use.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Authorities(Vec<CertificateDer<'static>>);

impl Authorities {
    /// Reads what can be read, and says what is wrong with the other files.
    pub fn load(paths: &[String]) -> (Self, Vec<ConfigIssue>) {
        let (mut certificates, mut issues) = (Vec::new(), Vec::new());
        for (n, path) in paths.iter().enumerate() {
            match read(path) {
                Ok(found) => certificates.extend(found),
                Err(message) => {
                    issues.push(ConfigIssue { path: format!("server.extra_authorities.{n}"), message });
                }
            }
        }
        (Self(certificates), issues)
    }

    /// These and the public authorities.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = Resources::public_roots();
        // `read` has checked them.
        roots.add_parsable_certificates(self.0.iter().cloned());
        roots
    }
}

fn read(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let failed = |e: std::io::Error| format!("cannot read {path}: {e}");
    // Opening a pipe would wait for its other end.
    if !fs::metadata(path).map_err(failed)?.is_file() {
        return Err(format!("cannot read {path}: not a file | expected: a PEM file"));
    }
    let mut pem = Vec::new();
    File::open(path).and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut pem)).map_err(failed)?;
    if pem.len() as u64 > MAX_FILE {
        return Err(format!("{path} is too large | expected: at most {} KiB", MAX_FILE >> 10));
    }
    let invalid = |e: &dyn std::fmt::Display| format!("invalid certificate in {path}: {e} | expected: PEM");
    let certificates: Vec<_> =
        CertificateDer::pem_slice_iter(&pem).collect::<Result<_, _>>().map_err(|e| invalid(&e))?;
    if certificates.is_empty() {
        return Err(format!("{path} has no certificate | expected: PEM with at least one"));
    }
    for certificate in &certificates {
        RootCertStore::empty().add(certificate.clone()).map_err(|e| invalid(&e))?;
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("ampulex-authorities-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, content: impl AsRef<[u8]>) -> String {
            let path = self.0.join(name);
            fs::write(&path, content).unwrap();
            path.display().to_string()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn authority() -> String {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().pem()
    }

    #[test]
    fn they_are_added_to_the_public_ones() {
        let folder = Folder::new("added");
        let both = folder.write("both.pem", authority() + &authority());
        let one = folder.write("one.pem", authority());
        let (authorities, issues) = Authorities::load(&[both, one]);
        assert_eq!(issues, []);
        assert_eq!(authorities.roots().len(), Resources::public_roots().len() + 3);
        assert_eq!(Authorities::default().roots().len(), Resources::public_roots().len());
    }

    #[test]
    fn a_file_that_cannot_be_used_is_named_and_the_others_count() {
        let folder = Folder::new("unusable");
        let good = folder.write("good.pem", authority());
        let damaged = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for (path, expected) in [
            (folder.0.join("missing.pem").display().to_string(), "cannot read"),
            (folder.0.display().to_string(), "cannot read"),
            (folder.write("empty.pem", ""), "has no certificate"),
            (folder.write("text.pem", "hello"), "has no certificate"),
            (folder.write("damaged.pem", damaged), "invalid certificate"),
        ] {
            let (authorities, issues) = Authorities::load(&[good.clone(), path.clone()]);
            assert_eq!(authorities.0.len(), 1, "authorities next to {path}");
            let [issue] = &issues[..] else { panic!("{path}: {issues:?} | expected: one problem") };
            assert_eq!(issue.path, "server.extra_authorities.1");
            assert!(issue.message.contains(expected), "{path}: {:?} | expected: {expected}", issue.message);
        }
    }

    #[test]
    fn a_file_has_a_largest_size() {
        let folder = Folder::new("size");
        let mut pem = authority().into_bytes();
        for (size, is_accepted) in [(MAX_FILE, true), (MAX_FILE + 1, false)] {
            pem.resize(size as usize, b'\n');
            let (_, issues) = Authorities::load(&[folder.write("large.pem", &pem)]);
            assert_eq!(issues.is_empty(), is_accepted, "{size} bytes: {issues:?}");
        }
    }
}
