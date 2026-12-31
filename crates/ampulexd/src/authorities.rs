//! The user's own certificate authorities, which encrypted upstreams and list
//! downloads accept in addition to the public ones.

use ampulex_dns::Resources;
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

/// The certificates of each file of `server.extra_authorities` that is in use.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Authorities(Vec<(String, Vec<CertificateDer<'static>>)>);

/// Why a file is not in use as it is now.
#[derive(Debug)]
pub struct Problem {
    /// Its position in the setting.
    pub index: usize,
    pub error: String,
    /// Its version from before stays in use.
    pub is_kept: bool,
}

impl Authorities {
    /// Reads the files at `paths`. For each that does not load, its version in
    /// `previous` stays, if there is one.
    pub fn load(paths: &[String], previous: &Self) -> (Self, Vec<Problem>) {
        let (mut files, mut problems) = (Vec::new(), Vec::new());
        for (index, path) in paths.iter().enumerate() {
            let certificates = read(path).or_else(|error| {
                let kept = previous.0.iter().find(|(known, _)| known == path);
                problems.push(Problem { index, error, is_kept: kept.is_some() });
                kept.map(|(_, certificates)| certificates.clone()).ok_or(())
            });
            files.extend(certificates.map(|certificates| (path.clone(), certificates)));
        }
        (Self(files), problems)
    }

    /// These and the public authorities.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = Resources::public_roots();
        // `read` has checked them.
        roots.add_parsable_certificates(self.0.iter().flat_map(|(_, certificates)| certificates).cloned());
        roots
    }
}

/// What the panel says about files that do not load.
pub fn describe(problems: &[Problem]) -> Option<String> {
    let each = problems.iter().map(|Problem { error, is_kept, .. }| {
        let effect = if *is_kept { "its previous version stays in use" } else { "it is left out" };
        format!("{error}; {effect}")
    });
    (!problems.is_empty())
        .then(|| format!("Your certificate authorities: {}", each.collect::<Vec<_>>().join(". ")))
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

    fn count(authorities: &Authorities) -> usize {
        authorities.roots().len() - Resources::public_roots().len()
    }

    fn load(paths: &[&String], previous: &Authorities) -> (Authorities, Vec<Problem>) {
        let paths: Vec<_> = paths.iter().map(|path| (*path).clone()).collect();
        Authorities::load(&paths, previous)
    }

    #[test]
    fn they_are_added_to_the_public_ones() {
        let folder = Folder::new("added");
        let both = folder.write("both.pem", authority() + &authority());
        let one = folder.write("one.pem", authority());
        let (authorities, problems) = load(&[&both, &one], &Authorities::default());
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!((count(&authorities), count(&Authorities::default())), (3, 0));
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
            let (authorities, problems) = load(&[&good, &path], &Authorities::default());
            assert_eq!(count(&authorities), 1, "authorities next to {path}");
            let [Problem { index: 1, error, is_kept: false }] = &problems[..] else {
                panic!("{path}: {problems:?} | expected: a problem with the second file")
            };
            assert!(error.contains(expected) && error.contains(&path), "{error} | expected: {expected}");
        }
    }

    #[test]
    fn a_file_that_breaks_does_not_hold_back_the_others() {
        let folder = Folder::new("kept");
        let (broken, renewed) =
            (folder.write("broken.pem", authority()), folder.write("renewed.pem", authority()));
        let (before, _) = load(&[&broken, &renewed], &Authorities::default());
        folder.write("broken.pem", "half a file");
        folder.write("renewed.pem", authority());
        let (after, problems) = load(&[&broken, &renewed], &before);
        assert_eq!(after.0[0], before.0[0], "the previous version of the broken file");
        assert_ne!(after.0[1], before.0[1], "the new version of the other");
        let text = describe(&problems).unwrap();
        assert!(text.contains("broken.pem") && text.contains("previous version stays"), "{text}");
        assert!(!text.contains("renewed.pem"), "{text}");
        assert_eq!(count(&load(&[&renewed], &after).0), 1, "a file that left the setting");
        // At a start there is no previous version.
        let text = describe(&load(&[&broken], &Authorities::default()).1).unwrap();
        assert!(text.contains("left out"), "{text}");
        assert_eq!(describe(&[]), None);
    }

    #[test]
    fn a_file_has_a_largest_size() {
        let folder = Folder::new("size");
        let mut pem = authority().into_bytes();
        for (size, is_accepted) in [(MAX_FILE, true), (MAX_FILE + 1, false)] {
            pem.resize(size as usize, b'\n');
            let path = folder.write("large.pem", &pem);
            let (_, problems) = load(&[&path], &Authorities::default());
            assert_eq!(problems.is_empty(), is_accepted, "{size} bytes: {problems:?}");
        }
    }
}
