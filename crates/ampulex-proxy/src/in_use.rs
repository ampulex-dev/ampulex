//! The certificate authority as the running proxy uses it.

use ampulex_ca::Authority;
use ampulex_platform::lock;
use arc_swap::{ArcSwap, ArcSwapOption, Guard};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// The authority of one directory. Renewals and replacements come from
/// different tasks, so one lock covers a change of the files together with
/// which authority is in use: a renewal cannot undo a replacement.
pub struct AuthorityInUse {
    directory: PathBuf,
    current: ArcSwap<Authority>,
    changing: Mutex<()>,
    /// Why the files could not be opened again, so that the old authority is
    /// still in use, which may no longer be able to serve.
    renewal_error: ArcSwapOption<String>,
}

impl AuthorityInUse {
    pub fn open(directory: PathBuf, name: &str) -> Result<Self, String> {
        let current = ArcSwap::from_pointee(Authority::open(&directory, name)?);
        Ok(Self { directory, current, changing: Mutex::default(), renewal_error: ArcSwapOption::empty() })
    }

    /// What is wrong with the authority that only the user can put right.
    pub fn problem(&self) -> Option<String> {
        let current = self.load();
        // An error from before does not count when nothing is due any more.
        let failed = || self.renewal_error.load_full().filter(|_| current.needs_renewal());
        current.problem().or_else(|| {
            failed().map(|error| format!("The intermediate certificate of the CA was not renewed: {error}"))
        })
    }

    pub fn load(&self) -> Guard<Arc<Authority>> {
        self.current.load()
    }

    /// Opens the files again, which creates a new intermediate certificate when
    /// one is due.
    pub fn renew(&self, name: &str) {
        let _changing = lock(&self.changing);
        let opened = Authority::open(&self.directory, name);
        self.renewal_error.store(opened.as_ref().err().map(|error| Arc::new(error.clone())));
        match opened {
            // One that could not be renewed comes here every minute.
            Ok(authority) if authority.is_same_intermediate(&self.load()) => {}
            Ok(authority) => {
                if let Some(problem) = authority.problem() {
                    eprintln!("ampulexd: {problem}");
                }
                self.current.store(Arc::new(authority));
            }
            Err(error) => eprintln!("ampulexd: cannot renew the intermediate certificate: {error}"),
        }
    }

    /// The public key that the paired instance is to certify.
    pub fn joining_key(&self) -> Result<String, String> {
        let _changing = lock(&self.changing);
        Authority::joining_key(&self.directory)
    }

    /// Takes the root of the paired instance and what it made for that key.
    pub fn join(&self, root: &str, intermediate: &str) -> Result<(), String> {
        let _changing = lock(&self.changing);
        self.current.store(Arc::new(Authority::join(&self.directory, root, intermediate)?));
        self.renewal_error.store(None);
        Ok(())
    }

    /// A new root and all that hangs from it.
    pub fn replace(&self, name: &str) -> Result<(), String> {
        let _changing = lock(&self.changing);
        self.current.store(Arc::new(Authority::rotate(&self.directory, name)?));
        self.renewal_error.store(None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use std::{
        path::Path,
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, SystemTime},
    };

    const DAY: Duration = Duration::from_secs(86_400);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("ampulex-in-use-{name}-{}", std::process::id())))
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_renewal_takes_the_files_as_they_are_now() {
        let directory = TestDirectory::new("renew");
        let in_use = AuthorityInUse::open(directory.0.clone(), "Home").unwrap();
        let first = in_use.load().clone();
        in_use.renew("Home");
        assert!(Arc::ptr_eq(&first, &in_use.load()), "nothing changed, so the leaves are kept");
        std::fs::remove_file(directory.0.join("intermediate-cert.pem")).unwrap();
        in_use.renew("Home");
        assert!(!first.is_same_intermediate(&in_use.load()), "expected: the new intermediate in use");
    }

    /// Puts an intermediate into the files that ended yesterday.
    fn write_ended_intermediate(directory: &Path) {
        let read = |file: &str| std::fs::read_to_string(directory.join(file)).unwrap();
        let root_key = KeyPair::from_pem(&read("root-key.pem")).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&read("root-cert.pem"), root_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.not_before = (SystemTime::now() - 30 * DAY).into();
        params.not_after = (SystemTime::now() - DAY).into();
        let certificate = params.signed_by(&key, &issuer).unwrap();
        std::fs::write(directory.join("intermediate-cert.pem"), certificate.pem()).unwrap();
        std::fs::write(directory.join("intermediate-key.pem"), key.serialize_pem()).unwrap();
    }

    /// The key that the panel asks for is put back, but it is the wrong one.
    #[test]
    fn a_renewal_that_fails_stays_a_problem_until_one_works() {
        let directory = TestDirectory::new("wrong-key");
        drop(Authority::open(&directory.0, "Home").unwrap());
        write_ended_intermediate(&directory.0);
        let key = directory.0.join("root-key.pem");
        let right = std::fs::read(&key).unwrap();
        std::fs::remove_file(&key).unwrap();
        let in_use = AuthorityInUse::open(directory.0.clone(), "Home").unwrap();
        let expect = |step: &str, words: Option<&str>| {
            let problem = in_use.problem();
            let is_expected = match (&problem, words) {
                (Some(problem), Some(words)) => problem.contains(words),
                (problem, words) => problem.is_none() && words.is_none(),
            };
            assert!(is_expected, "{step}: {problem:?} | expected: {words:?}");
        };
        expect("without the key", Some("Put root-key.pem back"));
        std::fs::write(&key, KeyPair::generate().unwrap().serialize_pem()).unwrap();
        in_use.renew("Home");
        expect("with the key of another CA", Some("root-key.pem is not the key of root-cert.pem"));
        std::fs::write(&key, "not a key").unwrap();
        in_use.renew("Home");
        expect("with a damaged key", Some("was not renewed"));
        in_use.replace("Home").unwrap();
        expect("after a replacement", None);

        std::fs::remove_dir_all(&directory.0).unwrap();
        drop(Authority::open(&directory.0, "Home").unwrap());
        write_ended_intermediate(&directory.0);
        let right_now = std::fs::read(&key).unwrap();
        assert_ne!(right, right_now, "a new CA has a new key");
        std::fs::remove_file(&key).unwrap();
        let in_use = AuthorityInUse::open(directory.0.clone(), "Home").unwrap();
        std::fs::write(&key, right).unwrap();
        in_use.renew("Home");
        assert!(in_use.problem().is_some(), "with the key of the CA before");
        std::fs::write(&key, right_now).unwrap();
        in_use.renew("Home");
        assert_eq!(in_use.problem(), None, "with the right key");
    }

    #[test]
    fn a_replacement_during_renewals_neither_fails_nor_is_undone() {
        let directory = TestDirectory::new("replace");
        let in_use = AuthorityInUse::open(directory.0.clone(), "Home").unwrap();
        let is_done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !is_done.load(Ordering::Relaxed) {
                    in_use.renew("Home");
                    // The lock is unfair: without a pause, the replacements
                    // would wait for minutes.
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
            // Stops the renewals also when an assertion fails.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                for attempt in 1..=10 {
                    let before = in_use.load().fingerprint();
                    let replaced = in_use.replace("Home");
                    assert_eq!(replaced, Ok(()), "replacement {attempt}");
                    let now = in_use.load().fingerprint();
                    assert_ne!(now, before, "replacement {attempt} was undone | expected: a new root");
                }
            }));
            is_done.store(true, Ordering::Relaxed);
            if let Err(failure) = outcome {
                std::panic::resume_unwind(failure);
            }
        });
        let on_disk = Authority::open(&directory.0, "Home").unwrap().fingerprint();
        assert_eq!(in_use.load().fingerprint(), on_disk, "expected: the root in the files");
    }
}
