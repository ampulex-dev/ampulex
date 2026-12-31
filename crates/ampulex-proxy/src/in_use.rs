//! The certificate authority as the running proxy uses it.

use ampulex_ca::Authority;
use arc_swap::{ArcSwap, Guard};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

/// The authority of one directory. Renewals and replacements come from
/// different tasks, so one lock covers a change of the files together with
/// which authority is in use: a renewal cannot undo a replacement.
pub struct AuthorityInUse {
    directory: PathBuf,
    current: ArcSwap<Authority>,
    changing: Mutex<()>,
}

impl AuthorityInUse {
    pub fn open(directory: PathBuf, name: &str) -> Result<Self, String> {
        let current = ArcSwap::from_pointee(Authority::open(&directory, name)?);
        Ok(Self { directory, current, changing: Mutex::default() })
    }

    pub fn load(&self) -> Guard<Arc<Authority>> {
        self.current.load()
    }

    /// Opens the files again, which creates a new intermediate certificate when
    /// one is due.
    pub fn renew(&self, name: &str) {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        match Authority::open(&self.directory, name) {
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

    /// A new root and all that hangs from it.
    pub fn replace(&self, name: &str) -> Result<(), String> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.current.store(Arc::new(Authority::rotate(&self.directory, name)?));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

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
