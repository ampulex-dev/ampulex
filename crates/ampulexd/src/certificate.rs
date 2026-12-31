//! The certificates that Ampulex shows its clients, in the panel and for
//! encrypted DNS: the user's own, or a self-signed one.

use ampulex_dns::encrypted::Certificate;
use ampulex_protocol::{
    Config,
    config::{PanelConfig, TlsMode},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};
use time::OffsetDateTime;
use tokio_rustls::TlsAcceptor;

/// Apple systems reject certificates valid for longer than 825 days.
const LIFETIME: Duration = Duration::from_secs(820 * 86_400);
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);

/// The files of a certificate and its key. Both are empty for the self-signed
/// one.
#[derive(Clone, Copy, PartialEq)]
pub struct Files<'a> {
    pub cert: &'a str,
    pub key: &'a str,
}

pub fn panel_files(panel: &PanelConfig) -> Files<'_> {
    Files { cert: &panel.cert, key: &panel.key }
}

/// Encrypted DNS uses the certificate of the panel unless it has its own.
fn dns_files(config: &Config) -> Files<'_> {
    let own = &config.dns.encrypted;
    if own.cert.is_empty() { panel_files(&config.panel) } else { Files { cert: &own.cert, key: &own.key } }
}

/// When the files of the configured certificate and key were written. For the
/// self-signed one, only the first is there: when it was made.
pub type Written = [Option<SystemTime>; 2];

fn written(files: Files<'_>) -> Written {
    [files.cert, files.key].map(|path| fs::metadata(path).and_then(|file| file.modified()).ok())
}

const KEPT_PANEL: &str = "The panel cannot load its certificate and keeps the previous one";
const KEPT_ENCRYPTED: &str = "Encrypted DNS cannot load its certificate and keeps the previous one";

pub fn kept_panel_problem(error: &str) -> String {
    format!("{KEPT_PANEL}: {error}")
}

/// Loads a configured certificate again if its files are not as `loaded`, for
/// example after an ACME client renewed it, and the self-signed one when it is
/// not fresh any more. Until it loads, every call tries. `problem` says why it
/// is not in use, starting with `kept`.
fn renewed<T>(
    files: Files<'_>,
    loaded: &mut Written,
    problem: &mut Option<String>,
    kept: &str,
    load: impl FnOnce() -> Result<(T, Written), String>,
) -> Option<T> {
    if files.cert.is_empty() {
        if loaded[0].is_some_and(|made| is_fresh(made, SystemTime::now())) {
            return None;
        }
    } else if let found = written(files)
        && found == *loaded
    {
        // A restored original has its old time. Without any times, as after
        // the self-signed fallback, the files are still missing.
        if found != Written::default() {
            problem.take_if(|problem| problem.starts_with(kept));
        }
        return None;
    }
    match load() {
        Ok((certificate, written)) => {
            *loaded = written;
            *problem = None;
            Some(certificate)
        }
        Err(error) => {
            let new = format!("{kept}: {error}");
            if problem.as_ref() != Some(&new) {
                eprintln!("ampulexd: {new}");
            }
            *problem = Some(new);
            None
        }
    }
}

/// [`renewed`] for the panel, which needs no certificate without TLS.
pub fn renewed_panel(
    config: &PanelConfig,
    data: &Path,
    name: &str,
    loaded: &mut Written,
    problem: &mut Option<String>,
) -> Option<TlsAcceptor> {
    if config.tls == TlsMode::Off {
        return None;
    }
    let load = || panel_acceptor(config, data, name);
    renewed(panel_files(config), loaded, problem, KEPT_PANEL, load)
}

pub fn panel_acceptor(
    config: &PanelConfig,
    data: &Path,
    name: &str,
) -> Result<(TlsAcceptor, Written), String> {
    let (mut server, written) = server(panel_files(config), data, &config.hosts, name)?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
    Ok((TlsAcceptor::from(Arc::new(server)), written))
}

/// A TLS server with the certificate in `files`, or with the self-signed one
/// for these host names.
fn server(
    files: Files<'_>,
    data: &Path,
    hosts: &[String],
    name: &str,
) -> Result<(ServerConfig, Written), String> {
    if files.cert.is_empty() {
        let (server, made) = self_signed(data, hosts, name)?;
        return Ok((server, [Some(made), None]));
    }
    // Read first, so that a change while loading is seen by the hourly check.
    let written = written(files);
    let read = |path: &str| fs::read(path).map_err(|e| format!("cannot read {path}: {e}"));
    Ok((build(&read(files.cert)?, &read(files.key)?)?, written))
}

fn build(cert: &[u8], key: &[u8]) -> Result<ServerConfig, String> {
    let chain: Vec<_> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid certificate: {e} | expected: PEM"))?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|e| format!("invalid key: {e} | expected: PEM"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("invalid certificate: {e}"))
}

/// Before the Unix seconds at which the self-signed certificate was made.
const MADE: &str = "made: ";

/// The date at the start of a self-signed certificate.
fn date_of(text: &[u8]) -> Option<SystemTime> {
    let line = std::str::from_utf8(text.split(|byte| *byte == b'\n').next()?).ok()?;
    let seconds = line.strip_prefix(MADE)?.parse().ok()?;
    Some(OffsetDateTime::from_unix_timestamp(seconds).ok()?.into())
}

/// Whether a self-signed certificate made at that time is far from its end.
/// One from the future was made with a wrong clock.
fn is_fresh(made: SystemTime, now: SystemTime) -> bool {
    now.duration_since(made).is_ok_and(|age| age < LIFETIME - RENEW_BEFORE)
}

/// Loads the generated certificate, or makes a new one when it is missing,
/// damaged, close to its end, or lacks a configured host name. Also returns
/// when it was made.
fn self_signed(data: &Path, hosts: &[String], name: &str) -> Result<(ServerConfig, SystemTime), String> {
    // Names, date, key and certificate share one file, so they always fit
    // together. The time of the file would be new after a copy.
    let path = data.join("panel-tls.pem");
    let mut names = vec!["localhost".to_owned()];
    names.extend(hosts.iter().map(|h| h.to_ascii_lowercase()));
    let header = format!("names: {}\n", names.join(" "));
    let now = OffsetDateTime::now_utc();
    if let Ok(pem) = fs::read(&path)
        && let Some(rest) = pem.strip_prefix(header.as_bytes())
        && let Some(made) = date_of(rest).filter(|made| is_fresh(*made, now.into()))
        && let Ok(server) = build(&pem, &pem)
    {
        return Ok((server, made));
    }
    let failed = |e: rcgen::Error| format!("cannot create the certificate: {e}");
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let mut params = rcgen::CertificateParams::new(names).map_err(failed)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, format!("{name} panel"));
    params.not_before = now - Duration::from_secs(86_400);
    params.not_after = now + LIFETIME;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).map_err(failed)?.pem();
    let pem = header + &format!("{MADE}{}\n", now.unix_timestamp()) + &key.serialize_pem() + &cert;
    if let Err(error) = ampulex_platform::files::write_private(&path, pem.as_bytes()) {
        // TLS works anyway; browsers only ask again after a restart.
        eprintln!("ampulexd: cannot write {}: {error}", path.display());
    }
    Ok((build(pem.as_bytes(), pem.as_bytes())?, now.into()))
}

/// The certificate of the DNS over TLS and HTTPS listeners.
#[derive(Default)]
pub struct Encrypted {
    pub certificate: Arc<Certificate>,
    /// The files of the certificate in use.
    written: Mutex<Written>,
    /// Why the configured certificate is not in use.
    problem: Mutex<Option<String>>,
}

/// What a configuration means for the certificate, before it is in use.
pub enum Prepared {
    /// Encrypted DNS is off.
    Off,
    Loaded(Box<ServerConfig>, Written),
    /// The one in use stays, as this is why its files do not load now.
    Kept(String),
}

impl Encrypted {
    /// Loads the certificate of a configuration, without using it yet. Does
    /// nothing while encrypted DNS is off.
    fn load(config: &Config, data: &Path) -> Result<Prepared, String> {
        let encrypted = &config.dns.encrypted;
        if !encrypted.tls && !encrypted.https {
            return Ok(Prepared::Off);
        }
        let (server, written) = server(dns_files(config), data, &config.panel.hosts, &config.server.name)?;
        Ok(Prepared::Loaded(Box::new(server), written))
    }

    /// Loads the certificate for a change from `old` to `config`. While both
    /// name the same files, one that does not load any more does not stop the
    /// change.
    pub fn prepare(&self, old: &Config, config: &Config, data: &Path) -> Result<Prepared, String> {
        Self::load(config, data).or_else(|error| {
            let is_same = dns_files(old) == dns_files(config);
            let has_one = self.certificate.current().is_some();
            if is_same && has_one { Ok(Prepared::Kept(error)) } else { Err(error) }
        })
    }

    pub fn take(&self, prepared: Prepared) {
        let (server, written) = match prepared {
            Prepared::Off => (None, Written::default()),
            Prepared::Loaded(server, written) => (Some(*server), written),
            // The hourly check goes on to try, and may know more already.
            Prepared::Kept(error) => {
                let mut problem = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
                problem.get_or_insert_with(|| {
                    let new = format!("{KEPT_ENCRYPTED}: {error}");
                    eprintln!("ampulexd: {new}");
                    new
                });
                return;
            }
        };
        self.certificate.set(server);
        *self.written.lock().unwrap_or_else(PoisonError::into_inner) = written;
        *self.problem.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Like `load` and `take`, but a certificate that cannot be used is
    /// replaced by the self-signed one, as at the start.
    pub fn start(&self, config: &Config, data: &Path) -> Result<(), String> {
        let error = match Self::load(config, data) {
            Ok(prepared) => {
                self.take(prepared);
                return Ok(());
            }
            Err(error) => error,
        };
        eprintln!("ampulexd: {error}; using a self-signed certificate for encrypted DNS");
        let mut fallback = config.clone();
        (fallback.panel.cert, fallback.panel.key) = Default::default();
        (fallback.dns.encrypted.cert, fallback.dns.encrypted.key) = Default::default();
        // With the times unknown, the hourly check tries the configured one.
        self.take(match Self::load(&fallback, data)? {
            Prepared::Loaded(server, _) => Prepared::Loaded(server, Written::default()),
            other => other,
        });
        let problem = format!("Encrypted DNS uses a self-signed certificate: {error}");
        *self.problem.lock().unwrap_or_else(PoisonError::into_inner) = Some(problem);
        Ok(())
    }

    /// Takes a certificate that was renewed on disk, or renews the generated one.
    pub fn renew(&self, config: &Config, data: &Path) {
        let encrypted = &config.dns.encrypted;
        if !encrypted.tls && !encrypted.https {
            return;
        }
        let files = dns_files(config);
        let mut loaded = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        let load = || server(files, data, &config.panel.hosts, &config.server.name);
        let mut problem = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(server) = renewed(files, &mut loaded, &mut problem, KEPT_ENCRYPTED, load) {
            self.certificate.set(Some(server));
        }
    }

    pub fn problem(&self) -> Option<String> {
        self.problem.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewed_certificate_is_loaded() {
        let data = std::env::temp_dir().join(format!("ampulex-panel-renew-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let mut config = PanelConfig::default();
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        let generated = fs::read(data.join("panel-tls.pem")).unwrap();
        let path = data.join("own.pem");
        let write = |content: &[u8], seconds| {
            fs::write(&path, content).unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)).unwrap();
        };
        write(&generated, 1_000);
        config.cert = path.display().to_string();
        config.key = config.cert.clone();
        let mut loaded = written(panel_files(&config));
        let mut problem = None;
        let mut renew = |config: &PanelConfig, problem: &mut Option<String>| {
            renewed_panel(config, &data, "Ampulex", &mut loaded, problem).is_some()
        };
        assert!(!renew(&config, &mut problem), "loaded unchanged files");

        write(&generated[..generated.len() / 2], 2_000);
        for attempt in 1..=2 {
            assert!(!renew(&config, &mut problem), "attempt {attempt} with half a file");
            let kept = problem.as_ref().unwrap();
            assert!(kept.contains("keeps the previous one"), "{kept}");
        }
        write(&generated, 1_000);
        assert!(!renew(&config, &mut problem), "the restored original is the one in use");
        assert_eq!(problem, None, "after the files were restored");
        // Only a problem with loading is over then.
        problem = Some("The panel uses a self-signed certificate: gone".into());
        assert!(!renew(&config, &mut problem) && problem.is_some(), "{problem:?}");
        write(&generated, 3_000);
        assert!(renew(&config, &mut problem), "a new file");
        assert_eq!(problem, None);
        assert!(!renew(&config, &mut problem), "loaded it twice");

        write(&generated, 4_000);
        config.tls = TlsMode::Off;
        assert!(!renew(&config, &mut problem), "a certificate without TLS");
        fs::remove_dir_all(data).unwrap();
    }

    fn directory(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("ampulex-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// Writes a certificate and its key in one file, with the given time.
    fn write_certificate(path: &Path, seconds: u64) -> Vec<u8> {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        fs::write(path, made.signing_key.serialize_pem() + &made.cert.pem()).unwrap();
        set_written(path, seconds);
        fs::read(path).unwrap()
    }

    fn set_written(path: &Path, seconds: u64) {
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)).unwrap();
    }

    /// Whether a client that trusts only the certificate in `pem` can finish a
    /// handshake with the listeners, here in memory.
    fn shows(encrypted: &Encrypted, pem: &[u8]) -> bool {
        let Some(server) = encrypted.certificate.current() else { return false };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(pem).unwrap()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = rustls::ServerConnection::new(server).unwrap();
        while client.is_handshaking() {
            let mut sent = Vec::new();
            client.write_tls(&mut sent).unwrap();
            server.read_tls(&mut sent.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut back = Vec::new();
            server.write_tls(&mut back).unwrap();
            client.read_tls(&mut back.as_slice()).unwrap();
            if client.process_new_packets().is_err() {
                return false;
            }
        }
        true
    }

    #[test]
    fn encrypted_dns_loads_no_certificate_while_it_is_off() {
        let mut config = Config::default();
        config.dns.encrypted.cert = "gone.pem".into();
        config.dns.encrypted.key = "gone.key".into();
        let data = directory("encrypted-off");
        assert!(matches!(Encrypted::load(&config, &data).unwrap(), Prepared::Off));
        assert!(!data.join("panel-tls.pem").exists());
        config.dns.encrypted.https = true;
        assert!(Encrypted::load(&config, &data).err().unwrap().contains("gone.pem"));
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn encrypted_dns_uses_its_own_files_or_those_of_the_panel_and_takes_renewed_ones() {
        let data = directory("encrypted-renew");
        let mut config = Config::default();
        config.dns.encrypted.tls = true;
        // Without files, the self-signed certificate of the panel.
        let encrypted = Encrypted::default();
        encrypted.start(&config, &data).unwrap();
        assert!(shows(&encrypted, &fs::read(data.join("panel-tls.pem")).unwrap()));

        let panel = data.join("panel.pem");
        let first = write_certificate(&panel, 1_000);
        config.panel.cert = panel.display().to_string();
        config.panel.key = config.panel.cert.clone();
        // The panel may go without TLS; its files still count.
        config.panel.tls = TlsMode::Off;
        encrypted.take(Encrypted::load(&config, &data).unwrap());
        assert!(shows(&encrypted, &first), "the files of the panel");

        let own = data.join("own.pem");
        let second = write_certificate(&own, 1_000);
        let original = fs::read(&own).unwrap();
        config.dns.encrypted.cert = own.display().to_string();
        config.dns.encrypted.key = config.dns.encrypted.cert.clone();
        encrypted.take(Encrypted::load(&config, &data).unwrap());
        assert!(shows(&encrypted, &second) && !shows(&encrypted, &first), "its own files");

        fs::write(&own, "half a file").unwrap();
        encrypted.renew(&config, &data);
        assert!(shows(&encrypted, &second), "expected: the previous certificate");
        let problem = encrypted.problem().unwrap();
        assert!(problem.contains("keeps the previous one"), "{problem}");

        // Restored with its old time, so there is nothing to load again.
        fs::write(&own, &original).unwrap();
        set_written(&own, 1_000);
        encrypted.renew(&config, &data);
        assert_eq!(encrypted.problem(), None, "after the files were restored");
        assert!(shows(&encrypted, &second));

        let third = write_certificate(&own, 2_000);
        encrypted.renew(&config, &data);
        assert!(shows(&encrypted, &third), "expected: the renewed certificate");
        assert_eq!(encrypted.problem(), None);

        config.dns.encrypted.tls = false;
        encrypted.take(Encrypted::load(&config, &data).unwrap());
        assert!(encrypted.certificate.current().is_none());
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn a_missing_certificate_for_encrypted_dns_is_replaced_at_the_start() {
        let data = directory("encrypted-missing");
        let own = data.join("late.pem");
        let mut config = Config::default();
        config.dns.encrypted.tls = true;
        config.dns.encrypted.cert = own.display().to_string();
        config.dns.encrypted.key = config.dns.encrypted.cert.clone();
        let encrypted = Encrypted::default();
        encrypted.start(&config, &data).unwrap();
        assert!(shows(&encrypted, &fs::read(data.join("panel-tls.pem")).unwrap()));
        encrypted.renew(&config, &data);
        let problem = encrypted.problem().unwrap();
        assert!(problem.contains("self-signed") && problem.contains("late.pem"), "{problem}");
        // It appears, for example once an ACME client ran.
        let late = write_certificate(&own, 1_000);
        encrypted.renew(&config, &data);
        assert!(shows(&encrypted, &late));
        assert_eq!(encrypted.problem(), None);
        fs::remove_dir_all(data).unwrap();
    }

    /// A daemon can run for longer than its certificate lasts, and a device
    /// without a battery for its clock can start in the past.
    #[test]
    fn the_generated_certificate_is_renewed_while_the_daemon_runs() {
        let data = directory("panel-long-run");
        let path = data.join("panel-tls.pem");
        let mut config = Config::default();
        config.dns.encrypted.tls = true;
        let encrypted = Encrypted::default();
        encrypted.start(&config, &data).unwrap();
        let (_, mut loaded) = panel_acceptor(&config.panel, &data, "Ampulex").unwrap();
        let first = fs::read(&path).unwrap();
        let renew = |loaded: &mut Written| {
            encrypted.renew(&config, &data);
            renewed_panel(&config.panel, &data, "Ampulex", loaded, &mut None).is_some()
        };
        assert!(!renew(&mut loaded), "renewed a new certificate");
        assert_eq!(fs::read(&path).unwrap(), first);

        // As if both had loaded it long ago.
        let long_ago = [Some(SystemTime::now() - Duration::from_secs(791 * 86_400)), None];
        loaded = long_ago;
        *encrypted.written.lock().unwrap() = long_ago;
        let text = String::from_utf8(first.clone()).unwrap();
        let (start, rest) = text.split_once(MADE).expect("the date");
        let (_, rest) = rest.split_once('\n').unwrap();
        let made = OffsetDateTime::now_utc().unix_timestamp() - 791 * 86_400;
        fs::write(&path, format!("{start}{MADE}{made}\n{rest}")).unwrap();
        assert!(renew(&mut loaded), "the panel | expected: a certificate that lasts");
        let second = fs::read(&path).unwrap();
        assert!(second != first && shows(&encrypted, &second), "encrypted DNS | expected: the same new one");
        assert!(!renew(&mut loaded), "renewed it twice");
        assert_eq!(fs::read(&path).unwrap(), second);
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn a_copied_certificate_is_as_old_as_it_was() {
        let data = directory("panel-copied");
        let path = data.join("panel-tls.pem");
        let config = PanelConfig::default();
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let (start, rest) = text.split_once(MADE).expect("the date");
        let (_, rest) = rest.split_once('\n').unwrap();
        for (case, days, is_kept) in [("recent", 789, true), ("ending", 791, false), ("future", -1, false)] {
            let made = now - days * 86_400;
            let copy = format!("{start}{MADE}{made}\n{rest}");
            // Written just now, as a restored backup is.
            fs::write(&path, &copy).unwrap();
            panel_acceptor(&config, &data, "Ampulex").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap() == copy, is_kept, "kept the {case} one");
        }
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn certificate_is_reused_until_the_names_change() {
        let data = std::env::temp_dir().join(format!("ampulex-panel-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let mut config = PanelConfig::default();
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        let first = fs::read(data.join("panel-tls.pem")).unwrap();
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        assert_eq!(fs::read(data.join("panel-tls.pem")).unwrap(), first);
        config.hosts.push("dns.home.example".into());
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        assert_ne!(fs::read(data.join("panel-tls.pem")).unwrap(), first);
        // A file cut off by a power failure is replaced.
        let whole = fs::read(data.join("panel-tls.pem")).unwrap();
        fs::write(data.join("panel-tls.pem"), &whole[..whole.len() / 2]).unwrap();
        panel_acceptor(&config, &data, "Ampulex").unwrap();
        assert_ne!(fs::read(data.join("panel-tls.pem")).unwrap(), whole);
        config.cert = data.join("missing.pem").display().to_string();
        assert!(panel_acceptor(&config, &data, "Ampulex").err().unwrap().contains("missing.pem"));
        fs::remove_dir_all(data).unwrap();
    }
}
