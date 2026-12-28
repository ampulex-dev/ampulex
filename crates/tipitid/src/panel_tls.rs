//! Certificate of the control panel: the user's own, or a self-signed one.

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};
use time::OffsetDateTime;
use tipiti_protocol::config::{PanelConfig, TlsMode};
use tokio_rustls::TlsAcceptor;

/// Apple systems reject certificates valid for longer than 825 days.
const LIFETIME: Duration = Duration::from_secs(820 * 86_400);
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);

/// When the files of the configured certificate and key were written.
pub type Written = [Option<SystemTime>; 2];

pub fn written(config: &PanelConfig) -> Written {
    [&config.cert, &config.key].map(|path| fs::metadata(path).and_then(|file| file.modified()).ok())
}

/// Loads the configured certificate again if its files are not as `loaded`, for
/// example after an ACME client renewed it. Until it loads, every call tries.
pub fn renewed(
    config: &PanelConfig,
    data: &Path,
    name: &str,
    loaded: &mut Written,
) -> Option<Result<TlsAcceptor, String>> {
    if config.tls == TlsMode::Off || config.cert.is_empty() {
        return None;
    }
    // Read first, so that a change while loading is seen next time.
    let found = written(config);
    if found == *loaded {
        return None;
    }
    let loading = acceptor(config, data, name);
    if loading.is_ok() {
        *loaded = found;
    }
    Some(loading)
}

pub fn acceptor(config: &PanelConfig, data: &Path, name: &str) -> Result<TlsAcceptor, String> {
    if config.cert.is_empty() {
        return self_signed(data, config, name);
    }
    let read = |path: &str| fs::read(path).map_err(|e| format!("cannot read {path}: {e}"));
    build(&read(&config.cert)?, &read(&config.key)?)
}

fn build(cert: &[u8], key: &[u8]) -> Result<TlsAcceptor, String> {
    let chain: Vec<_> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid panel certificate: {e} | expected: PEM"))?;
    let key =
        PrivateKeyDer::from_pem_slice(key).map_err(|e| format!("invalid panel key: {e} | expected: PEM"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("invalid panel certificate: {e}"))?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
    Ok(TlsAcceptor::from(Arc::new(server)))
}

/// Loads the generated certificate, or makes a new one when it is missing,
/// damaged, close to its end, or lacks a configured host name.
fn self_signed(data: &Path, config: &PanelConfig, name: &str) -> Result<TlsAcceptor, String> {
    // Names, key and certificate share one file, so they always fit together.
    let path = data.join("panel-tls.pem");
    let mut names = vec!["localhost".to_owned()];
    names.extend(config.hosts.iter().map(|h| h.to_ascii_lowercase()));
    let header = format!("names: {}\n", names.join(" "));
    let is_fresh = fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|written| SystemTime::now().duration_since(written).ok())
        .is_some_and(|age| age < LIFETIME - RENEW_BEFORE);
    if is_fresh
        && let Ok(pem) = fs::read(&path)
        && pem.starts_with(header.as_bytes())
        && let Ok(acceptor) = build(&pem, &pem)
    {
        return Ok(acceptor);
    }
    let failed = |e: rcgen::Error| format!("cannot create the panel certificate: {e}");
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let mut params = rcgen::CertificateParams::new(names).map_err(failed)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, format!("{name} panel"));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::from_secs(86_400);
    params.not_after = now + LIFETIME;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).map_err(failed)?.pem();
    let pem = header + &key.serialize_pem() + &cert;
    if let Err(error) = tipiti_platform::files::write_private(&path, pem.as_bytes()) {
        // The panel works anyway; browsers only ask again after a restart.
        eprintln!("tipitid: cannot write {}: {error}", path.display());
    }
    build(pem.as_bytes(), pem.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewed_certificate_is_loaded() {
        let data = std::env::temp_dir().join(format!("tipiti-panel-renew-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let mut config = PanelConfig::default();
        acceptor(&config, &data, "Tipiti").unwrap();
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
        let mut loaded = written(&config);
        assert!(renewed(&config, &data, "Tipiti", &mut loaded).is_none(), "loaded unchanged files");

        write(&generated[..generated.len() / 2], 2_000);
        for attempt in 1..=2 {
            let result = renewed(&config, &data, "Tipiti", &mut loaded);
            assert!(matches!(result, Some(Err(_))), "attempt {attempt} with half a file");
        }
        write(&generated, 3_000);
        assert!(matches!(renewed(&config, &data, "Tipiti", &mut loaded), Some(Ok(_))), "a new file");
        assert!(renewed(&config, &data, "Tipiti", &mut loaded).is_none(), "loaded it twice");

        write(&generated, 4_000);
        config.tls = TlsMode::Off;
        assert!(renewed(&config, &data, "Tipiti", &mut loaded).is_none(), "a certificate without TLS");
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn certificate_is_reused_until_the_names_change() {
        let data = std::env::temp_dir().join(format!("tipiti-panel-tls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        let mut config = PanelConfig::default();
        acceptor(&config, &data, "Tipiti").unwrap();
        let first = fs::read(data.join("panel-tls.pem")).unwrap();
        acceptor(&config, &data, "Tipiti").unwrap();
        assert_eq!(fs::read(data.join("panel-tls.pem")).unwrap(), first);
        config.hosts.push("dns.home.example".into());
        acceptor(&config, &data, "Tipiti").unwrap();
        assert_ne!(fs::read(data.join("panel-tls.pem")).unwrap(), first);
        // A file cut off by a power failure is replaced.
        let whole = fs::read(data.join("panel-tls.pem")).unwrap();
        fs::write(data.join("panel-tls.pem"), &whole[..whole.len() / 2]).unwrap();
        acceptor(&config, &data, "Tipiti").unwrap();
        assert_ne!(fs::read(data.join("panel-tls.pem")).unwrap(), whole);
        config.cert = data.join("missing.pem").display().to_string();
        assert!(acceptor(&config, &data, "Tipiti").err().unwrap().contains("missing.pem"));
        fs::remove_dir_all(data).unwrap();
    }
}
