//! How paired instances recognize each other. The certificate of the panel can
//! change at any time or be missing, so this is one of its own that stays. The
//! panel's port shows it to whoever asks for [`HOST`].

use super::code::Fingerprint;
use aws_lc_rs::digest;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
use time::OffsetDateTime;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// No public name can be this one.
pub const HOST: &str = "pair.ampulex.internal";
const FILE: &str = "pair-tls.pem";
/// The other instance knows the certificate itself and looks at no date.
const LIFETIME: Duration = Duration::from_secs(100 * 365 * 86_400);

/// The certificate for paired instances, once there is one.
#[derive(Debug)]
pub struct Identity {
    path: PathBuf,
    certificate: OnceLock<Arc<CertifiedKey>>,
}

impl Identity {
    /// Loads the certificate, if this instance was ever asked for a code.
    pub fn open(data: &Path) -> Arc<Self> {
        let identity = Self { path: data.join(FILE), certificate: OnceLock::new() };
        match fs::read(&identity.path) {
            Ok(pem) => match certified(&pem) {
                Ok(certificate) => drop(identity.certificate.set(certificate)),
                Err(error) => eprintln!("ampulexd: {}: {error}", identity.path.display()),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => eprintln!("ampulexd: cannot read {}: {error}", identity.path.display()),
        }
        Arc::new(identity)
    }

    /// The fingerprint of the certificate, which is made when there is none.
    /// Writes to the disk, so it belongs off the async threads.
    pub fn fingerprint(&self) -> Result<Fingerprint, String> {
        if self.certificate.get().is_none() {
            let pem = generate().map_err(|e| format!("cannot create the certificate for pairing: {e}"))?;
            ampulex_platform::files::write_private(&self.path, pem.as_bytes())
                .map_err(|e| format!("cannot write {}: {e}", self.path.display()))?;
            let _ = self.certificate.set(certified(pem.as_bytes())?);
        }
        let certificate = self.certificate.get().and_then(|key| key.cert.first());
        certificate.map(fingerprint).ok_or_else(|| "there is no certificate for pairing".into())
    }

    /// Shows this certificate to paired instances, and that of the `panel` to
    /// everyone else. Without HTTPS in the panel, nobody else gets an answer.
    pub fn acceptor(self: &Arc<Self>, panel: Option<TlsAcceptor>) -> Option<TlsAcceptor> {
        if let Some(panel) = panel {
            let mut server = ServerConfig::clone(panel.config());
            let others = Some(server.cert_resolver.clone());
            server.cert_resolver = Arc::new(ByName { identity: self.clone(), others });
            return Some(TlsAcceptor::from(Arc::new(server)));
        }
        let builder = ServerConfig::builder_with_provider(Arc::new(default_provider()));
        let resolver = Arc::new(ByName { identity: self.clone(), others: None });
        let mut server = builder
            .with_safe_default_protocol_versions()
            .ok()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(TlsAcceptor::from(Arc::new(server)))
    }
}

fn fingerprint(certificate: &CertificateDer<'_>) -> Fingerprint {
    let digest = digest::digest(&digest::SHA256, certificate);
    digest.as_ref().try_into().unwrap_or_default()
}

fn generate() -> Result<String, rcgen::Error> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new([HOST.to_owned()])?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "Ampulex pairing");
    // The clock of a router is often wrong.
    params.not_before = OffsetDateTime::UNIX_EPOCH;
    params.not_after = OffsetDateTime::UNIX_EPOCH + LIFETIME;
    Ok(key.serialize_pem() + &params.self_signed(&key)?.pem())
}

fn certified(pem: &[u8]) -> Result<Arc<CertifiedKey>, String> {
    let invalid = |e: &dyn std::fmt::Display| format!("invalid certificate for pairing: {e}");
    let certificate = CertificateDer::from_pem_slice(pem).map_err(|e| invalid(&e))?;
    let key = PrivateKeyDer::from_pem_slice(pem).map_err(|e| invalid(&e))?;
    let certified = CertifiedKey::from_der(vec![certificate], key, &default_provider());
    certified.map(Arc::new).map_err(|e| invalid(&e))
}

#[derive(Debug)]
struct ByName {
    identity: Arc<Identity>,
    others: Option<Arc<dyn ResolvesServerCert>>,
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if hello.server_name() == Some(HOST) {
            return self.identity.certificate.get().cloned();
        }
        self.others.as_ref()?.resolve(hello)
    }
}

/// Accepts the one certificate that the code named.
#[derive(Debug)]
struct Pinned {
    fingerprint: Fingerprint,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if fingerprint(certificate) == self.fingerprint {
            return Ok(ServerCertVerified::assertion());
        }
        Err(Error::General("it is not the instance that made the code".into()))
    }

    // The certificate is no secret, so only these prove who is there.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signed, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signed, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Connects only to the instance with this certificate.
pub fn connector(fingerprint: Fingerprint) -> Result<TlsConnector, String> {
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(Pinned { fingerprint, provider: provider.clone() });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let mut client = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(client)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("ampulexd-identity-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Whether a client that expects `fingerprint` reaches the server by this name.
    async fn is_accepted(server: TlsAcceptor, fingerprint: Fingerprint, name: &'static str) -> bool {
        let (near, far) = duplex(16 << 10);
        let serving = tokio::spawn(async move {
            let mut stream = server.accept(far).await?;
            stream.write_all(b"!").await?;
            stream.shutdown().await
        });
        let connector = connector(fingerprint).unwrap();
        let Ok(mut stream) = connector.connect(name.try_into().unwrap(), near).await else { return false };
        let received = stream.read_u8().await;
        let _ = serving.await;
        received.is_ok()
    }

    #[tokio::test]
    async fn only_the_pinned_certificate_is_accepted_under_its_name() {
        let (one, other) = (TestDirectory::new("one"), TestDirectory::new("other"));
        let identity = Identity::open(&one.0);
        let acceptor = || identity.acceptor(None).unwrap();
        assert!(!is_accepted(acceptor(), [0; 32], HOST).await, "before there is a certificate");
        let known = identity.fingerprint().unwrap();
        assert!(is_accepted(acceptor(), known, HOST).await);
        assert!(!is_accepted(acceptor(), known, "panel.example").await, "the panel has no HTTPS");
        let stranger = Identity::open(&other.0);
        stranger.fingerprint().unwrap();
        assert!(!is_accepted(stranger.acceptor(None).unwrap(), known, HOST).await, "another certificate");
        let again = Identity::open(&one.0);
        assert_eq!(again.fingerprint(), Ok(known), "after a restart");
    }

    #[tokio::test]
    async fn the_certificate_of_the_panel_stays_for_everyone_else() {
        let directory = TestDirectory::new("panel");
        let identity = Identity::open(&directory.0);
        let panel = certified(generate().unwrap().as_bytes()).unwrap();
        let builder = ServerConfig::builder_with_provider(Arc::new(default_provider()));
        let server = builder.with_safe_default_protocol_versions().unwrap().with_no_client_auth();
        let server = server.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            CertifiedKey::new(panel.cert.clone(), panel.key.clone()),
        )));
        let acceptor = identity.acceptor(Some(TlsAcceptor::from(Arc::new(server)))).unwrap();
        let (own, paired) = (fingerprint(&panel.cert[0]), identity.fingerprint().unwrap());
        for (name, expected) in [("panel.example", own), (HOST, paired)] {
            assert!(is_accepted(acceptor.clone(), expected, name).await, "{name}");
        }
        assert!(!is_accepted(acceptor, own, HOST).await);
    }

    #[test]
    fn a_damaged_file_gets_replaced() {
        let directory = TestDirectory::new("damaged");
        fs::write(directory.0.join(FILE), "nothing").unwrap();
        let made = Identity::open(&directory.0).fingerprint().unwrap();
        assert_eq!(Identity::open(&directory.0).fingerprint(), Ok(made));
    }
}
