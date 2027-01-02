//! The certificate authority of one installation.
//!
//! The root signs only the intermediate, and the intermediate signs leaves. So
//! the root key can move offline while inspection keeps working. Only the
//! proxy process opens these files.

use ampulex_platform::{
    files::{create_private_directory, write_private},
    lock,
};
use ampulex_protocol::config::is_host_name;
use aws_lc_rs::digest;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SerialNumber, SubjectPublicKeyInfo as PublicKey,
};
use rustls::{
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    sign::{CertifiedKey, SigningKey},
};
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use time::OffsetDateTime;
use x509_parser::{prelude::FromDer, x509::SubjectPublicKeyInfo};

const DAY: Duration = Duration::from_secs(86_400);
const ROOT_LIFETIME: Duration = Duration::from_secs(10 * 365 * 86_400);
const INTERMEDIATE_LIFETIME: Duration = Duration::from_secs(365 * 86_400);
const RENEW_BEFORE: Duration = Duration::from_secs(45 * 86_400);
const LEAF_LIFETIME: Duration = Duration::from_secs(14 * 86_400);
/// Leaves kept in memory; each needs about 2 KB.
const MAX_LEAVES: usize = 512;

pub const ROOT_CERT: &str = "root-cert.pem";
pub const ROOT_KEY: &str = "root-key.pem";
const INTERMEDIATE_CERT: &str = "intermediate-cert.pem";
const INTERMEDIATE_KEY: &str = "intermediate-key.pem";
/// Holds a new authority until all its files are written. Never used if left over.
const DRAFT: &str = "next.tmp";
/// A complete new authority whose files are replacing the old ones.
const NEXT: &str = "next";
/// The key that the paired instance certifies. It never leaves this machine.
const JOINING_KEY: &str = "joining-key.pem";
/// Tells that the root is that of the paired instance.
const JOINED: &str = "joined";
/// The files of the own authority from before the pairing.
const BEFORE_JOINING: &str = "before-pairing";

pub type CaError = String;

struct Leaf {
    certified: Arc<CertifiedKey>,
    starts: OffsetDateTime,
    expires: OffsetDateTime,
}

pub struct Authority {
    directory: PathBuf,
    root: CertificateDer<'static>,
    /// Kept in memory, so that what devices and the core see changes only
    /// when a new authority is in use.
    root_pem: String,
    fingerprint: String,
    root_starts: OffsetDateTime,
    root_expires: OffsetDateTime,
    intermediate: CertificateDer<'static>,
    intermediate_starts: OffsetDateTime,
    intermediate_expires: OffsetDateTime,
    issuer: Issuer<'static, KeyPair>,
    /// One key for all leaves: creating keys is slow, and separate ones would
    /// protect nothing, since this process holds them all. It signs every
    /// handshake, so it is on P-256. P-384, which root and intermediate use,
    /// needs several times the work.
    leaf_key: KeyPair,
    /// The same key as handshakes use it.
    leaf_signer: Arc<dyn SigningKey>,
    leaves: Mutex<HashMap<String, Leaf>>,
    /// Why there is no new intermediate certificate, although one was due.
    renewal_error: Option<String>,
}

fn failed(what: &str) -> impl Fn(rcgen::Error) -> CaError + '_ {
    move |error| format!("cannot create {what}: {error}")
}

/// When a certificate starts and ends to be valid.
type Validity = (OffsetDateTime, OffsetDateTime);

/// Whether the intermediate certificate should give way to a new one: it ends
/// soon, or it was made while the clock was ahead and is not valid yet. Under a
/// root that is not valid either, a new one would not help the latter.
fn is_outdated(intermediate: Validity, root: Validity, now: OffsetDateTime) -> bool {
    let is_root_valid = root.0 <= now && now <= root.1;
    intermediate.1 - now <= RENEW_BEFORE || (intermediate.0 > now && is_root_valid)
}

fn read_certificate(path: &Path) -> Result<(CertificateDer<'static>, Validity), CaError> {
    let invalid = |e: String| format!("cannot read {}: {e}", path.display());
    let der = CertificateDer::from_pem_file(path).map_err(|e| invalid(e.to_string()))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).map_err(|e| invalid(e.to_string()))?;
    let validity = parsed.validity();
    let validity = (validity.not_before.to_datetime(), validity.not_after.to_datetime());
    Ok((der, validity))
}

/// Whether the certificate is the one of this key.
fn certifies(certificate: &[u8], key: &KeyPair) -> bool {
    x509_parser::parse_x509_certificate(certificate)
        .is_ok_and(|(_, parsed)| *parsed.public_key().subject_public_key.data == *key.public_key_raw())
}

/// Whether the root signed the certificate, as devices check it.
fn is_signed_by(certificate: &[u8], root: &[u8]) -> bool {
    let parse = x509_parser::parse_x509_certificate;
    parse(certificate).ok().zip(parse(root).ok()).is_some_and(|((_, certificate), (_, root))| {
        certificate.verify_signature(Some(root.public_key())).is_ok()
    })
}

/// Whether this key signed the certificate.
fn is_signed_with(certificate: &[u8], key: &KeyPair) -> bool {
    let public = key.subject_public_key_info();
    let public = SubjectPublicKeyInfo::from_der(&public).ok();
    let parsed = x509_parser::parse_x509_certificate(certificate).ok();
    parsed
        .zip(public)
        .is_some_and(|((_, certificate), (_, public))| certificate.verify_signature(Some(&public)).is_ok())
}

/// The intermediate certificate and its key, if they belong to each other and
/// to the root.
fn read_intermediate(
    directory: &Path,
    root: &[u8],
) -> Result<(CertificateDer<'static>, Validity, KeyPair), CaError> {
    let restore = || {
        format!(
            "Put {ROOT_KEY} back to create a new intermediate certificate, or restore the \
             {INTERMEDIATE_CERT} and {INTERMEDIATE_KEY} that belong to {ROOT_CERT}"
        )
    };
    let (certificate, validity) =
        read_certificate(&directory.join(INTERMEDIATE_CERT)).map_err(|e| format!("{e}. {}", restore()))?;
    let key = fs::read_to_string(directory.join(INTERMEDIATE_KEY))
        .map_err(|e| format!("cannot read {INTERMEDIATE_KEY}: {e}. {}", restore()))?;
    let key =
        KeyPair::from_pem(&key).map_err(|e| format!("cannot read {INTERMEDIATE_KEY}: {e}. {}", restore()))?;
    if !certifies(&certificate, &key) {
        return Err(format!("{INTERMEDIATE_KEY} is not the key of {INTERMEDIATE_CERT}. {}", restore()));
    }
    if !is_signed_by(&certificate, root) {
        return Err(format!(
            "{INTERMEDIATE_CERT} belongs to another root certificate than {ROOT_CERT}. If your devices trust \
             another one than this, restore that as {ROOT_CERT}. If they trust this one: {}",
            restore()
        ));
    }
    Ok((certificate, validity, key))
}

/// Writes a certificate or key that only the owner may read.
fn write_pem(directory: &Path, file: &str, text: &str) -> Result<(), CaError> {
    write_private(&directory.join(file), text.as_bytes()).map_err(|e| format!("cannot write {file}: {e}"))
}

/// SHA-256 as devices show it: `AB:CD:...`.
fn fingerprint(certificate: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, certificate);
    hash.as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn ca_params(name: String, path_length: u8, lifetime: Duration) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.distinguished_name.push(DnType::OrganizationName, "Ampulex");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_length));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Tolerates devices whose clock is a little behind.
    params.not_before = OffsetDateTime::now_utc() - DAY;
    params.not_after = OffsetDateTime::now_utc() + lifetime;
    params
}

/// An intermediate certificate for `key`, in PEM format.
fn sign_intermediate(
    root: &CertificateDer<'_>,
    root_key: KeyPair,
    key: &impl PublicKeyData,
    name: String,
) -> Result<String, CaError> {
    let issuer = Issuer::from_ca_cert_der(root, root_key).map_err(failed("the issuer"))?;
    let mut params = ca_params(name, 0, INTERMEDIATE_LIFETIME);
    params.use_authority_key_identifier_extension = true;
    let certificate = params.signed_by(key, &issuer).map_err(failed("the intermediate certificate"))?;
    Ok(certificate.pem())
}

impl Authority {
    /// Opens the authority in `directory`, creating a unique one on first use.
    /// `name` ends up in the certificate, so that people recognize it.
    pub fn open(directory: &Path, name: &str) -> Result<Self, CaError> {
        create_private_directory(directory)
            .map_err(|e| format!("cannot create {}: {e}", directory.display()))?;
        Self::finish_replacement(directory)?;
        // With an intermediate there, this is no first start, and a new root
        // would take the place of the one that devices trust.
        if !directory.join(ROOT_CERT).is_file() && !directory.join(INTERMEDIATE_CERT).is_file() {
            Self::create_root(directory, name)?;
        }
        let (root, root_validity) = read_certificate(&directory.join(ROOT_CERT))
            .map_err(|e| format!("{e}. Restore it, or delete {} for a new CA", directory.display()))?;
        let root_pem = fs::read_to_string(directory.join(ROOT_CERT))
            .map_err(|e| format!("cannot read {ROOT_CERT}: {e}"))?;
        let is_current = |(_, validity, _): &(_, Validity, _)| {
            !is_outdated(*validity, root_validity, OffsetDateTime::now_utc())
        };
        let has_root_key = directory.join(ROOT_KEY).is_file();
        let renewal_error =
            if !read_intermediate(directory, &root).as_ref().is_ok_and(is_current) && has_root_key {
                Self::create_intermediate(directory, &root, name).err()
            } else {
                None
            };
        let current = read_intermediate(directory, &root);
        // Without a new one, the old one serves as long as it can.
        if let Some(error) = &renewal_error {
            let now = OffsetDateTime::now_utc();
            let is_usable =
                current.as_ref().is_ok_and(|(_, (starts, ends), _)| *starts <= now && now <= *ends);
            if !is_usable {
                return Err(error.clone());
            }
        }
        let (intermediate, intermediate_validity, key) = current?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(failed("a key"))?;
        let leaf_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let leaf_signer = any_ecdsa_type(&leaf_der).map_err(|e| format!("cannot use the leaf key: {e}"))?;
        Ok(Self {
            directory: directory.to_owned(),
            fingerprint: fingerprint(&root),
            root,
            root_pem,
            root_starts: root_validity.0,
            root_expires: root_validity.1,
            issuer: Issuer::from_ca_cert_der(&intermediate, key).map_err(failed("the issuer"))?,
            intermediate,
            intermediate_starts: intermediate_validity.0,
            intermediate_expires: intermediate_validity.1,
            leaf_key,
            leaf_signer,
            leaves: Mutex::default(),
            renewal_error,
        })
    }

    fn create_root(directory: &Path, name: &str) -> Result<(), CaError> {
        let key = KeyPair::generate().map_err(failed("a key"))?;
        // A date tells apart the certificates of a rotated authority.
        let date = OffsetDateTime::now_utc().date();
        let params = ca_params(format!("{name} CA {date}"), 1, ROOT_LIFETIME);
        let certificate = params.self_signed(&key).map_err(failed("the root certificate"))?;
        write_pem(directory, ROOT_KEY, &key.serialize_pem())?;
        write_pem(directory, ROOT_CERT, &certificate.pem())
    }

    fn create_intermediate(directory: &Path, root: &CertificateDer<'_>, name: &str) -> Result<(), CaError> {
        let root_key = fs::read_to_string(directory.join(ROOT_KEY))
            .map_err(|e| format!("cannot read {ROOT_KEY}: {e}"))?;
        let root_key = KeyPair::from_pem(&root_key).map_err(failed("the issuer"))?;
        // An export of an earlier CA would give an intermediate that no device
        // accepts.
        if !certifies(root, &root_key) {
            // The key and the intermediate fit, so the third file is the wrong one.
            let intermediate = read_certificate(&directory.join(INTERMEDIATE_CERT));
            if intermediate.is_ok_and(|(certificate, _)| is_signed_with(&certificate, &root_key)) {
                return Err(format!(
                    "{ROOT_CERT} belongs to another CA than {ROOT_KEY} and {INTERMEDIATE_CERT}. Restore the \
                     {ROOT_CERT} of this CA"
                ));
            }
            return Err(format!(
                "{ROOT_KEY} is not the key of {ROOT_CERT}. Put back the key that was exported from this CA"
            ));
        }
        let key = KeyPair::generate().map_err(failed("a key"))?;
        let certificate = sign_intermediate(root, root_key, &key, format!("{name} intermediate CA"))?;
        // Together, so that a full disk cannot leave a key without its certificate.
        Self::replace_files(directory, |draft| {
            create_private_directory(draft).map_err(|e| format!("cannot create {DRAFT}: {e}"))?;
            write_pem(draft, INTERMEDIATE_KEY, &key.serialize_pem())?;
            write_pem(draft, INTERMEDIATE_CERT, &certificate)
        })
    }

    /// The public key for which the paired instance is to make an intermediate
    /// certificate, for [`Self::join`]. The private key stays in `directory`.
    pub fn joining_key(directory: &Path) -> Result<String, CaError> {
        create_private_directory(directory)
            .map_err(|e| format!("cannot create {}: {e}", directory.display()))?;
        // The same one until it is used, so that an answer that comes late fits.
        let saved = fs::read_to_string(directory.join(JOINING_KEY));
        if let Some(key) = saved.ok().and_then(|pem| KeyPair::from_pem(&pem).ok()) {
            return Ok(key.public_key_pem());
        }
        let key = KeyPair::generate().map_err(failed("a key"))?;
        write_pem(directory, JOINING_KEY, &key.serialize_pem())?;
        Ok(key.public_key_pem())
    }

    /// An intermediate certificate for the key of a paired instance, which
    /// devices then trust as they trust this one. No private key is exchanged.
    pub fn certify(&self, public_key: &str, name: &str) -> Result<String, CaError> {
        let public_key = PublicKey::from_pem(public_key)
            .map_err(|e| format!("invalid key: {e} | expected: a public key in PEM format"))?;
        let root_key = fs::read_to_string(self.directory.join(ROOT_KEY)).map_err(|e| {
            format!(
                "cannot read {ROOT_KEY}: {e}. Put it back for a moment to let the paired instance inspect \
                 with the same CA"
            )
        })?;
        let root_key = KeyPair::from_pem(&root_key).map_err(failed("the issuer"))?;
        if !certifies(&self.root, &root_key) {
            return Err(format!("{ROOT_KEY} is not the key of {ROOT_CERT}"));
        }
        sign_intermediate(&self.root, root_key, &public_key, format!("{name} paired intermediate CA"))
    }

    /// Takes the root of the paired instance, with the intermediate certificate
    /// that it made for [`Self::joining_key`]. Files of an own authority move to
    /// a directory of their own, and the own root key is no longer used.
    pub fn join(directory: &Path, root: &str, intermediate: &str) -> Result<Self, CaError> {
        let invalid = |what: &str| format!("invalid {what} of the paired instance | expected: a certificate");
        let read =
            |pem: &str, what| CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| invalid(what));
        let (root_der, intermediate_der) = (read(root, "root")?, read(intermediate, "intermediate")?);
        let key = fs::read_to_string(directory.join(JOINING_KEY))
            .map_err(|e| format!("cannot read {JOINING_KEY}: {e}"))?;
        let key = KeyPair::from_pem(&key).map_err(|e| format!("cannot read {JOINING_KEY}: {e}"))?;
        if !certifies(&intermediate_der, &key) || !is_signed_by(&intermediate_der, &root_der) {
            return Err("the intermediate certificate of the paired instance does not fit its root and the \
                        key that was sent"
                .into());
        }
        if directory.join(ROOT_KEY).is_file() {
            Self::keep_own_files(directory)?;
        }
        Self::replace_files(directory, |draft| {
            create_private_directory(draft).map_err(|e| format!("cannot create {DRAFT}: {e}"))?;
            write_pem(draft, ROOT_CERT, root)?;
            write_pem(draft, INTERMEDIATE_KEY, &key.serialize_pem())?;
            write_pem(draft, INTERMEDIATE_CERT, intermediate)?;
            write_pem(draft, JOINED, "")
        })?;
        let _ = fs::remove_file(directory.join(JOINING_KEY));
        // With the root there, this creates nothing that needs a name.
        Self::open(directory, "")
    }

    /// Copies the own authority, then removes its root key. Interrupted, this
    /// leaves an authority that works and begins again at the next attempt.
    fn keep_own_files(directory: &Path) -> Result<(), CaError> {
        let kept = directory.join(BEFORE_JOINING);
        create_private_directory(&kept).map_err(|e| format!("cannot create {BEFORE_JOINING}: {e}"))?;
        for file in [ROOT_KEY, ROOT_CERT, INTERMEDIATE_KEY, INTERMEDIATE_CERT] {
            if let Ok(text) = fs::read_to_string(directory.join(file)) {
                write_pem(&kept, file, &text)?;
            }
        }
        fs::remove_file(directory.join(ROOT_KEY)).map_err(|e| format!("cannot move {ROOT_KEY}: {e}"))
    }

    /// Whether the root is that of the paired instance.
    pub fn is_joined(&self) -> bool {
        self.root_is_offline() && self.directory.join(JOINED).is_file()
    }

    /// Whether the paired instance should make a new intermediate certificate.
    pub fn needs_certifying(&self) -> bool {
        self.is_joined() && self.is_outdated()
    }

    /// Replaces files of the authority by those that `write` puts into a new
    /// directory. The old ones stay until the new ones are completely on disk.
    fn replace_files(
        directory: &Path,
        write: impl FnOnce(&Path) -> Result<(), CaError>,
    ) -> Result<(), CaError> {
        Self::finish_replacement(directory)?;
        let draft = directory.join(DRAFT);
        let written = write(&draft).and_then(|()| {
            // From here on the new files count, even after a power loss.
            fs::rename(&draft, directory.join(NEXT)).map_err(|e| format!("cannot rename {DRAFT}: {e}"))
        });
        if let Err(error) = written {
            let _ = fs::remove_dir_all(&draft);
            return Err(error);
        }
        Self::finish_replacement(directory)
    }

    /// Replaces root, intermediate and keys. Enrolled devices stop trusting
    /// this server until they install the new root.
    pub fn rotate(directory: &Path, name: &str) -> Result<Self, CaError> {
        Self::replace_files(directory, |draft| Self::open(draft, name).map(|_| ()))?;
        let _ = fs::remove_file(directory.join(JOINED));
        Self::open(directory, name)
    }

    /// Completes a replacement that was interrupted after its files were
    /// written, and discards one that was interrupted before.
    fn finish_replacement(directory: &Path) -> Result<(), CaError> {
        // A draft that cannot be deleted makes only the next replacement fail.
        let _ = fs::remove_dir_all(directory.join(DRAFT));
        let next = directory.join(NEXT);
        if !next.is_dir() {
            return Ok(());
        }
        for file in [ROOT_KEY, ROOT_CERT, INTERMEDIATE_KEY, INTERMEDIATE_CERT, JOINED] {
            match fs::rename(next.join(file), directory.join(file)) {
                // It was moved before the interruption, or stays as it is.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                other => {
                    other.map_err(|e| format!("cannot replace {file}: {e}. The next start completes it"))?
                }
            }
        }
        fs::remove_dir(&next).map_err(|e| format!("cannot delete {}: {e}", next.display()))
    }

    pub fn root_der(&self) -> &[u8] {
        &self.root
    }

    pub fn root_pem(&self) -> String {
        self.root_pem.clone()
    }

    /// Fingerprint of the root.
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    pub fn root_expires(&self) -> i64 {
        self.root_expires.unix_timestamp()
    }

    fn is_outdated(&self) -> bool {
        let intermediate = (self.intermediate_starts, self.intermediate_expires);
        let root = (self.root_starts, self.root_expires);
        is_outdated(intermediate, root, OffsetDateTime::now_utc())
    }

    /// Whether reopening would create a new intermediate certificate.
    pub fn needs_renewal(&self) -> bool {
        self.is_outdated() && !self.root_is_offline()
    }

    /// What is wrong with the authority that only the user can put right. The
    /// root is never replaced by itself, because devices trust it.
    pub fn problem(&self) -> Option<String> {
        let now = OffsetDateTime::now_utc();
        let replace = "If the clock of this server is right, replace the CA and install the new \
                       certificate on your devices";
        let renew = if self.is_joined() {
            "The paired instance has to be reachable to make a new one".to_owned()
        } else {
            format!("Put {ROOT_KEY} back to create a new one")
        };
        if self.root_starts > now {
            let date = self.root_starts.date();
            Some(format!("The root certificate of the CA is valid only from {date}. {replace}"))
        } else if self.root_expires < now {
            let date = self.root_expires.date();
            Some(format!("The root certificate of the CA expired on {date}. {replace}"))
        } else if self.intermediate_starts > now && self.root_is_offline() {
            let date = self.intermediate_starts.date();
            Some(format!("The intermediate certificate of the CA is valid only from {date}. {renew}"))
        } else if self.intermediate_expires - now <= RENEW_BEFORE && self.root_is_offline() {
            let date = self.intermediate_expires.date();
            let ends = if self.intermediate_expires < now { "ended" } else { "ends" };
            Some(format!("The intermediate certificate of the CA {ends} on {date}. {renew}"))
        } else {
            // With a clock that is right again, a new one may not be due at all.
            self.renewal_error.as_ref().filter(|_| self.is_outdated()).map(|error| {
                let date = self.intermediate_expires.date();
                format!("The intermediate certificate of the CA ends on {date} and was not renewed: {error}")
            })
        }
    }

    /// Whether `other` would serve and report the same, so that it need not
    /// take the place of this one and its leaves.
    pub fn is_same_intermediate(&self, other: &Self) -> bool {
        self.intermediate == other.intermediate && self.renewal_error == other.renewal_error
    }

    /// Whether the user moved the root key away from this machine.
    pub fn root_is_offline(&self) -> bool {
        !self.directory.join(ROOT_KEY).is_file()
    }

    /// A certificate for one host name or IP address.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        // Certificates hold names without the dot that ends an absolute one.
        let host = host.strip_suffix('.').unwrap_or(host);
        self.cached(host, &[host.to_owned()])
    }

    /// A certificate for several addresses, for a client that names no host:
    /// any of them may be the one that it used.
    pub fn address_leaf(&self, addresses: &[IpAddr]) -> Result<Arc<CertifiedKey>, CaError> {
        let hosts: Vec<_> = addresses.iter().map(ToString::to_string).collect();
        // No host has a space, so this is no other leaf's key.
        self.cached(&hosts.join(" "), &hosts)
    }

    fn cached(&self, key: &str, hosts: &[String]) -> Result<Arc<CertifiedKey>, CaError> {
        let now = OffsetDateTime::now_utc();
        let mut leaves = lock(&self.leaves);
        // One made while the clock was ahead is not valid yet.
        let is_current = |leaf: &&Leaf| leaf.starts <= now && leaf.expires - now > DAY;
        if let Some(leaf) = leaves.get(key).filter(is_current) {
            return Ok(leaf.certified.clone());
        }
        let leaf = self.issue(hosts, now)?;
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        let certified = leaf.certified.clone();
        leaves.insert(key.to_owned(), leaf);
        Ok(certified)
    }

    fn issue(&self, hosts: &[String], now: OffsetDateTime) -> Result<Leaf, CaError> {
        // rcgen recognizes IP addresses by itself; names are checked here
        // because they come from the network.
        let is_valid =
            |host: &String| host.parse::<IpAddr>().is_ok() || is_host_name(host) && !host.ends_with('.');
        if let Some(host) = hosts.iter().find(|host| !is_valid(host)) {
            return Err(format!("invalid host: {host:?} | expected: a name or an IP address"));
        }
        let mut params = CertificateParams::new(hosts.to_vec()).map_err(failed("a certificate"))?;
        if let Some(host) = hosts.first().filter(|host| host.len() <= 64) {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        let (starts, expires) = (now - DAY, (now + LEAF_LIFETIME).min(self.intermediate_expires));
        (params.not_before, params.not_after) = (starts, expires);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // rcgen derives the number from the key, which all leaves share.
        // Browsers refuse two certificates of one issuer with the same number.
        params.serial_number = Some(random_serial()?);
        let certificate = params.signed_by(&self.leaf_key, &self.issuer).map_err(failed("a certificate"))?;
        let chain = vec![certificate.der().clone(), self.intermediate.clone()];
        Ok(Leaf { certified: Arc::new(CertifiedKey::new(chain, self.leaf_signer.clone())), starts, expires })
    }
}

/// 16 bytes, positive and never zero.
fn random_serial() -> Result<SerialNumber, CaError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| "cannot create a serial number: no random bytes")?;
    // The clear top bit keeps it positive, the next one keeps all 16 bytes.
    bytes[0] = bytes[0] & 0x7f | 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PKCS_ECDSA_P384_SHA384;
    use rustls::{
        RootCertStore, SignatureScheme,
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{ServerName, UnixTime},
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("ampulex-ca-{name}-{}", std::process::id())))
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn verify(root: &[u8], leaf: &CertifiedKey, host: &str) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root.to_vec())).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(roots.into(), provider).build().unwrap();
        let name = ServerName::try_from(host.to_owned()).unwrap();
        verifier.verify_server_cert(&leaf.cert[0], &leaf.cert[1..], &name, &[], UnixTime::now()).map(drop)
    }

    #[test]
    fn one_leaf_can_hold_several_addresses() {
        let directory = TestDirectory::new("addresses");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let addresses: Vec<IpAddr> =
            ["172.17.0.2", "192.168.1.2", "fd00::2"].map(|a| a.parse().unwrap()).into();
        let leaf = authority.address_leaf(&addresses).unwrap();
        for host in ["172.17.0.2", "192.168.1.2", "fd00::2"] {
            verify(authority.root_der(), &leaf, host).unwrap_or_else(|e| panic!("{host}: {e}"));
        }
        assert!(verify(authority.root_der(), &leaf, "192.168.1.3").is_err());
        assert!(Arc::ptr_eq(&leaf, &authority.address_leaf(&addresses).unwrap()), "cached");
        assert!(!Arc::ptr_eq(&leaf, &authority.address_leaf(&addresses[..2]).unwrap()), "other addresses");
    }

    /// Two instances, of which the second takes the root of the first.
    #[test]
    fn a_paired_instance_serves_devices_that_trust_the_first() {
        let (first, second) = (TestDirectory::new("first"), TestDirectory::new("second"));
        let authority = Authority::open(&first.0, "Home").unwrap();
        let own = Authority::open(&second.0, "Mini").unwrap();
        let key = Authority::joining_key(&second.0).unwrap();
        assert_eq!(Authority::joining_key(&second.0).unwrap(), key, "the same one until it is used");
        assert!(key.starts_with("-----BEGIN PUBLIC KEY"), "sent: {key} | expected: no private key");
        let intermediate = authority.certify(&key, "Mini").unwrap();
        let joined = Authority::join(&second.0, &authority.root_pem(), &intermediate).unwrap();
        assert!(joined.is_joined() && joined.root_is_offline() && !joined.needs_certifying());
        assert_eq!((joined.fingerprint(), joined.problem()), (authority.fingerprint(), None));
        for authority in [&authority, &joined] {
            let leaf = authority.leaf("shop.example").unwrap();
            verify(joined.root_der(), &leaf, "shop.example").unwrap();
        }
        let kept = Authority::open(&second.0.join(BEFORE_JOINING), "Mini").unwrap();
        assert_eq!(kept.fingerprint(), own.fingerprint(), "the own authority is not lost");
        assert!(Authority::open(&second.0, "Mini").unwrap().is_joined(), "after a restart");
        // A later root of the first instance takes the place of this one.
        let rotated = Authority::rotate(&first.0, "Home").unwrap();
        let intermediate = rotated.certify(&Authority::joining_key(&second.0).unwrap(), "Mini").unwrap();
        let joined = Authority::join(&second.0, &rotated.root_pem(), &intermediate).unwrap();
        assert_eq!(joined.fingerprint(), rotated.fingerprint());
        let independent = Authority::rotate(&second.0, "Mini").unwrap();
        assert!(!independent.is_joined() && !independent.root_is_offline(), "a CA of its own again");
    }

    #[test]
    fn an_intermediate_that_does_not_fit_changes_nothing() {
        let (first, second) = (TestDirectory::new("giver"), TestDirectory::new("taker"));
        let authority = Authority::open(&first.0, "Home").unwrap();
        let before = Authority::open(&second.0, "Mini").unwrap().fingerprint();
        let other_key = KeyPair::generate().unwrap().public_key_pem();
        let for_another = authority.certify(&other_key, "Mini").unwrap();
        let key = Authority::joining_key(&second.0).unwrap();
        let fitting = authority.certify(&key, "Mini").unwrap();
        let other_root = Authority::open(&second.0, "Mini").unwrap().root_pem();
        let root = authority.root_pem();
        for (root, intermediate) in [
            (root.as_str(), for_another.as_str()),
            (&other_root, &fitting),
            ("no PEM", &fitting),
            (&root, ""),
        ] {
            assert!(Authority::join(&second.0, root, intermediate).is_err());
            let now = Authority::open(&second.0, "Mini").unwrap();
            assert!(now.fingerprint() == before && !now.root_is_offline() && !now.is_joined());
        }
        assert!(authority.certify("no PEM", "Mini").is_err_and(|e| e.contains("invalid key")));
        fs::remove_file(first.0.join(ROOT_KEY)).unwrap();
        assert!(authority.certify(&key, "Mini").is_err_and(|e| e.contains("Put it back")), "root is offline");
    }

    #[test]
    fn leaves_chain_to_the_root_for_names_and_addresses() {
        let directory = TestDirectory::new("chain");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        for host in ["example.com", "a_b.example.com", "192.168.1.2", "fd00::1"] {
            let leaf = authority.leaf(host).unwrap();
            verify(authority.root_der(), &leaf, host).unwrap_or_else(|e| panic!("{host}: {e}"));
            assert!(Arc::ptr_eq(&leaf, &authority.leaf(host).unwrap()), "{host} is cached");
            assert!(Arc::ptr_eq(&leaf.key, &authority.leaf_signer), "{host} has its own copy of the key");
        }
        verify(authority.root_der(), &authority.leaf("example.com.").unwrap(), "example.com").unwrap();
        assert!(
            verify(authority.root_der(), &authority.leaf("example.com").unwrap(), "example.net").is_err()
        );
        assert_eq!(authority.fingerprint().len(), 95);
        for bad in ["", "a..b", "a/b", "x\ny"] {
            assert!(authority.leaf(bad).is_err(), "{bad:?}");
        }
    }

    /// Firefox refuses a second certificate with the issuer and serial of
    /// one that it has seen.
    #[test]
    fn every_leaf_has_a_serial_number_of_its_own() {
        let directory = TestDirectory::new("serials");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let serial = |host: &str| {
            let leaf = authority.leaf(host).unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(&leaf.cert[0]).unwrap();
            parsed.raw_serial().to_vec()
        };
        let first = serial("example.com");
        let other = serial("example.net");
        authority.leaves.lock().unwrap().clear();
        let renewed = serial("example.com");
        assert!(
            first != other && first != renewed,
            "serials of one host, another and the first again: {first:?}, {other:?}, {renewed:?} | \
             expected: three different ones"
        );
        for serial in [first, other, renewed] {
            // A set top bit would add a byte for the sign.
            assert_eq!(serial.len(), 16, "{serial:?}");
        }
    }

    #[test]
    fn leaves_are_on_p256_below_an_authority_on_p384() {
        let directory = TestDirectory::new("curves");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let schemes = [SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ECDSA_NISTP256_SHA256];
        let leaf = authority.leaf("example.com").unwrap();
        let scheme = leaf.key.choose_scheme(&schemes).map(|signer| signer.scheme());
        assert_eq!(scheme, Some(SignatureScheme::ECDSA_NISTP256_SHA256), "signatures of handshakes");
        for file in [ROOT_KEY, INTERMEDIATE_KEY] {
            let key = KeyPair::from_pem(&fs::read_to_string(directory.0.join(file)).unwrap()).unwrap();
            assert!(key.is_compatible(&PKCS_ECDSA_P384_SHA384), "{file} is not on P-384");
        }
        // Nothing is kept on disk, so every start has a new key.
        let reopened = Authority::open(&directory.0, "Home").unwrap();
        assert_ne!(authority.leaf_key.public_key_raw(), reopened.leaf_key.public_key_raw());
    }

    #[test]
    fn every_installation_is_unique_and_reopening_keeps_it() {
        let (one, two) = (TestDirectory::new("one"), TestDirectory::new("two"));
        let first = Authority::open(&one.0, "Home").unwrap().fingerprint();
        assert_eq!(Authority::open(&one.0, "Home").unwrap().fingerprint(), first);
        assert_ne!(Authority::open(&two.0, "Home").unwrap().fingerprint(), first);
    }

    #[test]
    fn root_key_can_go_offline() {
        let directory = TestDirectory::new("offline");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        assert!(!authority.root_is_offline() && !authority.needs_renewal());
        fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
        let reopened = Authority::open(&directory.0, "Home").unwrap();
        assert!(reopened.root_is_offline());
        verify(authority.root_der(), &reopened.leaf("example.com").unwrap(), "example.com").unwrap();
        fs::remove_file(directory.0.join(INTERMEDIATE_CERT)).unwrap();
        let error = Authority::open(&directory.0, "Home").err().unwrap();
        assert!(error.contains(ROOT_KEY), "{error}");
    }

    #[test]
    fn an_ending_intermediate_is_renewed_under_the_same_root() {
        let directory = TestDirectory::new("renewal");
        let mut authority = Authority::open(&directory.0, "Home").unwrap();
        authority.intermediate_expires = OffsetDateTime::now_utc() + RENEW_BEFORE;
        assert!(authority.needs_renewal());
        // Reopening decides by the file, so an old one has to be there.
        let key = KeyPair::from_pem(&fs::read_to_string(directory.0.join(ROOT_KEY)).unwrap()).unwrap();
        let issuer = Issuer::from_ca_cert_der(&authority.root, key).unwrap();
        let old = KeyPair::generate().unwrap();
        let ending = ca_params("old".into(), 0, RENEW_BEFORE - DAY).signed_by(&old, &issuer).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_CERT), ending.pem()).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_KEY), old.serialize_pem()).unwrap();
        let renewed = Authority::open(&directory.0, "Home").unwrap();
        assert!(!renewed.needs_renewal());
        verify(authority.root_der(), &renewed.leaf("example.com").unwrap(), "example.com").unwrap();
    }

    /// An authority made while the clock was ahead, after the clock is right.
    #[test]
    fn an_intermediate_from_the_future_is_renewed_under_the_same_root() {
        let directory = TestDirectory::new("future");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let key = KeyPair::from_pem(&fs::read_to_string(directory.0.join(ROOT_KEY)).unwrap()).unwrap();
        let issuer = Issuer::from_ca_cert_der(&authority.root, key).unwrap();
        let early = KeyPair::generate().unwrap();
        let mut params = ca_params("early".into(), 0, INTERMEDIATE_LIFETIME);
        params.not_before = OffsetDateTime::now_utc() + DAY * 30;
        let certificate = params.signed_by(&early, &issuer).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_CERT), certificate.pem()).unwrap();
        fs::write(directory.0.join(INTERMEDIATE_KEY), early.serialize_pem()).unwrap();
        let reopened = Authority::open(&directory.0, "Home").unwrap();
        assert_eq!(reopened.fingerprint(), authority.fingerprint(), "the root stays");
        verify(authority.root_der(), &reopened.leaf("example.com").unwrap(), "example.com")
            .unwrap_or_else(|e| panic!("{e} | expected: a leaf that is valid now"));
        assert_eq!(reopened.problem(), None);
    }

    #[test]
    fn only_an_intermediate_that_a_new_one_would_fix_is_outdated() {
        let now = OffsetDateTime::now_utc();
        let valid = (now - DAY, now + INTERMEDIATE_LIFETIME);
        let early = (now + DAY, now + INTERMEDIATE_LIFETIME);
        for (intermediate, root, expected) in [
            (valid, valid, false),
            ((now - DAY, now + RENEW_BEFORE), valid, true),
            (early, valid, true),
            // The root has the same trouble, and only the user can replace it.
            (early, early, false),
        ] {
            let found = is_outdated(intermediate, root, now);
            assert_eq!(found, expected, "intermediate {intermediate:?}, root {root:?}");
        }
    }

    #[test]
    fn a_missing_root_key_keeps_an_intermediate_from_the_future_and_says_so() {
        let directory = TestDirectory::new("future-offline");
        let mut authority = Authority::open(&directory.0, "Home").unwrap();
        authority.intermediate_starts = OffsetDateTime::now_utc() + DAY * 30;
        assert!(authority.needs_renewal() && authority.problem().is_none(), "renewed by itself");
        fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
        let problem = authority.problem().unwrap_or_default();
        assert!(!authority.needs_renewal() && problem.contains(ROOT_KEY), "problem: {problem:?}");
    }

    /// Replaces the intermediate by one with this validity, in days from now.
    fn write_intermediate(directory: &Path, authority: &Authority, starts: i64, ends: i64) -> KeyPair {
        let key = KeyPair::from_pem(&fs::read_to_string(directory.join(ROOT_KEY)).unwrap()).unwrap();
        let issuer = Issuer::from_ca_cert_der(&authority.root, key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = ca_params("old".into(), 0, DAY);
        params.not_before = OffsetDateTime::now_utc() + time::Duration::days(starts);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(ends);
        let certificate = params.signed_by(&key, &issuer).unwrap();
        fs::write(directory.join(INTERMEDIATE_CERT), certificate.pem()).unwrap();
        fs::write(directory.join(INTERMEDIATE_KEY), key.serialize_pem()).unwrap();
        key
    }

    #[test]
    fn a_failed_renewal_keeps_a_usable_intermediate_and_says_why() {
        let directory = TestDirectory::new("unrenewable");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        write_intermediate(&directory.0, &authority, -1, 10);
        fs::write(directory.0.join(ROOT_KEY), "not a key").unwrap();
        let kept = Authority::open(&directory.0, "Home").unwrap();
        verify(authority.root_der(), &kept.leaf("example.com").unwrap(), "example.com").unwrap();
        let problem = kept.problem().unwrap_or_default();
        assert!(
            problem.contains("was not renewed") && problem.contains("cannot create the issuer"),
            "problem: {problem:?} | expected: that it was not renewed, and why"
        );
        assert!(kept.needs_renewal(), "it is tried again");
        let again = Authority::open(&directory.0, "Home").unwrap();
        assert!(kept.is_same_intermediate(&again), "nothing changed");
        assert!(!kept.is_same_intermediate(&authority), "another intermediate");
    }

    #[test]
    fn a_failed_renewal_refuses_an_intermediate_that_cannot_serve() {
        let directory = TestDirectory::new("unusable");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let root_key = fs::read_to_string(directory.0.join(ROOT_KEY)).unwrap();
        for (case, starts, ends, is_matching) in
            [("expired", -20, -1, true), ("not valid yet", 1, 300, true), ("another key", -1, 10, false)]
        {
            fs::write(directory.0.join(ROOT_KEY), &root_key).unwrap();
            write_intermediate(&directory.0, &authority, starts, ends);
            if !is_matching {
                let other = KeyPair::generate().unwrap().serialize_pem();
                fs::write(directory.0.join(INTERMEDIATE_KEY), other).unwrap();
            }
            fs::write(directory.0.join(ROOT_KEY), "not a key").unwrap();
            let error = Authority::open(&directory.0, "Home").err();
            let is_refused = error.as_ref().is_some_and(|e| e.contains("cannot create the issuer"));
            assert!(is_refused, "{case}: {error:?} | expected: why there is no new intermediate");
        }
    }

    #[test]
    fn a_renewal_that_cannot_write_its_files_leaves_the_old_pair() {
        let directory = TestDirectory::new("unwritable");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        write_intermediate(&directory.0, &authority, -1, 10);
        // The key is written, and the certificate is not.
        let error = Authority::replace_files(&directory.0, |draft| {
            create_private_directory(draft).unwrap();
            write_pem(draft, INTERMEDIATE_KEY, &KeyPair::generate().unwrap().serialize_pem())?;
            Err("the disk is full".into())
        });
        assert_eq!(error, Err("the disk is full".into()));
        assert!(!directory.0.join(DRAFT).exists(), "the draft is left behind");
        let (certificate, _, key) = read_intermediate(&directory.0, &authority.root).unwrap();
        assert!(certifies(&certificate, &key), "the key was replaced without its certificate");
        // With room again, the renewal replaces both.
        let renewed = Authority::open(&directory.0, "Home").unwrap();
        let (certificate, _, key) = read_intermediate(&directory.0, &authority.root).unwrap();
        assert!(certifies(&certificate, &key) && renewed.problem().is_none());
        verify(authority.root_der(), &renewed.leaf("example.com").unwrap(), "example.com").unwrap();
    }

    #[test]
    fn a_certificate_belongs_to_one_key() {
        let directory = TestDirectory::new("belongs");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        let key = write_intermediate(&directory.0, &authority, -1, 10);
        let (certificate, _, read) = read_intermediate(&directory.0, &authority.root).unwrap();
        assert!(certifies(&certificate, &key) && certifies(&certificate, &read));
        assert!(!certifies(&certificate, &KeyPair::generate().unwrap()), "another key");
        assert!(!certifies(b"not a certificate", &key));
    }

    #[test]
    fn a_lost_root_certificate_is_not_replaced_by_another_root() {
        let directory = TestDirectory::new("lost-root");
        Authority::open(&directory.0, "Home").unwrap();
        let key = fs::read(directory.0.join(ROOT_KEY)).unwrap();
        fs::remove_file(directory.0.join(ROOT_CERT)).unwrap();
        let error = Authority::open(&directory.0, "Home").err();
        assert!(
            error.as_ref().is_some_and(|e| e.contains(ROOT_CERT)),
            "{error:?} | expected: an error that names {ROOT_CERT}"
        );
        assert_eq!(fs::read(directory.0.join(ROOT_KEY)).unwrap(), key, "the root key was replaced");
        // A first start that was interrupted has no intermediate yet.
        fs::remove_file(directory.0.join(INTERMEDIATE_CERT)).unwrap();
        Authority::open(&directory.0, "Home").unwrap();
    }

    #[test]
    fn a_certificate_is_signed_by_one_root() {
        let (one, two) = (TestDirectory::new("signer"), TestDirectory::new("stranger"));
        let authority = Authority::open(&one.0, "Home").unwrap();
        // Of the same name and date, so only the signature tells them apart.
        let stranger = Authority::open(&two.0, "Home").unwrap();
        assert!(is_signed_by(&authority.intermediate, &authority.root));
        assert!(!is_signed_by(&authority.intermediate, &stranger.root), "another root");
        assert!(!is_signed_by(&authority.intermediate, b"not a certificate"));
        assert!(!is_signed_by(b"not a certificate", &authority.root));
    }

    /// The root key of an earlier CA, put back to renew the intermediate.
    #[test]
    fn the_key_of_another_root_signs_nothing() {
        let directory = TestDirectory::new("old-export");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        write_intermediate(&directory.0, &authority, -1, 10);
        fs::write(directory.0.join(ROOT_KEY), KeyPair::generate().unwrap().serialize_pem()).unwrap();
        let kept = Authority::open(&directory.0, "Home").unwrap();
        verify(authority.root_der(), &kept.leaf("example.com").unwrap(), "example.com")
            .unwrap_or_else(|e| panic!("{e} | expected: the intermediate that devices accept stays"));
        let problem = kept.problem().unwrap_or_default();
        assert!(
            problem.contains("root-key.pem is not the key of root-cert.pem"),
            "problem: {problem:?} | expected: that the key does not fit"
        );
    }

    /// Makes the intermediate files of `directory` unfit, as a partial restore
    /// would.
    fn break_intermediate(directory: &Path, how: &str) {
        let stranger = directory.join("stranger");
        Authority::open(&stranger, "Home").unwrap();
        let take = |file: &str| fs::copy(stranger.join(file), directory.join(file)).map(drop).unwrap();
        match how {
            "another root" => {
                take(INTERMEDIATE_CERT);
                take(INTERMEDIATE_KEY);
            }
            "another key" => take(INTERMEDIATE_KEY),
            "no key" => fs::remove_file(directory.join(INTERMEDIATE_KEY)).unwrap(),
            "broken key" => fs::write(directory.join(INTERMEDIATE_KEY), "not a key").unwrap(),
            _ => panic!("unknown case: {how:?}"),
        }
    }

    const UNFIT: [&str; 4] = ["another root", "another key", "no key", "broken key"];

    #[test]
    fn an_intermediate_that_does_not_fit_is_replaced_with_the_root_key() {
        for how in UNFIT {
            let directory = TestDirectory::new(&format!("refit-{}", how.replace(' ', "-")));
            let authority = Authority::open(&directory.0, "Home").unwrap();
            break_intermediate(&directory.0, how);
            let reopened = Authority::open(&directory.0, "Home")
                .unwrap_or_else(|e| panic!("{how}: {e} | expected: a new intermediate"));
            verify(authority.root_der(), &reopened.leaf("example.com").unwrap(), "example.com")
                .unwrap_or_else(|e| panic!("{how}: {e} | expected: a new intermediate"));
        }
    }

    #[test]
    fn an_intermediate_that_does_not_fit_names_what_to_put_back() {
        for how in UNFIT {
            let directory = TestDirectory::new(&format!("unfit-{}", how.replace(' ', "-")));
            Authority::open(&directory.0, "Home").unwrap();
            break_intermediate(&directory.0, how);
            fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
            let error = Authority::open(&directory.0, "Home").err();
            assert!(
                error.as_ref().is_some_and(|e| e.contains("Put root-key.pem back")),
                "{how}: {error:?} | expected: an error that names the file to put back"
            );
        }
    }

    #[test]
    fn an_intermediate_that_ends_while_the_root_key_is_offline_is_a_problem() {
        let directory = TestDirectory::new("ending-offline");
        let mut authority = Authority::open(&directory.0, "Home").unwrap();
        fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
        let now = OffsetDateTime::now_utc();
        for (ends, expected) in [
            (now + RENEW_BEFORE + DAY, None),
            (now + RENEW_BEFORE - DAY, Some("ends on")),
            (now - DAY, Some("ended on")),
        ] {
            authority.intermediate_expires = ends;
            let problem = authority.problem();
            let is_expected = match (&problem, expected) {
                (Some(problem), Some(words)) => problem.contains(words) && problem.contains(ROOT_KEY),
                (problem, expected) => problem.is_none() && expected.is_none(),
            };
            assert!(is_expected, "ends {ends}: {problem:?} | expected: {expected:?} and {ROOT_KEY}");
        }
    }

    /// A clock that is right again ends a renewal that only seemed due.
    #[test]
    fn a_failed_renewal_is_a_problem_only_while_it_is_due() {
        let directory = TestDirectory::new("no-longer-due");
        let mut authority = Authority::open(&directory.0, "Home").unwrap();
        authority.renewal_error = Some("the disk is full".into());
        let now = OffsetDateTime::now_utc();
        for (ends, expected) in [(now + RENEW_BEFORE - DAY, true), (now + RENEW_BEFORE + DAY, false)] {
            authority.intermediate_expires = ends;
            let problem = authority.problem();
            assert_eq!(problem.is_some(), expected, "ends {ends}: {problem:?}");
        }
    }

    #[test]
    fn a_leaf_from_the_future_is_made_again() {
        let directory = TestDirectory::new("early-leaf");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        // As a handshake left it while the clock was 20 days ahead.
        let early =
            authority.issue(&["example.com".to_owned()], OffsetDateTime::now_utc() + DAY * 20).unwrap();
        authority.leaves.lock().unwrap().insert("example.com".into(), early);
        verify(authority.root_der(), &authority.leaf("example.com").unwrap(), "example.com")
            .unwrap_or_else(|e| panic!("{e} | expected: a leaf that is valid now"));
    }

    /// An older root certificate, put back beside files that fit each other.
    #[test]
    fn a_wrong_root_certificate_is_named_as_the_wrong_file() {
        let (directory, stranger) = (TestDirectory::new("wrong-root"), TestDirectory::new("wrong-root-from"));
        Authority::open(&directory.0, "Home").unwrap();
        Authority::open(&stranger.0, "Home").unwrap();
        fs::copy(stranger.0.join(ROOT_CERT), directory.0.join(ROOT_CERT)).unwrap();
        for (is_offline, expected) in
            [(false, "Restore the root-cert.pem of this CA"), (true, "restore that as root-cert.pem")]
        {
            if is_offline {
                fs::remove_file(directory.0.join(ROOT_KEY)).unwrap();
            }
            let error = Authority::open(&directory.0, "Home").err().unwrap_or_default();
            assert!(error.contains(expected), "offline: {is_offline}: {error:?} | expected: {expected:?}");
        }
    }

    #[test]
    fn rotation_replaces_everything() {
        let directory = TestDirectory::new("rotate");
        let old = Authority::open(&directory.0, "Home").unwrap();
        let new = Authority::rotate(&directory.0, "Home").unwrap();
        assert_ne!(old.fingerprint(), new.fingerprint());
        assert!(verify(old.root_der(), &new.leaf("example.com").unwrap(), "example.com").is_err());
    }

    #[test]
    fn the_reported_root_changes_only_with_the_authority() {
        let directory = TestDirectory::new("reported");
        let old = Authority::open(&directory.0, "Home").unwrap();
        let reported = old.root_pem();
        let new = Authority::rotate(&directory.0, "Home").unwrap();
        assert_eq!(old.root_pem(), reported, "the old authority reports the new root");
        assert_ne!(new.root_pem(), reported);
    }

    #[test]
    fn a_failed_rotation_keeps_the_authority() {
        let directory = TestDirectory::new("failed");
        let old = Authority::open(&directory.0, "Home").unwrap().fingerprint();
        // A file where the new authority would be written makes that fail.
        fs::write(directory.0.join(DRAFT), "in the way").unwrap();
        assert!(Authority::rotate(&directory.0, "Home").is_err());
        assert_eq!(Authority::open(&directory.0, "Home").unwrap().fingerprint(), old);
    }

    #[test]
    fn an_interrupted_rotation_ends_with_one_whole_authority() {
        let files = [ROOT_KEY, ROOT_CERT, INTERMEDIATE_KEY, INTERMEDIATE_CERT];
        // Interrupted while the new files were being written: the old one stays.
        let directory = TestDirectory::new("draft");
        let old = Authority::open(&directory.0, "Home").unwrap().fingerprint();
        let draft = directory.0.join(DRAFT);
        Authority::open(&draft, "Home").unwrap();
        fs::remove_file(draft.join(INTERMEDIATE_CERT)).unwrap();
        assert_eq!(Authority::open(&directory.0, "Home").unwrap().fingerprint(), old);
        assert!(!draft.exists(), "the draft holds a key that nobody needs");
        // Interrupted after any number of files was replaced: the new one counts.
        for moved in 0..=files.len() {
            let directory = TestDirectory::new(&format!("moved-{moved}"));
            Authority::open(&directory.0, "Home").unwrap();
            let next = directory.0.join(NEXT);
            let new = Authority::open(&next, "Home").unwrap().fingerprint();
            for file in &files[..moved] {
                fs::rename(next.join(file), directory.0.join(file)).unwrap();
            }
            let opened = Authority::open(&directory.0, "Home").unwrap();
            assert_eq!(opened.fingerprint(), new, "{moved} files were replaced");
            verify(opened.root_der(), &opened.leaf("example.com").unwrap(), "example.com")
                .unwrap_or_else(|e| panic!("{moved} files were replaced: {e}"));
            assert!(!next.exists());
        }
    }

    #[test]
    fn leaf_cache_is_bounded() {
        let directory = TestDirectory::new("bounded");
        let authority = Authority::open(&directory.0, "Home").unwrap();
        for n in 0..MAX_LEAVES + 10 {
            authority.leaf(&format!("host{n}.example")).unwrap();
        }
        assert!(authority.leaves.lock().unwrap().len() <= MAX_LEAVES);
    }
}
