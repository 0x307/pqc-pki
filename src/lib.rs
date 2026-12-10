//! # `aethel-tap` — Trust Anchor Provisioning for Post-Quantum X.509 & PKCS#8 Private PKI
//!
//! Ergonomic `x509_cert::Certificate` / `SystemTime` private PKI provisioning layer built on top
//! of [`pqc_certs::x509`] (delegating RFC 9881 `ML-DSA-65` and RFC 9909 `SLH-DSA-SHA2-192s`
//! PKCS#8 private-key serialization/parsing, OID definitions, and cryptographic signature
//! verification directly to `pqc-certs`), proven interoperable with OpenSSL 4, Go 1.27
//! `crypto/tls` (`nats-server` / JetStream routes), and `aethel-tls` (`rustls` + `aws-lc-rs`).
//!
//! Transport implementations apply their own hostname, EKU, and path validation policies.

#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqc_certs::{verify_signature_ctx, PqcSigner, PurePqcPolicy};
use pqc_sig::{SigAlgorithm, SigPublicKey, Signature};
use rand::{rngs::OsRng, RngCore};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::der::asn1::{BitString, Ia5String, ObjectIdentifier, OctetString};
use x509_cert::der::{DateTime, Encode};
use x509_cert::ext::pkix::{
    name::GeneralName, AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
    KeyUsages, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::AsExtension;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

pub use x509_cert::der::{pem::LineEnding, Error as DerError};
pub use x509_cert::der::{DecodePem, EncodePem};
pub use x509_cert::{name::Name, Certificate};

/// RFC 9881 OID for `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`, matching [`pqc_certs::x509::OID_ML_DSA_65`]).
pub const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// RFC 9909 OID for `id-slh-dsa-sha2-192s` (`2.16.840.1.101.3.4.3.22`, matching [`pqc_certs::x509::OID_SLH_DSA_SHA2_192S`]).
pub const SLH_DSA_SHA2_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
/// RFC 9909 OID for pure-Keccak `id-slh-dsa-shake-192s` (`2.16.840.1.101.3.4.3.28`, matching [`pqc_certs::x509::OID_SLH_DSA_SHAKE_192S`]).
pub const SLH_DSA_SHAKE_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.28");
const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// Errors produced during X.509v3 / PKCS#8 post-quantum PKI issuance and verification.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate encoding: {0}")]
    Der(#[from] x509_cert::der::Error),
    #[error("invalid or unsupported post-quantum key")]
    Key,
    #[error("certificate signature failed")]
    Signature,
    #[error("invalid certificate validity range")]
    Validity,
    #[error("certificate does not identify a direct signing CA")]
    Issuer,
    #[error("invalid certificate subject or subject alternative name")]
    Name,
}

/// Supported post-quantum X.509 / PKCS#8 signature profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// NIST FIPS 204 `ML-DSA-65` (RFC 9881, pure FIPS 202 `SHAKE-256` internally) — used for TLS 1.3 handshake authentication in Go 1.27 & Rustls.
    MlDsa65,
    /// NIST FIPS 205 `SLH-DSA-SHAKE-192s` (RFC 9909, pure FIPS 202 `SHAKE-256` internally) — quantum-native stateless hash-based profile.
    SlhDsaShake192s,
    /// NIST FIPS 205 `SLH-DSA-SHA2-192s` (RFC 9909, SHA-2 hybrid bridge) — stateless hash-based profile for SHA-2 PKI interoperability.
    SlhDsaSha2_192s,
}

impl Algorithm {
    /// Returns `true` when the signature scheme uses exclusively FIPS 202 (`SHAKE-256`) internals (`MlDsa65`, `SlhDsaShake192s`).
    pub const fn is_pure_pqc(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::SlhDsaShake192s)
    }

    /// Returns the IETF LAMPS ASN.1 `ObjectIdentifier` for this algorithm.
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa65 => ML_DSA_65,
            Self::SlhDsaShake192s => SLH_DSA_SHAKE_192S,
            Self::SlhDsaSha2_192s => SLH_DSA_SHA2_192S,
        }
    }

    const fn sig_algorithm(self) -> SigAlgorithm {
        match self {
            Self::MlDsa65 => SigAlgorithm::MlDsa65,
            Self::SlhDsaShake192s => SigAlgorithm::SlhDsaShake192s,
            Self::SlhDsaSha2_192s => SigAlgorithm::SlhDsaSha2_192s,
        }
    }

    fn from_sig_algorithm(alg: SigAlgorithm) -> Result<Self, Error> {
        match alg {
            SigAlgorithm::MlDsa65 => Ok(Self::MlDsa65),
            SigAlgorithm::SlhDsaShake192s => Ok(Self::SlhDsaShake192s),
            SigAlgorithm::SlhDsaSha2_192s => Ok(Self::SlhDsaSha2_192s),
            _ => Err(Error::Key),
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Result<Self, Error> {
        match oid {
            ML_DSA_65 => Ok(Self::MlDsa65),
            SLH_DSA_SHAKE_192S => Ok(Self::SlhDsaShake192s),
            SLH_DSA_SHA2_192S => Ok(Self::SlhDsaSha2_192s),
            _ => Err(Error::Key),
        }
    }
}

/// Post-quantum signing keypair delegating RFC 9881 / RFC 9909 PKCS#8 serialization and signing
/// directly to [`pqc_certs::PqcSigner`].
pub struct Key(PqcSigner);

impl Key {
    /// Generates a new post-quantum keypair using `OsRng`.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Error> {
        PqcSigner::generate(algorithm.sig_algorithm(), &mut OsRng)
            .map(Self)
            .map_err(|_| Error::Key)
    }

    /// Encodes the verifying key as an RFC 9881 / RFC 9909 `SubjectPublicKeyInfo` (`parameters: None`).
    pub fn public_key(&self) -> Result<SubjectPublicKeyInfoOwned, Error> {
        let public = self.0.public_key();
        let algorithm = Algorithm::from_sig_algorithm(public.algorithm)?;
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: algorithm.oid(),
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&public.bytes)?,
        })
    }

    /// PKCS#8 PEM with the RFC 9881 `[0] IMPLICIT` 32-byte seed or RFC 9909 raw private key,
    /// delegated directly to [`pqc_certs::PqcSigner::to_pkcs8_pem`].
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, Error> {
        self.0.to_pkcs8_pem().map_err(|_| Error::Key)
    }

    /// Parses an RFC 9881 (`ML-DSA-65` seed) or RFC 9909 (`SLH-DSA-SHA2-192s`) PKCS#8 PEM private key,
    /// delegated directly to [`pqc_certs::PqcSigner::from_pkcs8_pem`].
    pub fn from_pkcs8_pem(pem_text: &[u8]) -> Result<Self, Error> {
        let pem_str = std::str::from_utf8(pem_text).map_err(|_| Error::Key)?;
        let signer = PqcSigner::from_pkcs8_pem(pem_str).map_err(|_| Error::Key)?;
        Algorithm::from_sig_algorithm(signer.public_key().algorithm)?;
        Ok(Self(signer))
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        self.0
            .sign_ctx(&mut OsRng, b"", message)
            .map_err(|_| Error::Signature)
    }
}

/// TLS Extended Key Usage (EKU) role for issued leaf certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    /// `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`).
    Server,
    /// `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`).
    Client,
    /// Bidirectional broker route (`serverAuth` + `clientAuth`).
    Route,
}

/// Validate a direct ML-DSA-65 route identity and both TLS EKUs before rendering broker config.
pub fn verify_route(
    cert: &Certificate,
    ca: &Certificate,
    key: &Key,
    now: SystemTime,
) -> Result<(), Error> {
    require_ca(ca)?;
    verify_signature(ca, ca)?;
    verify_signature(cert, ca)?;
    let leaf = &cert.tbs_certificate;
    if ca.signature_algorithm.oid != ML_DSA_65
        || leaf.subject_public_key_info.algorithm.oid != ML_DSA_65
        || leaf.subject_public_key_info != key.public_key()?
    {
        return Err(Error::Key);
    }
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Validity)?;
    for period in [leaf.validity, ca.tbs_certificate.validity] {
        if now < period.not_before.to_unix_duration() || now >= period.not_after.to_unix_duration()
        {
            return Err(Error::Validity);
        }
    }
    if !leaf
        .get::<BasicConstraints>()?
        .is_some_and(|(_, bc)| !bc.ca)
        || !leaf
            .get::<KeyUsage>()?
            .is_some_and(|(_, usage)| usage.0.contains(KeyUsages::DigitalSignature))
        || !leaf
            .get::<ExtendedKeyUsage>()?
            .is_some_and(|(_, eku)| eku.0.contains(&SERVER_AUTH) && eku.0.contains(&CLIENT_AUTH))
        || !leaf
            .get::<SubjectAltName>()?
            .is_some_and(|(_, san)| !san.0.is_empty())
    {
        return Err(Error::Name);
    }
    Ok(())
}

/// Builds an RFC 5280 `Validity` window (`UTCTime` before 2050, `GeneralizedTime` from 2050 onward).
pub fn validity(not_before: SystemTime, lifetime: Duration) -> Result<Validity, Error> {
    let time = |timestamp: SystemTime| -> Result<Time, Error> {
        let date = DateTime::from_unix_duration(
            timestamp
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Validity)?,
        )?;
        if date.year() < 2050 {
            Ok(Time::UtcTime(date.try_into()?))
        } else {
            Ok(Time::GeneralTime(date.into()))
        }
    };
    if lifetime.as_secs() == 0 {
        return Err(Error::Validity);
    }
    Ok(Validity {
        not_before: time(not_before)?,
        not_after: time(not_before.checked_add(lifetime).ok_or(Error::Validity)?)?,
    })
}

/// Creates a self-signed root for direct leaf issuance.
pub fn self_signed_ca(key: &Key, subject: Name, validity: Validity) -> Result<Certificate, Error> {
    let public = key.public_key()?;
    let extensions = vec![
        BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign).to_extension(&subject, &[])?,
        SubjectKeyIdentifier(identifier(&public)?).to_extension(&subject, &[])?,
    ];
    issue(key, subject.clone(), subject, public, validity, extensions)
}

/// Issues a leaf from an authenticated subject public key. A server or route requires a SAN.
pub fn issue_leaf(
    ca: &Certificate,
    ca_key: &Key,
    public: SubjectPublicKeyInfoOwned,
    subject: Name,
    usage: Usage,
    names: &[&str],
    validity: Validity,
) -> Result<Certificate, Error> {
    let issuer = &ca.tbs_certificate;
    require_ca(ca)?;
    verify_signature(ca, ca)?;
    if ca_key.public_key()? != issuer.subject_public_key_info {
        return Err(Error::Issuer);
    }
    if validity.not_before.to_unix_duration() < issuer.validity.not_before.to_unix_duration()
        || validity.not_after.to_unix_duration() > issuer.validity.not_after.to_unix_duration()
    {
        return Err(Error::Validity);
    }
    if names.is_empty() && !matches!(usage, Usage::Client) {
        return Err(Error::Name);
    }
    let sans = names
        .iter()
        .map(|name| {
            if let Ok(address) = name.parse::<std::net::IpAddr>() {
                let bytes = match address {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                return Ok(GeneralName::IpAddress(OctetString::new(bytes)?));
            }
            if name.len() > 253
                || !name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(Error::Name);
            }
            Ok(GeneralName::DnsName(Ia5String::new(*name)?))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let eku = match usage {
        Usage::Server => vec![SERVER_AUTH],
        Usage::Client => vec![CLIENT_AUTH],
        Usage::Route => vec![SERVER_AUTH, CLIENT_AUTH],
    };
    let subject_algorithm = Algorithm::from_oid(public.algorithm.oid)?;
    let public_size = subject_algorithm.sig_algorithm().public_key_size();
    if public.algorithm.parameters.is_some()
        || public
            .subject_public_key
            .as_bytes()
            .is_none_or(|bytes| bytes.len() != public_size)
    {
        return Err(Error::Key);
    }
    let issuer_id = issuer
        .get::<SubjectKeyIdentifier>()?
        .map(|(_, ski)| ski.0)
        .unwrap_or(identifier(&issuer.subject_public_key_info)?);
    let mut extensions = vec![
        BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(&subject, &[])?,
        ExtendedKeyUsage(eku).to_extension(&subject, &[])?,
        SubjectKeyIdentifier(identifier(&public)?).to_extension(&subject, &[])?,
        AuthorityKeyIdentifier {
            key_identifier: Some(issuer_id),
            ..Default::default()
        }
        .to_extension(&subject, &[])?,
    ];
    if !sans.is_empty() {
        extensions.push(SubjectAltName(sans).to_extension(&subject, &[])?);
    }
    issue(
        ca_key,
        issuer.subject.clone(),
        subject,
        public,
        validity,
        extensions,
    )
}

fn require_ca(ca: &Certificate) -> Result<(), Error> {
    let tbs = &ca.tbs_certificate;
    if !tbs
        .get::<BasicConstraints>()?
        .is_some_and(|(critical, bc)| critical && bc.ca)
        || !tbs
            .get::<KeyUsage>()?
            .is_some_and(|(_, usage)| usage.0.contains(KeyUsages::KeyCertSign))
    {
        return Err(Error::Issuer);
    }
    Ok(())
}

fn issue(
    key: &Key,
    issuer: Name,
    subject: Name,
    public: SubjectPublicKeyInfoOwned,
    validity: Validity,
    extensions: x509_cert::ext::Extensions,
) -> Result<Certificate, Error> {
    if validity.not_after.to_unix_duration() <= validity.not_before.to_unix_duration() {
        return Err(Error::Validity);
    }
    if subject.0.is_empty() || issuer.0.is_empty() {
        return Err(Error::Name);
    }
    let mut serial = [0u8; 20];
    OsRng.try_fill_bytes(&mut serial).map_err(|_| Error::Key)?;
    serial[0] = (serial[0] & 0x3f) | 0x40;
    let algorithm = key.public_key()?.algorithm;
    let tbs_certificate = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial)?,
        signature: algorithm.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: public,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let signature = key.sign(&tbs_certificate.to_der()?)?;
    Ok(Certificate {
        tbs_certificate,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&signature.bytes)?,
    })
}

fn identifier(key: &SubjectPublicKeyInfoOwned) -> Result<OctetString, Error> {
    let bytes = key.subject_public_key.as_bytes().ok_or(Error::Key)?;
    let mut hasher = Shake256::default();
    hasher.update(bytes);
    let mut ski = [0u8; 20];
    hasher.finalize_xof().read(&mut ski);
    Ok(OctetString::new(ski)?)
}

/// Checks the certificate's signature against the supplied issuer using [`pqc_certs::verify_signature_ctx`].
/// This primitive does not validate trust, names, extension policy, or validity dates.
pub fn verify_signature(cert: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    if cert.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(Error::Issuer);
    }
    if cert.signature_algorithm != cert.tbs_certificate.signature
        || cert.signature_algorithm != spki.algorithm
        || spki.algorithm.parameters.is_some()
    {
        return Err(Error::Signature);
    }
    let alg = Algorithm::from_oid(spki.algorithm.oid)?.sig_algorithm();
    let public = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Error::Key)?
        .to_vec();
    let signature = cert.signature.as_bytes().ok_or(Error::Signature)?.to_vec();
    let message = cert.tbs_certificate.to_der()?;
    verify_signature_ctx(
        &SigPublicKey::new(alg, public),
        b"",
        &message,
        &Signature::new(alg, signature),
        &PurePqcPolicy::level3_default(),
    )
    .map_err(|_| Error::Signature)
}

/// Verifies a leaf certificate against a bundle of trusted root CAs using **complete verified
/// `SubjectPublicKeyInfo` keys** for the trust decision, reserving AKI/SKI strictly as a
/// non-authoritative candidate ordering hint, and enforcing exact EKU (`expected_usage`),
/// validity window, and SAN hostname/IP matching (`expected_san`).
pub fn verify_leaf_strict(
    leaf: &Certificate,
    trusted_roots: &[Certificate],
    expected_usage: Usage,
    expected_san: Option<&str>,
    now: SystemTime,
) -> Result<(), Error> {
    if trusted_roots.is_empty() {
        return Err(Error::Issuer);
    }
    let leaf_tbs = &leaf.tbs_certificate;
    if !leaf_tbs
        .get::<BasicConstraints>()?
        .is_some_and(|(_, bc)| !bc.ca)
        || !leaf_tbs
            .get::<KeyUsage>()?
            .is_some_and(|(_, ku)| ku.0.contains(KeyUsages::DigitalSignature))
    {
        return Err(Error::Name);
    }

    let (_, eku) = leaf_tbs.get::<ExtendedKeyUsage>()?.ok_or(Error::Name)?;
    let usage_ok = match expected_usage {
        Usage::Server => eku.0.as_slice() == [SERVER_AUTH],
        Usage::Client => eku.0.as_slice() == [CLIENT_AUTH],
        Usage::Route => {
            eku.0.len() == 2 && eku.0.contains(&SERVER_AUTH) && eku.0.contains(&CLIENT_AUTH)
        }
    };
    if !usage_ok {
        return Err(Error::Name);
    }

    if let Some(target_name) = expected_san {
        let (_, san) = leaf_tbs.get::<SubjectAltName>()?.ok_or(Error::Name)?;
        let matched = if let Ok(ip) = target_name.parse::<std::net::IpAddr>() {
            let target_octets = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            san.0.iter().any(|gn| {
                matches!(gn, GeneralName::IpAddress(oct) if oct.as_bytes() == target_octets.as_slice())
            })
        } else {
            san.0.iter().any(|gn| {
                matches!(gn, GeneralName::DnsName(dns) if dns.as_str().eq_ignore_ascii_case(target_name))
            })
        };
        if !matched {
            return Err(Error::Name);
        }
    }

    let now_dur = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Validity)?;
    if now_dur < leaf_tbs.validity.not_before.to_unix_duration()
        || now_dur >= leaf_tbs.validity.not_after.to_unix_duration()
    {
        return Err(Error::Validity);
    }

    // AKI/SKI is used strictly as an ordering hint; trust requires full verified CA SPKI + signature!
    let aki_hint = leaf_tbs
        .get::<AuthorityKeyIdentifier>()?
        .and_then(|(_, aki)| aki.key_identifier);

    let mut ordered_candidates: Vec<&Certificate> = Vec::with_capacity(trusted_roots.len());
    let mut non_matching_ski: Vec<&Certificate> = Vec::new();
    for root in trusted_roots {
        let ski_matches = match (
            &aki_hint,
            root.tbs_certificate.get::<SubjectKeyIdentifier>()?,
        ) {
            (Some(aki_id), Some((_, ski))) => aki_id == &ski.0,
            _ => false,
        };
        if ski_matches {
            ordered_candidates.push(root);
        } else {
            non_matching_ski.push(root);
        }
    }
    ordered_candidates.extend(non_matching_ski);

    for candidate_ca in ordered_candidates {
        if require_ca(candidate_ca).is_err() {
            continue;
        }
        let ca_val = candidate_ca.tbs_certificate.validity;
        if now_dur < ca_val.not_before.to_unix_duration()
            || now_dur >= ca_val.not_after.to_unix_duration()
        {
            continue;
        }
        // Verify full CA self-signature and full SPKI cryptographic signature on leaf
        if verify_signature(candidate_ca, candidate_ca).is_ok()
            && verify_signature(leaf, candidate_ca).is_ok()
        {
            return Ok(());
        }
    }
    Err(Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_certs::x509::X509PqcCert;

    #[test]
    fn standard_profiles_round_trip_and_cross_verify_with_pqc_certs() {
        assert_eq!(
            ML_DSA_65.as_bytes(),
            pqc_certs::x509::OID_ML_DSA_65.as_bytes()
        );
        assert_eq!(
            SLH_DSA_SHA2_192S.as_bytes(),
            pqc_certs::x509::OID_SLH_DSA_SHA2_192S.as_bytes()
        );
        assert_eq!(
            SLH_DSA_SHAKE_192S.as_bytes(),
            pqc_certs::x509::OID_SLH_DSA_SHAKE_192S.as_bytes()
        );
        assert!(Algorithm::MlDsa65.is_pure_pqc());
        assert!(Algorithm::SlhDsaShake192s.is_pure_pqc());
        assert!(!Algorithm::SlhDsaSha2_192s.is_pure_pqc());
        assert_eq!(
            SERVER_AUTH.as_bytes(),
            pqc_certs::x509::OID_KP_SERVER_AUTH.as_bytes()
        );
        assert_eq!(
            CLIENT_AUTH.as_bytes(),
            pqc_certs::x509::OID_KP_CLIENT_AUTH.as_bytes()
        );
        let now = SystemTime::now();
        let now_unix = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let window = validity(now, Duration::from_secs(3600)).unwrap();
        let policy = PurePqcPolicy::level3_default();

        for algorithm in [
            Algorithm::MlDsa65,
            Algorithm::SlhDsaShake192s,
            Algorithm::SlhDsaSha2_192s,
        ] {
            let ca_key = Key::generate(algorithm).unwrap();
            let ca = self_signed_ca(&ca_key, "CN=root".parse().unwrap(), window).unwrap();
            let leaf_key = Key::generate(algorithm).unwrap();
            let leaf = issue_leaf(
                &ca,
                &ca_key,
                leaf_key.public_key().unwrap(),
                "CN=node".parse().unwrap(),
                Usage::Route,
                &["localhost", "::1"],
                window,
            )
            .unwrap();
            let ca_pem = ca.to_pem(LineEnding::LF).unwrap();
            let leaf_pem = leaf.to_pem(LineEnding::LF).unwrap();
            let decoded = Certificate::from_pem(&leaf_pem).unwrap();
            assert_eq!(decoded.signature_algorithm.oid, algorithm.oid());
            assert!(decoded.signature_algorithm.parameters.is_none());
            assert!(decoded
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters
                .is_none());

            // Verify lossless PKCS#8 PEM roundtrip through `pqc_certs::x509`
            let pkcs8 = leaf_key.to_pkcs8_pem().unwrap();
            let restored = Key::from_pkcs8_pem(pkcs8.as_bytes()).unwrap();
            assert_eq!(
                restored.public_key().unwrap(),
                decoded.tbs_certificate.subject_public_key_info
            );

            // Verify `pqc_certs::x509::X509PqcCert` parses and verifies the `aethel-tap` chain!
            let pqc_ca = X509PqcCert::from_pem(&ca_pem).unwrap();
            let pqc_leaf = X509PqcCert::from_pem(&leaf_pem).unwrap();
            X509PqcCert::verify_chain(&pqc_leaf, &[], &pqc_ca, now_unix + 1, &policy).unwrap();

            verify_signature(&ca, &ca).unwrap();
            verify_signature(&decoded, &ca).unwrap();
            verify_leaf_strict(
                &decoded,
                std::slice::from_ref(&ca),
                Usage::Route,
                Some("localhost"),
                now,
            )
            .unwrap();
            assert!(verify_leaf_strict(
                &decoded,
                std::slice::from_ref(&ca),
                Usage::Server,
                Some("localhost"),
                now
            )
            .is_err());
            assert!(verify_leaf_strict(
                &decoded,
                std::slice::from_ref(&ca),
                Usage::Route,
                Some("wrong.host"),
                now
            )
            .is_err());
            if algorithm == Algorithm::MlDsa65 {
                verify_route(&decoded, &ca, &leaf_key, now).unwrap();
            }
            let mut tampered = decoded;
            tampered.tbs_certificate.subject = "CN=tampered".parse().unwrap();
            assert!(verify_signature(&tampered, &ca).is_err());
            assert!(issue_leaf(
                &ca,
                &leaf_key,
                leaf_key.public_key().unwrap(),
                "CN=wrong-key".parse().unwrap(),
                Usage::Client,
                &[],
                window
            )
            .is_err());
        }
    }
}
