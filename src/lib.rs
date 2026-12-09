//! # `aethel-tap` — Trust Anchor Provisioning for Post-Quantum X.509 & PKCS#8 Private PKI
//!
//! Private PKI issuance with the pure ML-DSA and SLH-DSA profiles of RFCs 9881 and 9909,
//! proven interoperable with OpenSSL 4, Go 1.27 `crypto/tls` (`nats-server` / JetStream routes),
//! and `aethel-tls` (`rustls` + `aws-lc-rs`).
//!
//! Transport implementations apply their own hostname, EKU, and path validation policies.

#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pkcs8::PrivateKeyInfo;
use pqc_sig::{fips204::MlDsa65Keypair, fips205::SlhDsaSha2_192sKeypair};
use pqc_sig::{SigAlgorithm, SigPublicKey, Signature};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use x509_cert::certificate::{TbsCertificate, Version};
use x509_cert::der::asn1::{BitString, Ia5String, ObjectIdentifier, OctetString};
use x509_cert::der::pem;
use x509_cert::der::{DateTime, Decode, Encode};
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

/// RFC 9881 OID for `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`).
pub const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// RFC 9909 OID for `id-slh-dsa-sha2-192s` (`2.16.840.1.101.3.4.3.22`).
pub const SLH_DSA_SHA2_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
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
    /// NIST FIPS 204 `ML-DSA-65` (RFC 9881) — used for TLS 1.3 handshake authentication in Go 1.27 & Rustls.
    MlDsa65,
    /// NIST FIPS 205 `SLH-DSA-SHA2-192s` (RFC 9909) — stateless hash-based profile for offline/OpenSSL 4 verification.
    SlhDsaSha2_192s,
}

impl Algorithm {
    /// Returns the IETF LAMPS ASN.1 `ObjectIdentifier` for this algorithm.
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa65 => ML_DSA_65,
            Self::SlhDsaSha2_192s => SLH_DSA_SHA2_192S,
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Result<Self, Error> {
        match oid {
            ML_DSA_65 => Ok(Self::MlDsa65),
            SLH_DSA_SHA2_192S => Ok(Self::SlhDsaSha2_192s),
            _ => Err(Error::Key),
        }
    }
}

/// Post-quantum signing keypair supporting RFC 9881 / RFC 9909 PKCS#8 PEM serialization.
pub struct Key(KeyPair);

enum KeyPair {
    Ml(Box<MlDsa65Keypair>),
    Slh(Box<SlhDsaSha2_192sKeypair>),
}

impl Key {
    /// Generates a new post-quantum keypair using `OsRng`.
    pub fn generate(algorithm: Algorithm) -> Result<Self, Error> {
        Ok(Self(match algorithm {
            Algorithm::MlDsa65 => KeyPair::Ml(Box::new(
                MlDsa65Keypair::generate(&mut OsRng).map_err(|_| Error::Key)?,
            )),
            Algorithm::SlhDsaSha2_192s => KeyPair::Slh(Box::new(
                SlhDsaSha2_192sKeypair::generate(&mut OsRng).map_err(|_| Error::Key)?,
            )),
        }))
    }

    /// Encodes the verifying key as an RFC 9881 / RFC 9909 `SubjectPublicKeyInfo` (`parameters: None`).
    pub fn public_key(&self) -> Result<SubjectPublicKeyInfoOwned, Error> {
        let (algorithm, public) = match &self.0 {
            KeyPair::Ml(key) => (Algorithm::MlDsa65, key.public_key()),
            KeyPair::Slh(key) => (Algorithm::SlhDsaSha2_192s, key.public_key()),
        };
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: algorithm.oid(),
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&public.bytes)?,
        })
    }

    /// PKCS#8 with the RFC 9881 implicit seed choice or the RFC 9909 raw private key.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, Error> {
        let (oid, raw) = match &self.0 {
            KeyPair::Ml(key) => {
                let seed = key.secret_key();
                (
                    ML_DSA_65,
                    Zeroizing::new([&[0x80, 32][..], seed.bytes.as_slice()].concat()),
                )
            }
            KeyPair::Slh(key) => (
                SLH_DSA_SHA2_192S,
                Zeroizing::new(key.secret_key().bytes.clone()),
            ),
        };
        let private = PrivateKeyInfo::new(
            pkcs8::AlgorithmIdentifierRef {
                oid,
                parameters: None,
            },
            &raw,
        );
        let der = Zeroizing::new(private.to_der()?);
        Ok(Zeroizing::new(
            pem::encode_string("PRIVATE KEY", LineEnding::LF, &der)
                .map_err(x509_cert::der::Error::from)?,
        ))
    }

    /// Parses an RFC 9881 (`ML-DSA-65` seed) or RFC 9909 (`SLH-DSA-SHA2-192s`) PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(pem_text: &[u8]) -> Result<Self, Error> {
        let (label, der) = pem::decode_vec(pem_text).map_err(|_| Error::Key)?;
        let der = Zeroizing::new(der);
        if label != "PRIVATE KEY" {
            return Err(Error::Key);
        }
        let key = PrivateKeyInfo::from_der(&der).map_err(|_| Error::Key)?;
        if key.algorithm.parameters.is_some() || key.public_key.is_some() {
            return Err(Error::Key);
        }
        Ok(Self(
            match (Algorithm::from_oid(key.algorithm.oid)?, key.private_key) {
                (Algorithm::MlDsa65, [0x80, 32, seed @ ..]) if seed.len() == 32 => KeyPair::Ml(
                    Box::new(MlDsa65Keypair::from_secret_key_bytes(seed).map_err(|_| Error::Key)?),
                ),
                (Algorithm::SlhDsaSha2_192s, bytes) if bytes.len() == 96 => KeyPair::Slh(Box::new(
                    SlhDsaSha2_192sKeypair::from_secret_key_bytes(bytes).map_err(|_| Error::Key)?,
                )),
                _ => return Err(Error::Key),
            },
        ))
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        match &self.0 {
            KeyPair::Ml(key) => key.sign_ctx(&mut OsRng, b"", message),
            KeyPair::Slh(key) => key.sign_ctx(&mut OsRng, b"", message),
        }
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
    let public_size = match subject_algorithm {
        Algorithm::MlDsa65 => SigAlgorithm::MlDsa65.public_key_size(),
        Algorithm::SlhDsaSha2_192s => SigAlgorithm::SlhDsaSha2_192s.public_key_size(),
    };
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
    Ok(OctetString::new(&Sha256::digest(bytes)[..20])?)
}

/// Checks the certificate's signature against the supplied issuer. This primitive does not
/// validate trust, names, extension policy, or validity dates.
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
    let alg = Algorithm::from_oid(spki.algorithm.oid)?;
    let public = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Error::Key)?
        .to_vec();
    let signature = cert.signature.as_bytes().ok_or(Error::Signature)?.to_vec();
    let message = cert.tbs_certificate.to_der()?;
    match alg {
        Algorithm::MlDsa65 => MlDsa65Keypair::verify_ctx(
            &SigPublicKey::new(SigAlgorithm::MlDsa65, public),
            b"",
            &message,
            &Signature::new(SigAlgorithm::MlDsa65, signature),
        ),
        Algorithm::SlhDsaSha2_192s => SlhDsaSha2_192sKeypair::verify_ctx(
            &SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192s, public),
            b"",
            &message,
            &Signature::new(SigAlgorithm::SlhDsaSha2_192s, signature),
        ),
    }
    .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_profiles_round_trip_and_verify() {
        let now = SystemTime::now();
        let window = validity(now, Duration::from_secs(3600)).unwrap();
        for algorithm in [Algorithm::MlDsa65, Algorithm::SlhDsaSha2_192s] {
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
            let decoded = Certificate::from_pem(leaf.to_pem(LineEnding::LF).unwrap()).unwrap();
            assert_eq!(decoded.signature_algorithm.oid, algorithm.oid());
            assert!(decoded.signature_algorithm.parameters.is_none());
            assert!(decoded
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters
                .is_none());
            let pkcs8 = leaf_key.to_pkcs8_pem().unwrap();
            let restored = Key::from_pkcs8_pem(pkcs8.as_bytes()).unwrap();
            assert_eq!(
                restored.public_key().unwrap(),
                decoded.tbs_certificate.subject_public_key_info
            );
            verify_signature(&ca, &ca).unwrap();
            verify_signature(&decoded, &ca).unwrap();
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
