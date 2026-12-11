# Changelog

All notable changes to `aethel-tap` are documented in this file in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## [0.2.0] - Unreleased

- Moved to pqc-certs 0.2.0 and pqc-sig 0.6.0.

## [0.1.0] - 2026-12-09

### Added
- **Standalone Post-Quantum Private PKI Provisioning (`aethel-tap`)**: Extracted and published as a standalone crate from the Aethel protocol stack.
- **RFC 9881 (`ML-DSA-65`) & RFC 9909 (`SLH-DSA-SHA2-192s`) `Key` & PKCS#8 Codec**: Key generation, `SubjectPublicKeyInfo` (`parameters: None`), and `Zeroizing` PKCS#8 PEM import/export interoperable with OpenSSL 4, Go 1.27 `crypto/tls`, and `aethel-tls`.
- **X.509v3 Root & Leaf Issuance (`self_signed_ca`, `issue_leaf`, `validity`)**: Direct-issuance CA roots (`pathlen:0`), `Usage::{Server, Client, Route}` EKU profiles, binary IPv4/IPv6 + DNS SAN validation, and RFC 5280 `UTCTime` / `GeneralizedTime` selection.
- **Route Pre-Flight Verification (`verify_route`, `verify_signature`)**: Validates `ML-DSA-65` broker route certificates, CA chains, validity windows, SAN presence, and dual `serverAuth` + `clientAuth` EKUs.
