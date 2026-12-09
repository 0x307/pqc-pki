# `aethel-tap`

**Trust Anchor Provisioning (`aethel-tap`) — Standard Post-Quantum X.509v3 & PKCS#8 Private PKI Issuance (RFC 9881 `ML-DSA-65` & RFC 9909 `SLH-DSA-SHA2-192s`) for OpenSSL 4, Go 1.27, and Rustls.**

Part of the **[0x307](https://0x307.com/crates)** post-quantum trust & transport Trifecta (`#![forbid(unsafe_code)]`, `std`, zero C-FFI in issuance).

---

## Overview

`aethel-tap` issues and validates standard **IETF LAMPS X.509v3 certificates** and **PKCS#8 private keys** for private post-quantum PKI deployments that must interoperate directly with stock TLS 1.3 brokers and toolchains:

- **RFC 9881 (`id-ml-dsa-65`, `2.16.840.1.101.3.4.3.18`)**:
  - Encodes `SubjectPublicKeyInfo` and `AlgorithmIdentifier` with `parameters` strictly `ABSENT` (never `NULL`).
  - Serializes PKCS#8 private keys using the **RFC 9881 §6 `[0] IMPLICIT` 32-byte seed choice** (`0x80 0x20 || seed`), verified interoperable with **OpenSSL 4**, **Go 1.27 `crypto/tls`** (stock `nats-server` / JetStream cluster routes), and **`aethel-tls`** (`rustls` + `aws-lc-rs`).
- **RFC 9909 (`id-slh-dsa-sha2-192s`, `2.16.840.1.101.3.4.3.22`)**:
  - Stateless hash-based root/offline PKI profile with raw 96-byte PKCS#8 private key encoding, independently verified against **OpenSSL 4**.
- **RFC 5280 Strict Profile Enforcement**:
  - Automatic `UTCTime` (`< 2050`) vs. `GeneralizedTime` (`>= 2050`) `Validity` encoding.
  - Critical `BasicConstraints` (`CA:TRUE, pathlen:0` for direct leaf roots; `CA:FALSE` for leaves) and `KeyUsage`.
  - Explicit `ExtendedKeyUsage` profiles (`Usage::Server`, `Usage::Client`, and bidirectional broker `Usage::Route` requiring both `id-kp-serverAuth` and `id-kp-clientAuth`).
  - Strict DNS label validation and binary IPv4/IPv6 `OCTET STRING` `SubjectAltName` (`iPAddress [7]`) encoding.
  - Pre-flight `verify_route()` check before rendering or hot-reloading NATS / JetStream broker configurations.

---

## Quick Start

```rust
use std::time::{Duration, SystemTime};
use aethel_tap::{
    issue_leaf, self_signed_ca, validity, verify_route, Algorithm, EncodePem, Key, LineEnding,
    Usage,
};

let now = SystemTime::now();
let window = validity(now, Duration::from_secs(86_400)).unwrap();

// 1. Provision an ML-DSA-65 private Root CA
let ca_key = Key::generate(Algorithm::MlDsa65).unwrap();
let ca_cert = self_signed_ca(&ca_key, "CN=aethel-route-ca".parse().unwrap(), window).unwrap();

// 2. Issue a bidirectional NATS / JetStream route leaf certificate (serverAuth + clientAuth)
let route_key = Key::generate(Algorithm::MlDsa65).unwrap();
let route_cert = issue_leaf(
    &ca_cert,
    &ca_key,
    route_key.public_key().unwrap(),
    "CN=nats-broker-a".parse().unwrap(),
    Usage::Route,
    &["broker-a.internal", "127.0.0.1", "::1"],
    window,
)
.unwrap();

// 3. Pre-flight validate the route chain, key match, SANs, and dual EKUs
verify_route(&route_cert, &ca_cert, &route_key, now).unwrap();

// 4. Export standard PEM artifacts for Go 1.27 NATS, OpenSSL 4, or aethel-tls
let cert_pem = route_cert.to_pem(LineEnding::LF).unwrap();
let key_pem = route_key.to_pkcs8_pem().unwrap(); // Zeroizing<String>
```

---

## The 0x307 Post-Quantum Trust & Transport Trifecta

Each repository in the `0x307` transport & PKI suite serves a distinct architectural boundary:

| Crate | Environment & Crypto Posture | Primary Role |
|---|---|---|
| **`aethel-tap`** (this crate) | `std`, Pure-Rust (`pqc-sig` + `x509-cert` + `pkcs8`) | **Standard X.509v3 & PKCS#8 Trust Anchor Provisioning** (RFC 9881 `ML-DSA-65` & RFC 9909 `SLH-DSA-SHA2-192s`) for OpenSSL 4, Go 1.27 `nats-server`, and `aethel-tls`. |
| [`aethel-tls`](https://github.com/0x307/aethel-tls) | `std`, `tokio` + `rustls` + `aws-lc-rs` | **Hybrid TLS 1.3 Runtime & Hot-Reloading mTLS Engine** (`X25519MLKEM768` key exchange + `ML-DSA-65` mutual TLS, Windows DACL / Unix `0600` key-permission guards, atomic reload, fail-closed policy). |
| [`pqc-certs`](https://github.com/0x307/pqc-certs) | `#![no_std]` + `alloc`, WASM-native (`wasm32-wasip2`), **100% Zero-Classical** | **Pure-PQC Native Certificates, Dual-Signed `ValidatorRoster`s, Fail-Closed Revocation, `no_std` X.509/PKCS#8 Bridge, and PQ-TAP v1** (ephemeral + static-cert `ML-KEM` KEMTLS + mutual `pqc-sig` PoP without `X25519` or TLS 1.3). |

**Audit status:** `aethel-tap` has not yet undergone an independent third-party security audit and holds no NIST CMVP / FIPS 140-3 certificate. See [`SECURITY.md`](./SECURITY.md) and [`STABILITY.md`](./STABILITY.md).

## License

MIT OR Apache-2.0 — see [`LICENSE-MIT`](./LICENSE-MIT) and [`LICENSE-APACHE`](./LICENSE-APACHE).
