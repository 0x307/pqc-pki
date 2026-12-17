# `pqc-pki`

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

**Trust Anchor Provisioning (`pqc-pki`) — Standard Post-Quantum X.509v3 & PKCS#8 Private PKI Issuance (RFC 9881 `ML-DSA-65` & RFC 9909 `SLH-DSA-SHA2-192s`) for OpenSSL 4, Go 1.27, and Rustls.**

Part of the **[0x307](https://0x307.com/crates)** post-quantum trust & transport Trifecta (`#![forbid(unsafe_code)]`, `std`, zero C-FFI in issuance).

---

## Overview

`pqc-pki` issues and validates standard **IETF LAMPS X.509v3 certificates** and **PKCS#8 private keys** for private post-quantum PKI deployments that must interoperate directly with stock TLS 1.3 brokers and toolchains:

- **RFC 9881 (`id-ml-dsa-65`, `2.16.840.1.101.3.4.3.18`)**:
  - Encodes `SubjectPublicKeyInfo` and `AlgorithmIdentifier` with `parameters` strictly `ABSENT` (never `NULL`).
  - Serializes PKCS#8 private keys using the **RFC 9881 §6 `[0] IMPLICIT` 32-byte seed choice** (`0x80 0x20 || seed`), intended to interoperate with **OpenSSL 4**, **Go 1.27 `crypto/tls`** and **`pqc-tls`**.
- **RFC 9909 (`id-slh-dsa-shake-192s`, `2.16.840.1.101.3.4.3.28`, and `id-slh-dsa-sha2-192s`, `2.16.840.1.101.3.4.3.22`)**:
  - Stateless hash-based root/offline PKI profiles with raw 96-byte PKCS#8 private key encoding.
- **RFC 5280 Strict Profile Enforcement**:
  - Automatic `UTCTime` (`< 2050`) vs. `GeneralizedTime` (`>= 2050`) `Validity` encoding.
  - Critical `BasicConstraints` (`CA:TRUE, pathlen:0` for direct leaf roots; `CA:FALSE` for leaves) and `KeyUsage`.
  - Explicit `ExtendedKeyUsage` profiles (`Usage::Server`, `Usage::Client`, and bidirectional broker `Usage::Route` requiring both `id-kp-serverAuth` and `id-kp-clientAuth`).
  - Strict DNS label validation and binary IPv4/IPv6 `OCTET STRING` `SubjectAltName` (`iPAddress [7]`) encoding.
  - Pre-flight `verify_route()` check before rendering or hot-reloading NATS / JetStream broker configurations.

---

## What runs today vs. what is designed

Key encoding and signature verification come from [`pqc-certs`](https://github.com/0x307/pqc-certs),
which is not on crates.io yet, so this crate builds only with that repository cloned beside it.

**Runs today:** a round trip that issues and verifies the standard certificate profiles, as
one test in this repository exercises them.

**Not covered here:** test coverage is thin (a single test) and there is no CI yet. Interoperability
with OpenSSL 4, Go 1.27 and `pqc-tls` is a design target that no test in this repository
demonstrates.

None of this has been independently audited, and there is no CMVP / FIPS 140-3 validation.

## Quick Start

```rust
use std::time::{Duration, SystemTime};
use pqc_pki::{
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

// 4. Export standard PEM artifacts for Go 1.27 NATS, OpenSSL 4, or pqc-tls
let cert_pem = route_cert.to_pem(LineEnding::LF).unwrap();
let key_pem = route_key.to_pkcs8_pem().unwrap(); // Zeroizing<String>
```

---

## The 0x307 Post-Quantum Trust & Transport Trifecta

Each repository in the `0x307` transport & PKI suite serves a distinct architectural boundary:

| Crate | Environment & Crypto Posture | Primary Role |
|---|---|---|
| **`pqc-pki`** (this crate) | `std`, Pure-Rust (`pqc-certs` + `x509-cert`) | **Standard X.509v3 & PKCS#8 Trust Anchor Provisioning** (RFC 9881 `ML-DSA-65` & RFC 9909 `SLH-DSA-SHA2-192s`) for OpenSSL 4, Go 1.27 `nats-server`, and `aethel-tls`. |
| [`pqc-tls`](https://github.com/0x307/pqc-tls) | `std`, `tokio` + `rustls` + `aws-lc-rs` | **Hybrid TLS 1.3 Runtime & Hot-Reloading mTLS Engine** (`X25519MLKEM768` key exchange + `ML-DSA-65` mutual TLS, Windows DACL / Unix `0600` key-permission guards, atomic reload, fail-closed policy). |
| [`pqc-certs`](https://github.com/0x307/pqc-certs) | `#![no_std]` + `alloc`, WASM-native (`wasm32-wasip2`), **100% Zero-Classical** | **Pure-PQC Native Certificates, Dual-Signed `ValidatorRoster`s, Fail-Closed Revocation, and `no_std` X.509/PKCS#8 Bridge** (the base for `pqc-pki`). |

**Audit status:** `pqc-pki` has not yet undergone an independent third-party security audit and holds no NIST CMVP / FIPS 140-3 certificate. See [`SECURITY.md`](./SECURITY.md) and [`STABILITY.md`](./STABILITY.md).

## Maintainer and Support

Ed Johnson is the named maintainer. This is a best-effort, single-maintainer project. See
[`STABILITY.md`](./STABILITY.md) for the support posture and [`SECURITY.md`](./SECURITY.md) to report a
vulnerability.

## License

Apache-2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
