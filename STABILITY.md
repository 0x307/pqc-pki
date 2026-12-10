# Stability & Support Policy

`aethel-tap` currently ships in the `0.x` series following Rust SemVer conventions for the `0x307` crate family:

- **Minor releases (`0.N.0`)** may refine APIs prior to `1.0.0`, documented in [`CHANGELOG.md`](./CHANGELOG.md).
- **Patch releases (`0.1.x`)** are strictly backwards-compatible bug fixes, interop refinements, and security hardening.
- **Wire Interoperability:** Generated X.509v3 certificates and PKCS#8 private keys conform to RFC 5280, RFC 9881 (`ML-DSA-65` `[0] IMPLICIT` 32-byte seed), and RFC 9909 (`SLH-DSA-SHA2-192s` raw secret key).

## Support Table for `aethel-tap`

| Series | Status | MSRV |
|---|---|---|
| `0.1.x` | Current | Rust 1.87 |

## Support

Best-effort, no SLA, one named maintainer (see `README.md`). The one committed number is the
5-business-day acknowledgement for security reports in [`SECURITY.md`](./SECURITY.md).
