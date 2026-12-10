# Security Policy

## Scope & Guarantees

- **Zero Unsafe Code:** `aethel-tap` enforces `#![forbid(unsafe_code)]`.
- **Pure Post-Quantum X.509 / PKCS#8 Profiles:** Only NIST FIPS 204 `ML-DSA-65` (RFC 9881) and NIST FIPS 205 `SLH-DSA-SHA2-192s` (RFC 9909) OIDs are accepted. Algorithm parameters must be `ABSENT`, rejecting malformed or downgrade parameter injections.
- **Zeroizing Secret Material:** Private key DER and PEM buffers are wrapped in `zeroize::Zeroizing` so intermediate seed and secret-key allocations are scrubbed on drop.
- **Direct-CA Constraint Enforcement:** `self_signed_ca` sets critical `BasicConstraints(CA:TRUE, pathlen:0)` and `KeyCertSign`, while `issue_leaf` verifies CA self-signature, key ownership, bounded leaf validity within the CA window, and strict DNS / IP SAN formatting before signing.

## Audit Status

`aethel-tap` has not yet undergone an independent third-party cryptographic audit and holds no NIST CMVP / FIPS 140-3 validation.

## Reporting a vulnerability

Email **security@0x307.com**. Please do not open a public GitHub issue for a suspected
vulnerability. Include the affected version, reproduction steps and impact if known.

Reports are acknowledged within **5 business days**. Security fixes land on the latest
published `0.x` minor; older minors are not backported to.
