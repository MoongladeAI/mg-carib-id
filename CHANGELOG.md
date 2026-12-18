# Changelog

## 0.1.0 — 2026-12-02
- Initial standalone release of `mg-carib-id` built on `mg-crypto` (`mg-jcs`, `mg-ed25519`).
- Added pluggable `StandardAdapter` trait and `AdapterRegistry` with 6 built-in Caribbean/CARICOM adapters (`icao-9303-sod`, `tt-verify-tt-v1`, `iso-18013-5-mdl`, `w3c-vc-2.0`, `ietf-sd-jwt`, `mg-rfc-0030-dpi-v1`).
- Added modular Lean 4 proof modules (`proofs/*.lean`) with individual co-signable `.provenance.json` sidecars and Rust `proof_attestation` multi-signer verification.
