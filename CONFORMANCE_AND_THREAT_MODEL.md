# Conformance & Threat Model (`mg-carib-id` v0.1.0)

## 1. Standard Adapter Conformance Matrix

| Standard ID | Adapter | In-Crate Verification | Known Threats Mitigated | Upstream / Government Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| `icao-9303-sod` | `Icao9303Adapter` | JCS + Ed25519 domain-scoped roundtrip, fail-closed trust/revocation/expiry | Cross-ministry replay, untrusted issuer, revoked/expired ID, payload tampering | Full ASN.1/DER CSCA chain pending GovTech Barbados (`info@govtech.bb`) / NIRA sandbox vectors |
| `tt-verify-tt-v1` | `VerifyTtAdapter` | JCS + Ed25519 domain-scoped roundtrip | Cross-ministry replay, untrusted issuer | Pending iGovTT (`GovTT-Consulting-BusinessDevelopment@gov.tt`) enterprise sandbox vectors |
| `w3c-vc-2.0` | `W3cVc20Adapter` | JCS + Ed25519 domain-scoped roundtrip | Non-canonical JSON smuggling, issuer spoofing | Ready to wire against `gov-dpi-refs/inji-verify` & `compliance-toolkit-testcases` |
| `ietf-sd-jwt` | `SdJwtAdapter` | Salted SHA-256 selective-disclosure digest check; rejects empty `sd_digests` | Forged attribute disclosure, over-disclosure | Complete in-crate for JCS-canonical disclosures |
| `iso-18013-5-mdl` | `Iso18013MdlAdapter` | JCS + Ed25519 domain-scoped roundtrip | Untrusted IACA, cross-sector replay | CBOR/COSE binary envelope parser planned for `v0.2.0` |
| `mg-rfc-0030-dpi-v1` | `MoongladeDpiAdapter` | JCS + Ed25519 + multi-signer proof attestation (`StudioAuthor` + `MinistryAuthority`) | Single-party proof tampering, unsigned proof drift | Complete in-crate |

## 2. Lean 4 Formal Proofs & Runtime Source Integrity
- **Lean 4 Proofs (`proofs/*.lean`):** 7 modular proof files (`CoreInvariants`, `Icao9303Sod`, `VerifyTt`, `Iso18013Mdl`, `W3cVc20`, `SdJwt`, `MoongladeDpiV1`), each with an individual `.provenance.json` sidecar (`authored_pending_lean4_ci` until compiled in Lean 4 CI).
- **Runtime Source Integrity:** `MANIFEST.sha256.json` seals all Rust source, test, and Lean 4 proof files; verified at test time (`tests/source_integrity.rs`) and via the compiled CLI binary (`mg-carib-id verify-manifest`).
