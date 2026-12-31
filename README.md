# mg-carib-id

**Modular, offline-first signing and fail-closed verification for Caribbean & CARICOM Digital ID standards.**

Built in Barbados by **Moonglade AI** on top of [`mg-crypto`](https://github.com/MoongladeAI/mg-crypto) (`mg-jcs` + `mg-ed25519`), `#![forbid(unsafe_code)]`, with drop-in `StandardAdapter` support and per-standard Lean 4 formal proofs structured for independent Ministry co-signatures.

## Supported Drop-In Standards (`v0.1.0`)

| Standard ID | Adapter | Regional Relevance | Formal Proof |
| :--- | :--- | :--- | :--- |
| `icao-9303-sod` | `Icao9303Adapter` | Barbados **Trident ID**, Jamaica **NIDS**, CARICOM ePassports | `proofs/Icao9303Sod.lean` |
| `tt-verify-tt-v1` | `VerifyTtAdapter` | Trinidad & Tobago **VerifyTT** (MDT) | `proofs/VerifyTt.lean` |
| `iso-18013-5-mdl` | `Iso18013MdlAdapter` | ISO/IEC 18013-5 Mobile ID / mDL | `proofs/Iso18013Mdl.lean` |
| `w3c-vc-2.0` | `W3cVc20Adapter` | GovStack / MOSIP / CARICOM Regional DPI | `proofs/W3cVc20.lean` |
| `ietf-sd-jwt` | `SdJwtAdapter` | Privacy-preserving selective disclosure | `proofs/SdJwt.lean` |
| `mg-rfc-0030-dpi-v1` | `MoongladeDpiAdapter` | Moonglade Regional DPI VC Signing Provider | `proofs/MoongladeDpiV1.lean` |

## Adding a Future Standard

Implement `StandardAdapter` and register it with `AdapterRegistry::register(...)` — zero changes to core verification logic:

```rust
use mg_carib_id::{AdapterRegistry, adapters::StandardAdapter};

struct OecsDigitalPass2028;
impl StandardAdapter for OecsDigitalPass2028 {
    fn standard_id(&self) -> &'static str { "oecs-digital-pass-2028" }
}

let mut reg = AdapterRegistry::with_defaults();
reg.register(Box::new(OecsDigitalPass2028));
```

## Multi-Signer Proof Attestation (`proofs/`)

Every `.lean` proof carries an individual `<Proof>.lean.provenance.json` sidecar with canonical LF SHA-256 and `StudioAuthor` (`did:web:moonglade.bb`) + `MinistryAuthority` co-signature support via `mg_carib_id::proof_attestation`.

## Verification

`Cargo.toml` points at `../mg-crypto`, so clone both repositories side by side:

```bash
git clone https://github.com/MoongladeAI/mg-crypto
git clone https://github.com/MoongladeAI/mg-carib-id
cd mg-carib-id
cargo test
cargo clippy --all-targets
cargo run -- self-test
cargo run -- verify-manifest
```

## Public Standards & Regional DPI Contacts

### Open DPI Reference Repositories
- **MOSIP / Inji Verify:** [github.com/mosip/inji-verify](https://github.com/mosip/inji-verify) · [compliance-toolkit-testcases](https://github.com/mosip/compliance-toolkit-testcases)
- **GovStack Working Group:** [github.com/GovStackWorkingGroup](https://github.com/GovStackWorkingGroup) · [GovStack Sandbox Docs](https://govstack.gitbook.io/sandbox)
- **Core Cryptographic Primitives:** [github.com/MoongladeAI/mg-crypto](https://github.com/MoongladeAI/mg-crypto)

### Regional National DPI Onboarding (Gated Sandboxes)
- **Barbados (Trident ID / GovTech Barbados):** [trident.gov.bb](https://trident.gov.bb) · `info@govtech.bb` · `info@trident.gov.bb`
- **Trinidad & Tobago (VerifyTT / iGovTT):** [verifytt.gov.tt](https://verifytt.gov.tt) · `GovTT-Consulting-BusinessDevelopment@gov.tt`
- **Jamaica (NIDS / NIRA):** [nira.gov.jm](https://nira.gov.jm)

## Documentation & Acknowledgments

- **Conformance & Threat Model:** [CONFORMANCE_AND_THREAT_MODEL.md](CONFORMANCE_AND_THREAT_MODEL.md)
- **Acknowledgments:** [ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md)

## License

MIT — see [LICENSE](LICENSE).
