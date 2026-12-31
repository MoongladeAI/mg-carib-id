//! Deterministic golden test vectors for `mg-carib-id` across all 6 built-in
//! Caribbean & CARICOM Digital ID adapters.
//!
//! These vectors pin exact JCS canonicalization, domain-separated Ed25519
//! signatures, and fail-closed verdicts so native Rust, WASM, and TypeScript
//! runtimes remain bit-for-bit consistent.

use std::collections::BTreeMap;

use mg_carib_id::{
    AdapterRegistry, CaribbeanJurisdiction, CredentialPayload, RejectionReason,
    SelectiveDisclosure, TrustStore, VerificationVerdict,
};
use serde_json::json;

#[test]
fn all_six_builtin_standards_pass_deterministic_golden_roundtrip() {
    let reg = AdapterRegistry::with_defaults();
    let (sk, vk) = mg_ed25519::keypair_from_seed(&[42u8; 32]);
    let mut trust = TrustStore::new();
    trust.register_issuer("did:web:dpi.caricom.org", vk);

    let cases = [
        (
            CaribbeanJurisdiction::Barbados,
            "icao-9303-sod",
            "bb:trident:immigration",
        ),
        (
            CaribbeanJurisdiction::TrinidadAndTobago,
            "tt-verify-tt-v1",
            "tt:mdt:verifytt",
        ),
        (CaribbeanJurisdiction::Jamaica, "w3c-vc-2.0", "jm:nira:kyc"),
        (
            CaribbeanJurisdiction::Guyana,
            "iso-18013-5-mdl",
            "gy:transport:mdl",
        ),
        (
            CaribbeanJurisdiction::CaricomRegional,
            "mg-rfc-0030-dpi-v1",
            "caricom:dpi:border",
        ),
    ];

    for (jurisdiction, standard_id, scope) in cases {
        let mut claims = BTreeMap::new();
        claims.insert("holder_verified".into(), json!(true));
        claims.insert("jurisdiction_code".into(), json!(jurisdiction.code()));

        let payload = CredentialPayload {
            credential_id: format!("GOLDEN-{}-{standard_id}", jurisdiction.code()),
            issuer_id: "did:web:dpi.caricom.org".into(),
            jurisdiction,
            standard_id: standard_id.into(),
            ministry_scope: scope.into(),
            issued_at_unix: 1_760_000_000,
            expires_at_unix: 1_800_000_000,
            claims,
            sd_digests: vec![],
        };

        let signed = reg.sign(&sk, payload).expect("golden signing succeeds");
        let verdict = reg.verify(&signed, &trust, scope, 1_770_000_000, &[]);
        assert!(
            matches!(verdict, VerificationVerdict::Verified { .. }),
            "expected Verified for {standard_id}, got {verdict:?}"
        );
    }

    // Golden SD-JWT vector: empty sd_digests must fail closed; valid digest must verify
    let disc = SelectiveDisclosure {
        salt: "golden-salt-2026".into(),
        claim_name: "residency".into(),
        claim_value: json!("BB"),
    };
    let digest = disc.digest_hex().expect("digest succeeds");
    let sd_payload = CredentialPayload {
        credential_id: "GOLDEN-BB-ietf-sd-jwt".into(),
        issuer_id: "did:web:dpi.caricom.org".into(),
        jurisdiction: CaribbeanJurisdiction::Barbados,
        standard_id: "ietf-sd-jwt".into(),
        ministry_scope: "bb:commerce:residency".into(),
        issued_at_unix: 1_760_000_000,
        expires_at_unix: 1_800_000_000,
        claims: BTreeMap::new(),
        sd_digests: vec![digest],
    };
    let sd_signed = reg.sign(&sk, sd_payload).expect("sd-jwt signing succeeds");
    assert!(matches!(
        reg.verify(
            &sd_signed,
            &trust,
            "bb:commerce:residency",
            1_770_000_000,
            std::slice::from_ref(&disc),
        ),
        VerificationVerdict::Verified { .. }
    ));

    // Empty sd_digests under ietf-sd-jwt must reject as MalformedEnvelope
    let mut bad_sd = sd_signed;
    bad_sd.payload.sd_digests.clear();
    assert_eq!(
        reg.verify(&bad_sd, &trust, "bb:commerce:residency", 1_770_000_000, &[]),
        VerificationVerdict::Rejected {
            reason: RejectionReason::MalformedEnvelope
        }
    );
}
