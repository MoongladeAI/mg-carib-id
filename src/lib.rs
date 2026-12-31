//! # mg-carib-id
//!
//! Modular, future-proof, offline-first signing and fail-closed verification
//! across Caribbean & CARICOM Digital ID standards.
//!
//! Drop in any new national or regional standard by implementing
//! [`adapters::StandardAdapter`] and registering it in [`AdapterRegistry`].

#![forbid(unsafe_code)]

pub mod adapters;
pub mod proof_attestation;

use std::collections::{BTreeMap, BTreeSet};

use mg_ed25519::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::adapters::{
    Icao9303Adapter, Iso18013MdlAdapter, MoongladeDpiAdapter, SdJwtAdapter, StandardAdapter,
    VerifyTtAdapter, W3cVc20Adapter,
};

/// Supported Caribbean & CARICOM jurisdictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaribbeanJurisdiction {
    Barbados,
    Jamaica,
    TrinidadAndTobago,
    Guyana,
    Bahamas,
    SaintLucia,
    Dominica,
    AntiguaAndBarbuda,
    Grenada,
    SaintVincent,
    SaintKittsAndNevis,
    Belize,
    Suriname,
    Haiti,
    Montserrat,
    CaricomRegional,
}

impl CaribbeanJurisdiction {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Barbados => "BB",
            Self::Jamaica => "JM",
            Self::TrinidadAndTobago => "TT",
            Self::Guyana => "GY",
            Self::Bahamas => "BS",
            Self::SaintLucia => "LC",
            Self::Dominica => "DM",
            Self::AntiguaAndBarbuda => "AG",
            Self::Grenada => "GD",
            Self::SaintVincent => "VC",
            Self::SaintKittsAndNevis => "KN",
            Self::Belize => "BZ",
            Self::Suriname => "SR",
            Self::Haiti => "HT",
            Self::Montserrat => "MS",
            Self::CaricomRegional => "CARICOM",
        }
    }
}

/// A salted selective-disclosure claim for `ietf-sd-jwt` / zero-leakage verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveDisclosure {
    pub salt: String,
    pub claim_name: String,
    pub claim_value: Value,
}

impl SelectiveDisclosure {
    /// Compute deterministic SHA-256 hex digest over JCS-canonical `[salt, claim_name, claim_value]`.
    pub fn digest_hex(&self) -> Result<String, IdError> {
        let arr = serde_json::json!([self.salt, self.claim_name, self.claim_value]);
        let canon = mg_jcs::canonicalize(&arr).map_err(|_| IdError::CanonicalizationFailed)?;
        Ok(hex_encode(&Sha256::digest(&canon)))
    }
}

/// Unsigned credential payload ready for canonicalization and signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPayload {
    pub credential_id: String,
    pub issuer_id: String,
    pub jurisdiction: CaribbeanJurisdiction,
    /// Open standard identifier dispatched via [`AdapterRegistry`] (e.g. `"icao-9303-sod"`, `"w3c-vc-2.0"`).
    pub standard_id: String,
    /// Domain scope preventing cross-ministry / cross-sector replay (e.g. `ministry:immigration`, `banking:kyc`).
    pub ministry_scope: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub claims: BTreeMap<String, Value>,
    pub sd_digests: Vec<String>,
}

/// Signed, portable Caribbean Digital ID envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCredential {
    pub payload: CredentialPayload,
    pub signature_hex: String,
}

/// Offline-first trust store holding trusted issuer public keys and revoked credential IDs.
#[derive(Debug, Default, Clone)]
pub struct TrustStore {
    issuers: BTreeMap<String, VerifyingKey>,
    revoked_ids: BTreeSet<String>,
}

impl TrustStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_issuer(&mut self, issuer_id: impl Into<String>, key: VerifyingKey) {
        self.issuers.insert(issuer_id.into(), key);
    }

    pub fn revoke_credential(&mut self, credential_id: impl Into<String>) {
        self.revoked_ids.insert(credential_id.into());
    }

    #[must_use]
    pub fn get_issuer(&self, issuer_id: &str) -> Option<&VerifyingKey> {
        self.issuers.get(issuer_id)
    }

    #[must_use]
    pub fn is_revoked(&self, credential_id: &str) -> bool {
        self.revoked_ids.contains(credential_id)
    }
}

/// Fail-closed rejection reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectionReason {
    UnsupportedStandard,
    UntrustedIssuer,
    Revoked,
    Expired,
    NotYetValid,
    ScopeMismatch,
    InvalidSignature,
    DisclosureMismatch,
    MalformedEnvelope,
}

/// Unified fail-closed verification verdict emitted across all standards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationVerdict {
    Verified {
        credential_id: String,
        issuer_id: String,
        jurisdiction: CaribbeanJurisdiction,
        standard_id: String,
        ministry_scope: String,
        payload_sha256_hex: String,
    },
    Rejected {
        reason: RejectionReason,
    },
}

/// Errors returned during credential signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    UnsupportedStandard,
    StandardMismatch,
    CanonicalizationFailed,
    SigningFailed,
}

/// Pluggable registry of Digital ID standard adapters.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: BTreeMap<String, Box<dyn StandardAdapter>>,
}

impl AdapterRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry preloaded with all 5 built-in Caribbean/CARICOM adapters.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(Icao9303Adapter));
        reg.register(Box::new(Iso18013MdlAdapter));
        reg.register(Box::new(W3cVc20Adapter));
        reg.register(Box::new(SdJwtAdapter));
        reg.register(Box::new(MoongladeDpiAdapter));
        reg.register(Box::new(VerifyTtAdapter));
        reg
    }

    /// Drop in a new or custom [`StandardAdapter`] at runtime.
    pub fn register(&mut self, adapter: Box<dyn StandardAdapter>) {
        self.adapters
            .insert(adapter.standard_id().to_string(), adapter);
    }

    /// Sign a credential using the registered adapter matching `payload.standard_id`.
    pub fn sign(
        &self,
        signing_key: &SigningKey,
        payload: CredentialPayload,
    ) -> Result<SignedCredential, IdError> {
        let adapter = self
            .adapters
            .get(&payload.standard_id)
            .ok_or(IdError::UnsupportedStandard)?;
        adapter.sign(signing_key, payload)
    }

    /// Verify a signed credential offline using the registered adapter (fail-closed).
    #[must_use]
    pub fn verify(
        &self,
        cred: &SignedCredential,
        trust_store: &TrustStore,
        expected_ministry_scope: &str,
        now_unix: u64,
        disclosures: &[SelectiveDisclosure],
    ) -> VerificationVerdict {
        let Some(adapter) = self.adapters.get(&cred.payload.standard_id) else {
            return VerificationVerdict::Rejected {
                reason: RejectionReason::UnsupportedStandard,
            };
        };
        adapter.verify(
            cred,
            trust_store,
            expected_ministry_scope,
            now_unix,
            disclosures,
        )
    }
}

/// Construct the canonical domain-separation scope for a credential.
#[must_use]
pub fn domain_scope(
    jurisdiction: CaribbeanJurisdiction,
    standard_id: &str,
    ministry_scope: &str,
) -> String {
    format!(
        "mg-carib-id:{}:{}:{}",
        jurisdiction.code(),
        standard_id,
        ministry_scope
    )
}

/// Shared RFC 8785 JCS + domain-separated RFC 8032 Ed25519 signing helper for adapters.
pub fn sign_canonical_ed25519(
    signing_key: &SigningKey,
    payload: CredentialPayload,
) -> Result<SignedCredential, IdError> {
    let val = mg_jcs::encode(&payload).map_err(|_| IdError::CanonicalizationFailed)?;
    let canon = mg_jcs::canonicalize(&val).map_err(|_| IdError::CanonicalizationFailed)?;
    let scope = domain_scope(
        payload.jurisdiction,
        &payload.standard_id,
        &payload.ministry_scope,
    );
    let sig =
        mg_ed25519::sign_scoped(signing_key, &scope, &canon).map_err(|_| IdError::SigningFailed)?;
    Ok(SignedCredential {
        payload,
        signature_hex: hex_encode(&sig.to_bytes()),
    })
}

/// Shared fail-closed offline verification helper for adapters.
#[must_use]
pub fn verify_canonical_ed25519(
    cred: &SignedCredential,
    trust_store: &TrustStore,
    expected_ministry_scope: &str,
    now_unix: u64,
    disclosures: &[SelectiveDisclosure],
) -> VerificationVerdict {
    let p = &cred.payload;

    let Some(verifying_key) = trust_store.get_issuer(&p.issuer_id) else {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::UntrustedIssuer,
        };
    };

    if trust_store.is_revoked(&p.credential_id) {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::Revoked,
        };
    }

    if now_unix < p.issued_at_unix {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::NotYetValid,
        };
    }

    if now_unix > p.expires_at_unix {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::Expired,
        };
    }

    if p.ministry_scope != expected_ministry_scope {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::ScopeMismatch,
        };
    }

    let Ok(val) = mg_jcs::encode(p) else {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::MalformedEnvelope,
        };
    };
    let Ok(canon) = mg_jcs::canonicalize(&val) else {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::MalformedEnvelope,
        };
    };

    let Some(sig_bytes) = hex_decode_64(&cred.signature_hex) else {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::MalformedEnvelope,
        };
    };
    let sig = Signature::from_bytes(&sig_bytes);
    let scope = domain_scope(p.jurisdiction, &p.standard_id, expected_ministry_scope);

    if mg_ed25519::verify_scoped(verifying_key, &scope, &canon, &sig).is_err() {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::InvalidSignature,
        };
    }

    if !p.sd_digests.is_empty() && disclosures.is_empty() {
        return VerificationVerdict::Rejected {
            reason: RejectionReason::DisclosureMismatch,
        };
    }

    for disc in disclosures {
        let Ok(d_hex) = disc.digest_hex() else {
            return VerificationVerdict::Rejected {
                reason: RejectionReason::DisclosureMismatch,
            };
        };
        if !p.sd_digests.iter().any(|recorded| recorded == &d_hex) {
            return VerificationVerdict::Rejected {
                reason: RejectionReason::DisclosureMismatch,
            };
        }
    }

    VerificationVerdict::Verified {
        credential_id: p.credential_id.clone(),
        issuer_id: p.issuer_id.clone(),
        jurisdiction: p.jurisdiction,
        standard_id: p.standard_id.clone(),
        ministry_scope: p.ministry_scope.clone(),
        payload_sha256_hex: hex_encode(&Sha256::digest(&canon)),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode_64(hex: &str) -> Option<[u8; 64]> {
    if hex.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_payload(
        jurisdiction: CaribbeanJurisdiction,
        standard_id: &str,
        scope: &str,
        sd_digests: Vec<String>,
    ) -> CredentialPayload {
        let mut claims = BTreeMap::new();
        claims.insert("citizen_status".into(), json!("verified"));
        CredentialPayload {
            credential_id: "BB-TRIDENT-2026-0001".into(),
            issuer_id: "did:web:eid.gov.bb".into(),
            jurisdiction,
            standard_id: standard_id.into(),
            ministry_scope: scope.into(),
            issued_at_unix: 1_760_000_000,
            expires_at_unix: 1_800_000_000,
            claims,
            sd_digests,
        }
    }

    #[test]
    fn barbados_trident_id_roundtrip_verifies() {
        let reg = AdapterRegistry::with_defaults();
        let (sk, vk) = mg_ed25519::keypair_from_seed(&[7u8; 32]);
        let mut trust = TrustStore::new();
        trust.register_issuer("did:web:eid.gov.bb", vk);

        let payload = sample_payload(
            CaribbeanJurisdiction::Barbados,
            "icao-9303-sod",
            "ministry:immigration",
            vec![],
        );
        let signed = reg.sign(&sk, payload).expect("signing succeeds");
        let verdict = reg.verify(&signed, &trust, "ministry:immigration", 1_770_000_000, &[]);
        assert!(matches!(
            verdict,
            VerificationVerdict::Verified {
                jurisdiction: CaribbeanJurisdiction::Barbados,
                ..
            }
        ));
    }

    #[test]
    fn sd_jwt_selective_disclosure_accepts_valid_and_rejects_tampered() {
        let reg = AdapterRegistry::with_defaults();
        let (sk, vk) = mg_ed25519::keypair_from_seed(&[11u8; 32]);
        let mut trust = TrustStore::new();
        trust.register_issuer("did:web:eid.gov.bb", vk);

        let age_claim = SelectiveDisclosure {
            salt: "s4lt-bb-2026".into(),
            claim_name: "over_18".into(),
            claim_value: json!(true),
        };
        let digest = age_claim.digest_hex().expect("digest succeeds");
        let payload = sample_payload(
            CaribbeanJurisdiction::Barbados,
            "ietf-sd-jwt",
            "commerce:age-check",
            vec![digest],
        );
        let signed = reg.sign(&sk, payload).expect("signing succeeds");

        let ok = reg.verify(
            &signed,
            &trust,
            "commerce:age-check",
            1_770_000_000,
            std::slice::from_ref(&age_claim),
        );
        assert!(matches!(ok, VerificationVerdict::Verified { .. }));

        let mut forged = age_claim;
        forged.claim_value = json!(false);
        let bad = reg.verify(
            &signed,
            &trust,
            "commerce:age-check",
            1_770_000_000,
            std::slice::from_ref(&forged),
        );
        assert_eq!(
            bad,
            VerificationVerdict::Rejected {
                reason: RejectionReason::DisclosureMismatch
            }
        );
    }

    #[test]
    fn cross_ministry_replay_and_unknown_standard_fail_closed() {
        let reg = AdapterRegistry::with_defaults();
        let (sk, vk) = mg_ed25519::keypair_from_seed(&[13u8; 32]);
        let mut trust = TrustStore::new();
        trust.register_issuer("did:web:eid.gov.bb", vk);

        let payload = sample_payload(
            CaribbeanJurisdiction::TrinidadAndTobago,
            "iso-18013-5-mdl",
            "ministry:health",
            vec![],
        );
        let signed = reg.sign(&sk, payload).expect("signing succeeds");
        assert_eq!(
            reg.verify(&signed, &trust, "banking:kyc", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::ScopeMismatch
            }
        );

        let mut unknown = signed;
        unknown.payload.standard_id = "future-unregistered-2029".into();
        assert_eq!(
            reg.verify(&unknown, &trust, "ministry:health", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::UnsupportedStandard
            }
        );
    }

    #[test]
    fn custom_future_standard_drops_in_cleanly() {
        struct OecsDigitalPass2028;
        impl StandardAdapter for OecsDigitalPass2028 {
            fn standard_id(&self) -> &'static str {
                "oecs-digital-pass-2028"
            }
        }

        let mut reg = AdapterRegistry::with_defaults();
        reg.register(Box::new(OecsDigitalPass2028));

        let (sk, vk) = mg_ed25519::keypair_from_seed(&[21u8; 32]);
        let mut trust = TrustStore::new();
        trust.register_issuer("did:web:eid.gov.bb", vk);

        let payload = sample_payload(
            CaribbeanJurisdiction::SaintLucia,
            "oecs-digital-pass-2028",
            "oecs:free-movement",
            vec![],
        );
        let signed = reg.sign(&sk, payload).expect("custom adapter signs");
        let verdict = reg.verify(&signed, &trust, "oecs:free-movement", 1_770_000_000, &[]);
        assert!(matches!(
            verdict,
            VerificationVerdict::Verified {
                jurisdiction: CaribbeanJurisdiction::SaintLucia,
                ..
            }
        ));
    }

    #[test]
    fn revoked_expired_untrusted_and_tampered_all_fail_closed() {
        let reg = AdapterRegistry::with_defaults();
        let (sk, vk) = mg_ed25519::keypair_from_seed(&[17u8; 32]);
        let mut trust = TrustStore::new();
        let payload = sample_payload(
            CaribbeanJurisdiction::CaricomRegional,
            "mg-rfc-0030-dpi-v1",
            "caricom:border",
            vec![],
        );
        let signed = reg.sign(&sk, payload).expect("signing succeeds");

        assert_eq!(
            reg.verify(&signed, &trust, "caricom:border", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::UntrustedIssuer
            }
        );

        trust.register_issuer("did:web:eid.gov.bb", vk);

        assert_eq!(
            reg.verify(&signed, &trust, "caricom:border", 1_900_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::Expired
            }
        );

        let mut tampered = signed.clone();
        tampered
            .payload
            .claims
            .insert("citizen_status".into(), json!("forged"));
        assert_eq!(
            reg.verify(&tampered, &trust, "caricom:border", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::InvalidSignature
            }
        );

        trust.revoke_credential("BB-TRIDENT-2026-0001");
        assert_eq!(
            reg.verify(&signed, &trust, "caricom:border", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::Revoked
            }
        );
    }

    #[test]
    fn direct_verify_rejects_empty_disclosures_when_sd_digests_present() {
        let (sk, vk) = mg_ed25519::keypair_from_seed(&[29u8; 32]);
        let mut trust = TrustStore::new();
        trust.register_issuer("did:web:eid.gov.bb", vk);

        let disc = SelectiveDisclosure {
            salt: "salt-direct-01".into(),
            claim_name: "age_over_18".into(),
            claim_value: json!(true),
        };
        let digest = disc.digest_hex().expect("digest succeeds");
        let payload = sample_payload(
            CaribbeanJurisdiction::Barbados,
            "ietf-sd-jwt",
            "ministry:health",
            vec![digest],
        );
        let signed = sign_canonical_ed25519(&sk, payload).expect("sign succeeds");
        assert_eq!(
            verify_canonical_ed25519(&signed, &trust, "ministry:health", 1_770_000_000, &[]),
            VerificationVerdict::Rejected {
                reason: RejectionReason::DisclosureMismatch
            }
        );
    }
}
