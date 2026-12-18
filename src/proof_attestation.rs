//! Multi-signer attestation for individual Lean 4 proof artifacts.
//!
//! Each modular standard proof (e.g. `Icao9303Sod.lean`, `SdJwt.lean`) is
//! hashed canonically (LF) and signed under a proof-specific domain scope.
//! Moonglade signs initially; Ministries (e.g. Barbados MIST, Jamaica NIRA)
//! append independent co-signatures over the exact same proof bytes.

use mg_ed25519::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{IdError, hex_decode_64, hex_encode};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerRole {
    StudioAuthor,
    MinistryAuthority,
    IndependentAuditor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSignature {
    pub signer_id: String,
    pub role: SignerRole,
    pub scope: String,
    pub sha256_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofAttestationBundle {
    pub artifact: String,
    pub standard_id: String,
    pub sha256_hex: String,
    pub lean_compile_status: String,
    pub signatures: Vec<ProofSignature>,
}

/// Normalize CRLF -> LF so Windows and Linux checkouts hash identically.
#[must_use]
pub fn canonical_proof_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

#[must_use]
pub fn proof_scope(standard_id: &str, artifact: &str) -> String {
    format!("mg-carib-id:proof:{standard_id}:{artifact}")
}

/// Sign or co-sign an individual Lean 4 proof artifact.
pub fn sign_proof_artifact(
    signing_key: &SigningKey,
    signer_id: impl Into<String>,
    role: SignerRole,
    standard_id: &str,
    artifact: &str,
    proof_bytes: &[u8],
) -> Result<ProofSignature, IdError> {
    let canon = canonical_proof_bytes(proof_bytes);
    let sha256_hex = hex_encode(&Sha256::digest(&canon));
    let scope = proof_scope(standard_id, artifact);
    let sig = mg_ed25519::sign_scoped(signing_key, &scope, &canon)
        .map_err(|_| IdError::SigningFailed)?;
    Ok(ProofSignature {
        signer_id: signer_id.into(),
        role,
        scope,
        sha256_hex,
        signature_hex: hex_encode(&sig.to_bytes()),
    })
}

/// Verify a single signature in a proof bundle against live `.lean` bytes and a trusted key.
#[must_use]
pub fn verify_proof_signature(
    sig_entry: &ProofSignature,
    verifying_key: &VerifyingKey,
    standard_id: &str,
    artifact: &str,
    proof_bytes: &[u8],
) -> bool {
    let canon = canonical_proof_bytes(proof_bytes);
    let actual_hash = hex_encode(&Sha256::digest(&canon));
    if sig_entry.sha256_hex != actual_hash {
        return false;
    }
    let expected_scope = proof_scope(standard_id, artifact);
    if sig_entry.scope != expected_scope {
        return false;
    }
    let Some(raw_sig) = hex_decode_64(&sig_entry.signature_hex) else {
        return false;
    };
    let sig = Signature::from_bytes(&raw_sig);
    mg_ed25519::verify_scoped(verifying_key, &expected_scope, &canon, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moonglade_and_ministry_can_cosign_same_lean_proof_and_tamper_fails() {
        let proof_bytes = b"theorem sod_requires_csca_trust : True := trivial\n";
        let (mg_sk, mg_vk) = mg_ed25519::keypair_from_seed(&[31u8; 32]);
        let (min_sk, min_vk) = mg_ed25519::keypair_from_seed(&[37u8; 32]);

        let mg_sig = sign_proof_artifact(
            &mg_sk,
            "did:web:moonglade.bb",
            SignerRole::StudioAuthor,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            proof_bytes,
        )
        .expect("moonglade signs");

        let min_sig = sign_proof_artifact(
            &min_sk,
            "did:web:mist.gov.bb",
            SignerRole::MinistryAuthority,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            proof_bytes,
        )
        .expect("ministry cosigns");

        assert_eq!(mg_sig.sha256_hex, min_sig.sha256_hex);
        assert!(verify_proof_signature(
            &mg_sig,
            &mg_vk,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            proof_bytes
        ));
        assert!(verify_proof_signature(
            &min_sig,
            &min_vk,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            proof_bytes
        ));

        // Tampered proof bytes must fail both signatures
        let tampered = b"theorem sod_requires_csca_trust : True := sorry\n";
        assert!(!verify_proof_signature(
            &mg_sig,
            &mg_vk,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            tampered
        ));
        assert!(!verify_proof_signature(
            &min_sig,
            &min_vk,
            "icao-9303-sod",
            "Icao9303Sod.lean",
            tampered
        ));
    }
}
