//! Drop-in Caribbean & CARICOM Digital ID standard adapters.
//!
//! Any future national or regional standard can be added by implementing
//! [`StandardAdapter`] and registering it with [`AdapterRegistry::register`].

use mg_ed25519::SigningKey;

use crate::{
    CredentialPayload, IdError, RejectionReason, SelectiveDisclosure, SignedCredential, TrustStore,
    VerificationVerdict, sign_canonical_ed25519, verify_canonical_ed25519,
};

/// Pluggable contract for any Digital ID standard.
pub trait StandardAdapter: Send + Sync {
    /// Canonical standard identifier (e.g., `"icao-9303-sod"`, `"w3c-vc-2.0"`).
    fn standard_id(&self) -> &'static str;

    /// Optional standard-specific structural check before cryptographic verification.
    fn validate_payload(&self, _payload: &CredentialPayload) -> Result<(), RejectionReason> {
        Ok(())
    }

    /// Sign a credential payload under this standard.
    fn sign(
        &self,
        signing_key: &SigningKey,
        payload: CredentialPayload,
    ) -> Result<SignedCredential, IdError> {
        if payload.standard_id != self.standard_id() {
            return Err(IdError::StandardMismatch);
        }
        sign_canonical_ed25519(signing_key, payload)
    }

    /// Verify a signed credential offline under this standard (fail-closed).
    fn verify(
        &self,
        cred: &SignedCredential,
        trust_store: &TrustStore,
        expected_ministry_scope: &str,
        now_unix: u64,
        disclosures: &[SelectiveDisclosure],
    ) -> VerificationVerdict {
        if let Err(reason) = self.validate_payload(&cred.payload) {
            return VerificationVerdict::Rejected { reason };
        }
        verify_canonical_ed25519(
            cred,
            trust_store,
            expected_ministry_scope,
            now_unix,
            disclosures,
        )
    }
}

/// ICAO 9303 SOD / Smart-Card eID adapter (Barbados Trident ID, Jamaica NIDS, CARICOM ePassports).
pub struct Icao9303Adapter;
impl StandardAdapter for Icao9303Adapter {
    fn standard_id(&self) -> &'static str {
        "icao-9303-sod"
    }
}

/// ISO/IEC 18013-5 Mobile ID / mDL adapter.
pub struct Iso18013MdlAdapter;
impl StandardAdapter for Iso18013MdlAdapter {
    fn standard_id(&self) -> &'static str {
        "iso-18013-5-mdl"
    }
}

/// W3C Verifiable Credentials 2.0 / OpenID4VC adapter (GovStack / MOSIP / CARICOM DPI).
pub struct W3cVc20Adapter;
impl StandardAdapter for W3cVc20Adapter {
    fn standard_id(&self) -> &'static str {
        "w3c-vc-2.0"
    }
}

/// IETF SD-JWT selective-disclosure adapter.
pub struct SdJwtAdapter;
impl StandardAdapter for SdJwtAdapter {
    fn standard_id(&self) -> &'static str {
        "ietf-sd-jwt"
    }

    fn validate_payload(&self, payload: &CredentialPayload) -> Result<(), RejectionReason> {
        if payload.sd_digests.is_empty() {
            return Err(RejectionReason::MalformedEnvelope);
        }
        Ok(())
    }
}

/// Moonglade MG-RFC-0030 Regional DPI VC Signing Provider adapter.
pub struct MoongladeDpiAdapter;
impl StandardAdapter for MoongladeDpiAdapter {
    fn standard_id(&self) -> &'static str {
        "mg-rfc-0030-dpi-v1"
    }
}

/// Trinidad & Tobago VerifyTT (Ministry of Digital Transformation) adapter.
pub struct VerifyTtAdapter;
impl StandardAdapter for VerifyTtAdapter {
    fn standard_id(&self) -> &'static str {
        "tt-verify-tt-v1"
    }
}
