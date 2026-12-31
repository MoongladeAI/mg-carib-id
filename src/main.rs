#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use mg_carib_id::proof_attestation::canonical_proof_bytes;
use mg_carib_id::{
    AdapterRegistry, CaribbeanJurisdiction, CredentialPayload, TrustStore, VerificationVerdict,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct SourceManifest {
    files: BTreeMap<String, String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn run_verify_manifest(manifest_path: &Path) -> Result<usize, String> {
    let root = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed reading {}: {e}", manifest_path.display()))?;
    let manifest: SourceManifest =
        serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;

    for (rel, expected) in &manifest.files {
        let bytes =
            fs::read(root.join(rel)).map_err(|e| format!("missing attested file {rel}: {e}"))?;
        let actual = sha256_hex(&canonical_proof_bytes(&bytes));
        if &actual != expected {
            return Err(format!(
                "hash mismatch in {rel}: expected {expected}, got {actual}"
            ));
        }
    }
    Ok(manifest.files.len())
}

fn run_self_test() -> Result<usize, String> {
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
        let payload = CredentialPayload {
            credential_id: format!("CLI-{}-{standard_id}", jurisdiction.code()),
            issuer_id: "did:web:dpi.caricom.org".into(),
            jurisdiction,
            standard_id: standard_id.into(),
            ministry_scope: scope.into(),
            issued_at_unix: 1_760_000_000,
            expires_at_unix: 1_800_000_000,
            claims,
            sd_digests: vec![],
        };
        let signed = reg
            .sign(&sk, payload)
            .map_err(|e| format!("sign failed for {standard_id}: {e:?}"))?;
        let verdict = reg.verify(&signed, &trust, scope, 1_770_000_000, &[]);
        if !matches!(verdict, VerificationVerdict::Verified { .. }) {
            return Err(format!("verify failed for {standard_id}: {verdict:?}"));
        }
    }
    Ok(cases.len())
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("self-test") => match run_self_test() {
            Ok(n) => {
                println!("PASS: mg-carib-id binary self-test verified {n} adapters");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                ExitCode::FAILURE
            }
        },
        Some("verify-manifest") => {
            let path = args.next().map_or_else(
                || Path::new("MANIFEST.sha256.json").to_path_buf(),
                Into::into,
            );
            match run_verify_manifest(&path) {
                Ok(n) => {
                    println!(
                        "PASS: verified {n} attested source/proof files in {}",
                        path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            println!(
                "mg-carib-id v0.1.0\nUsage:\n  mg-carib-id self-test\n  mg-carib-id verify-manifest [MANIFEST.sha256.json]"
            );
            ExitCode::SUCCESS
        }
    }
}
