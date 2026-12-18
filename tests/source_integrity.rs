//! Runtime cryptographic integrity check over all attested source and proof files
//! recorded in `MANIFEST.sha256.json`. Fails closed on any missing or modified file.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use mg_carib_id::proof_attestation::canonical_proof_bytes;
use serde::Deserialize;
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

#[test]
fn runtime_source_manifest_integrity_passes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest_raw = fs::read_to_string(root.join("MANIFEST.sha256.json"))
        .expect("MANIFEST.sha256.json must exist");
    let manifest: SourceManifest =
        serde_json::from_str(&manifest_raw).expect("MANIFEST.sha256.json must be valid JSON");

    assert!(
        !manifest.files.is_empty(),
        "MANIFEST.sha256.json must cover at least one source file"
    );

    for (rel_path, expected_hash) in &manifest.files {
        let raw = fs::read(root.join(rel_path))
            .unwrap_or_else(|e| panic!("missing attested file {rel_path}: {e}"));
        let canon = canonical_proof_bytes(&raw);
        let actual_hash = sha256_hex(&canon);
        assert_eq!(
            &actual_hash, expected_hash,
            "SHA-256 integrity drift detected in {rel_path}"
        );
    }
}
