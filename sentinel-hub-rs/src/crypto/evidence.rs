use crate::crypto::canonical_json::{canonicalize_utf8, canonicalize_value};
use crate::crypto::ed25519;
use crate::crypto::{
    constant_time_eq_str, merkle_leaf, merkle_node, sha256_hex, EMPTY_SHA256, EMPTY_SHA256_HEX,
};
use crate::models::{EvidenceArtifact, EvidenceBundle, VerificationResult};

pub const EVIDENCE_DOMAIN: &str = "YS-EVIDENCE-V1";

pub fn compute_artifact_merkle_root(artifacts: &[EvidenceArtifact]) -> String {
    if artifacts.is_empty() {
        return EMPTY_SHA256_HEX.to_string();
    }
    let leaf_hashes: Vec<[u8; 32]> = artifacts
        .iter()
        .map(|a| {
            let content = a.content_json.as_deref().unwrap_or("");
            merkle_leaf(content.as_bytes())
        })
        .collect();
    hex::encode(compute_rfc9162_root(&leaf_hashes))
}

pub fn compute_bundle_sha256(bundle: &EvidenceBundle) -> String {
    match canonicalize_utf8(bundle) {
        Ok(bytes) => sha256_hex(&bytes),
        Err(_) => String::new(),
    }
}

pub fn canonical_signable_bytes(bundle: &EvidenceBundle) -> Result<Vec<u8>, String> {
    let mut val =
        serde_json::to_value(bundle).map_err(|e| format!("Failed to serialize bundle: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("serverSignature");
    }
    Ok(canonicalize_value(&val)?.into_bytes())
}

pub fn verify_bundle(bundle: &EvidenceBundle, server_pub: Option<&[u8; 32]>) -> VerificationResult {
    let bundle_sha256 = compute_bundle_sha256(bundle);
    let Some(pub_key) = server_pub else {
        return VerificationResult::invalid("Server public key is null", bundle_sha256);
    };
    let Some(sig) = bundle.server_signature.as_deref().filter(|s| !s.trim().is_empty()) else {
        return VerificationResult::invalid("Missing serverSignature", bundle_sha256);
    };
    if bundle.artifact_merkle_root.trim().is_empty() {
        return VerificationResult::invalid("Missing artifactMerkleRoot", bundle_sha256);
    }

    for artifact in &bundle.artifacts {
        let Some(content) = artifact.content_json.as_deref() else {
            return VerificationResult::invalid(
                format!("Null contentJson for artifact {}", artifact.id),
                bundle_sha256,
            );
        };
        let utf8 = content.as_bytes();
        if artifact.size_bytes != utf8.len() as i64 {
            return VerificationResult::invalid(
                format!(
                    "Artifact byte length mismatch for id={} (declared={}, actual={})",
                    artifact.id,
                    artifact.size_bytes,
                    utf8.len()
                ),
                bundle_sha256,
            );
        }
        let actual_sha = sha256_hex(utf8);
        let declared_sha = artifact.sha256_hex.to_ascii_lowercase();
        if !constant_time_eq_str(&actual_sha, &declared_sha) {
            return VerificationResult::invalid(
                format!("Artifact SHA-256 mismatch for id={}", artifact.id),
                bundle_sha256,
            );
        }
    }

    let recomputed_root = compute_artifact_merkle_root(&bundle.artifacts);
    if !constant_time_eq_str(
        &recomputed_root,
        &bundle.artifact_merkle_root.to_ascii_lowercase(),
    ) {
        return VerificationResult::invalid("Artifact Merkle root mismatch", bundle_sha256);
    }

    let signable = match canonical_signable_bytes(bundle) {
        Ok(b) => b,
        Err(e) => return VerificationResult::invalid(e, bundle_sha256),
    };

    if !ed25519::verify(pub_key, EVIDENCE_DOMAIN, &signable, sig) {
        return VerificationResult::invalid("Invalid Ed25519 serverSignature", bundle_sha256);
    }

    VerificationResult::ok(bundle_sha256)
}

fn compute_rfc9162_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let n = leaves.len();
    if n == 0 {
        return EMPTY_SHA256;
    }
    if n == 1 {
        return leaves[0];
    }
    let k = highest_one_bit(n - 1);
    let left = compute_rfc9162_root(&leaves[..k]);
    let right = compute_rfc9162_root(&leaves[k..]);
    merkle_node(&left, &right)
}

fn highest_one_bit(x: usize) -> usize {
    1usize << (usize::BITS - 1 - x.leading_zeros())
}
