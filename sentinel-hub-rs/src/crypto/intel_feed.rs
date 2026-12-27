use crate::crypto::canonical_json::{canonicalize_utf8, canonicalize_value};
use crate::crypto::ed25519;
use crate::crypto::{constant_time_eq_str, sha256_hex};
use crate::models::{IntelFeedEntry, SignedIntelFeed};
use ring::signature::Ed25519KeyPair;

pub const INTEL_FEED_DOMAIN: &str = "YS-INTEL-FEED-V1";
pub const INTEL_FEED_SCHEMA_VERSION: i32 = 1;

pub fn compute_entries_sha256(entries: &[IntelFeedEntry]) -> Result<String, String> {
    let bytes = canonicalize_utf8(&entries)?;
    Ok(sha256_hex(&bytes))
}

pub fn canonical_signable_bytes(feed: &SignedIntelFeed) -> Result<Vec<u8>, String> {
    let mut val =
        serde_json::to_value(feed).map_err(|e| format!("Failed serializing SignedIntelFeed: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("hubSignature");
    }
    Ok(canonicalize_value(&val)?.into_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn sign_feed(
    hub_key_pair: &Ed25519KeyPair,
    hub_public_key_base64: &str,
    origin: &str,
    hub_key_id: &str,
    hub_name: &str,
    generated_at_epoch_sec: i64,
    expires_at_epoch_sec: i64,
    audit_tree_size: i64,
    audit_root_hash_hex: &str,
    raw_entries: Vec<IntelFeedEntry>,
) -> Result<SignedIntelFeed, String> {
    let mut entries: Vec<IntelFeedEntry> = raw_entries
        .into_iter()
        .filter(|e| e.identity.is_federatable())
        .collect();
    entries.sort_by(|a, b| a.identity.canonical_key().cmp(&b.identity.canonical_key()));

    let entries_sha256 = compute_entries_sha256(&entries)?;
    let entry_count = entries.len() as i32;

    let mut feed = SignedIntelFeed {
        schema_version: INTEL_FEED_SCHEMA_VERSION,
        origin: origin.trim().to_string(),
        hub_key_id: hub_key_id.trim().to_string(),
        hub_name: hub_name.trim().to_string(),
        hub_public_key_base64: hub_public_key_base64.trim().to_string(),
        generated_at_epoch_sec,
        expires_at_epoch_sec: expires_at_epoch_sec.max(generated_at_epoch_sec),
        audit_tree_size,
        audit_root_hash_hex: audit_root_hash_hex.trim().to_ascii_lowercase(),
        entry_count,
        entries_sha256,
        entries,
        hub_signature: String::new(),
    };

    let signable = canonical_signable_bytes(&feed)?;
    feed.hub_signature = ed25519::sign(hub_key_pair, INTEL_FEED_DOMAIN, &signable)?;
    Ok(feed)
}

pub fn verify_feed(feed: &SignedIntelFeed, expected_hub_pub: Option<&[u8; 32]>) -> bool {
    if feed.schema_version != INTEL_FEED_SCHEMA_VERSION
        || feed.origin.trim().is_empty()
        || feed.hub_key_id.trim().is_empty()
        || feed.hub_public_key_base64.trim().is_empty()
        || feed.hub_signature.trim().is_empty()
        || feed.entry_count as usize != feed.entries.len()
        || feed.audit_root_hash_hex.len() != 64
    {
        return false;
    }
    if feed.entries.iter().any(|e| !e.identity.is_federatable()) {
        return false;
    }
    let Ok(embedded_pub) = ed25519::decode_public_key_base64(&feed.hub_public_key_base64) else {
        return false;
    };
    let Ok(derived_kid) = ed25519::derive_key_id(&embedded_pub, "hub") else {
        return false;
    };
    if !constant_time_eq_str(&derived_kid, &feed.hub_key_id) {
        return false;
    }
    if let Some(exp) = expected_hub_pub
        && !crate::crypto::constant_time_eq(exp, &embedded_pub)
    {
        return false;
    }
    let Ok(recomputed_entries_sha) = compute_entries_sha256(&feed.entries) else {
        return false;
    };
    if !constant_time_eq_str(
        &recomputed_entries_sha,
        &feed.entries_sha256.to_ascii_lowercase(),
    ) {
        return false;
    }
    let Ok(signable) = canonical_signable_bytes(feed) else {
        return false;
    };
    ed25519::verify(
        expected_hub_pub.unwrap_or(&embedded_pub),
        INTEL_FEED_DOMAIN,
        &signable,
        &feed.hub_signature,
    )
}
