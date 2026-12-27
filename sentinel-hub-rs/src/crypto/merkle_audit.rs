use crate::crypto::canonical_json::{canonicalize_utf8, canonicalize_value};
use crate::crypto::ed25519;
use crate::crypto::{
    constant_time_eq, constant_time_eq_str, merkle_leaf, merkle_node, sha256_hex, EMPTY_SHA256,
};
use crate::models::{AuditLogEntry, SignedTreeHead};
use parking_lot::RwLock;
use ring::signature::Ed25519KeyPair;
use serde::Serialize;
use std::collections::BTreeMap;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const AUDIT_ENTRY_DOMAIN: &str = "YS-AUDIT-ENTRY-V1";
pub const STH_DOMAIN: &str = "YS-STH-V1";
pub const STH_WITNESS_DOMAIN: &str = "YS-STH-WITNESS-V1";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SthSignable<'a> {
    origin: &'a str,
    tree_size: i64,
    root_hash_hex: &'a str,
    timestamp_epoch_sec: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WitnessSignable<'a> {
    origin: &'a str,
    tree_size: i64,
    root_hash_hex: &'a str,
    timestamp_epoch_sec: i64,
    hub_signature: &'a str,
}

struct Inner {
    entries: Vec<AuditLogEntry>,
    levels: Vec<Vec<[u8; 32]>>,
}

pub struct MerkleAuditLog {
    inner: RwLock<Inner>,
}

impl Default for MerkleAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleAuditLog {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Inner {
                entries: Vec::new(),
                levels: Vec::new(),
            }),
        }
    }

    pub fn load(existing_entries: Vec<AuditLogEntry>) -> Result<Self, String> {
        if !verify_full_chain(&existing_entries) {
            return Err(
                "Cannot load MerkleAuditLog: audit log hash chain verification failed".to_string(),
            );
        }
        let log = Self::new();
        {
            let mut guard = log.inner.write();
            guard.entries.reserve(existing_entries.len());
            for entry in existing_entries {
                let leaf = compute_leaf_hash(&entry)?;
                guard.entries.push(entry);
                append_leaf_hash_locked(&mut guard.levels, leaf);
            }
        }
        Ok(log)
    }

    pub fn append(
        &self,
        actor_key_id: &str,
        event_type: &str,
        subject_hash: &str,
        payload_json: &str,
        timestamp_epoch_sec: i64,
        actor_key: Option<&Ed25519KeyPair>,
    ) -> Result<AuditLogEntry, String> {
        if actor_key_id.trim().is_empty() {
            return Err("actorKeyId must not be blank".to_string());
        }
        if event_type.trim().is_empty() {
            return Err("eventType must not be blank".to_string());
        }
        let mut guard = self.inner.write();
        let seq = guard.entries.len() as i64;
        let prev_hash = guard
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());

        let unsigned = AuditLogEntry {
            seq,
            prev_entry_hash: prev_hash.clone(),
            entry_hash: String::new(),
            actor_key_id: actor_key_id.to_string(),
            event_type: event_type.to_string(),
            subject_hash: subject_hash.to_string(),
            payload_json: payload_json.to_string(),
            timestamp_epoch_sec,
            actor_signature: String::new(),
        };

        let actor_signature = if let Some(kp) = actor_key {
            let signable = canonical_entry_signable_bytes(&unsigned)?;
            ed25519::sign(kp, AUDIT_ENTRY_DOMAIN, &signable)?
        } else {
            String::new()
        };

        let pre_hash = AuditLogEntry {
            actor_signature: actor_signature.clone(),
            ..unsigned
        };
        let entry_hash = compute_entry_hash(&pre_hash)?;

        let finalized = AuditLogEntry {
            entry_hash,
            ..pre_hash
        };
        let leaf = compute_leaf_hash(&finalized)?;
        guard.entries.push(finalized.clone());
        append_leaf_hash_locked(&mut guard.levels, leaf);
        Ok(finalized)
    }

    pub fn tree_size(&self) -> i64 {
        self.inner.read().entries.len() as i64
    }

    pub fn root_hash_hex(&self) -> String {
        let guard = self.inner.read();
        hex::encode(compute_subtree_hash_locked(
            &guard.levels,
            0,
            guard.entries.len(),
        ))
    }

    pub fn root_hash_at(&self, size: i64) -> Result<String, String> {
        let guard = self.inner.read();
        let len = guard.entries.len() as i64;
        if size < 0 || size > len {
            return Err(format!("size out of range [0, {len}]: {size}"));
        }
        Ok(hex::encode(compute_subtree_hash_locked(
            &guard.levels,
            0,
            size as usize,
        )))
    }

    pub fn get_entry(&self, index: i64) -> Option<AuditLogEntry> {
        let guard = self.inner.read();
        if index < 0 {
            return None;
        }
        guard.entries.get(index as usize).cloned()
    }

    pub fn slice_tail(&self, limit: usize) -> Vec<AuditLogEntry> {
        let guard = self.inner.read();
        let total = guard.entries.len();
        let from = total.saturating_sub(limit);
        guard.entries[from..].to_vec()
    }

    pub fn leaf_hash_at(&self, index: i64) -> Option<[u8; 32]> {
        let guard = self.inner.read();
        if index < 0 {
            return None;
        }
        guard
            .levels
            .first()
            .and_then(|lvl0| lvl0.get(index as usize).copied())
    }

    pub fn issue_signed_tree_head(
        &self,
        origin: &str,
        hub_key: &Ed25519KeyPair,
        timestamp_epoch_sec: i64,
    ) -> Result<SignedTreeHead, String> {
        if origin.trim().is_empty() {
            return Err("STH origin must not be blank".to_string());
        }
        let guard = self.inner.read();
        let size = guard.entries.len() as i64;
        let root_hex = hex::encode(compute_subtree_hash_locked(
            &guard.levels,
            0,
            guard.entries.len(),
        ));
        let signable = canonicalize_utf8(&SthSignable {
            origin,
            tree_size: size,
            root_hash_hex: &root_hex,
            timestamp_epoch_sec,
        })?;
        let sig = ed25519::sign(hub_key, STH_DOMAIN, &signable)?;
        Ok(SignedTreeHead {
            origin: origin.to_string(),
            tree_size: size,
            root_hash_hex: root_hex,
            timestamp_epoch_sec,
            hub_signature: sig,
            witness_signatures: BTreeMap::new(),
        })
    }

    pub fn generate_inclusion_proof(
        &self,
        index: i64,
        at_tree_size: i64,
    ) -> Result<Vec<String>, String> {
        let guard = self.inner.read();
        let len = guard.entries.len() as i64;
        if at_tree_size < 1 || at_tree_size > len || index < 0 || index >= at_tree_size {
            return Err(format!(
                "Invalid inclusion proof params: index={index}, treeSize={at_tree_size}, current={len}"
            ));
        }
        let mut path = Vec::new();
        build_inclusion_path_locked(
            &guard.levels,
            index as usize,
            0,
            at_tree_size as usize,
            &mut path,
        );
        Ok(path)
    }

    pub fn generate_consistency_proof(
        &self,
        first_size: i64,
        second_size: i64,
    ) -> Result<Vec<String>, String> {
        let guard = self.inner.read();
        let len = guard.entries.len() as i64;
        if first_size < 0 || second_size < 0 || first_size > second_size || second_size > len {
            return Err(format!(
                "Invalid consistency range: from={first_size}, to={second_size}, treeSize={len}"
            ));
        }
        if first_size == 0 || first_size == second_size {
            return Ok(Vec::new());
        }
        let mut proof = Vec::new();
        build_consistency_subproof_locked(
            &guard.levels,
            first_size as usize,
            0,
            second_size as usize,
            true,
            &mut proof,
        );
        Ok(proof)
    }
}

pub fn compute_entry_hash(entry: &AuditLogEntry) -> Result<String, String> {
    let mut val =
        serde_json::to_value(entry).map_err(|e| format!("Failed serializing audit entry: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("entryHash");
    }
    Ok(sha256_hex(canonicalize_value(&val)?.as_bytes()))
}

pub fn compute_leaf_hash(entry: &AuditLogEntry) -> Result<[u8; 32], String> {
    let bytes = canonicalize_utf8(entry)?;
    Ok(merkle_leaf(&bytes))
}

fn canonical_entry_signable_bytes(entry: &AuditLogEntry) -> Result<Vec<u8>, String> {
    let mut val =
        serde_json::to_value(entry).map_err(|e| format!("Failed serializing audit entry: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("entryHash");
        obj.remove("actorSignature");
    }
    Ok(canonicalize_value(&val)?.into_bytes())
}

pub fn verify_full_chain(entries: &[AuditLogEntry]) -> bool {
    let mut expected_prev = GENESIS_PREV_HASH.to_string();
    for (i, entry) in entries.iter().enumerate() {
        if entry.seq != i as i64 {
            return false;
        }
        if !constant_time_eq_str(&expected_prev, &entry.prev_entry_hash.to_ascii_lowercase()) {
            return false;
        }
        let Ok(expected_hash) = compute_entry_hash(entry) else {
            return false;
        };
        if !constant_time_eq_str(&expected_hash, &entry.entry_hash.to_ascii_lowercase()) {
            return false;
        }
        expected_prev = expected_hash;
    }
    true
}

pub fn verify_signed_tree_head(sth: &SignedTreeHead, hub_pub: &[u8; 32]) -> bool {
    if sth.origin.trim().is_empty()
        || sth.tree_size < 0
        || decode_sha256_hex(&sth.root_hash_hex).is_none()
        || sth.hub_signature.trim().is_empty()
    {
        return false;
    }
    let root_lower = sth.root_hash_hex.to_ascii_lowercase();
    let Ok(signable) = canonicalize_utf8(&SthSignable {
        origin: &sth.origin,
        tree_size: sth.tree_size,
        root_hash_hex: &root_lower,
        timestamp_epoch_sec: sth.timestamp_epoch_sec,
    }) else {
        return false;
    };
    ed25519::verify(hub_pub, STH_DOMAIN, &signable, &sth.hub_signature)
}

pub fn verify_witness_signature(
    sth: &SignedTreeHead,
    witness_key_id: &str,
    witness_pub: &[u8; 32],
) -> bool {
    let Some(sig) = sth
        .witness_signatures
        .get(witness_key_id)
        .filter(|s| !s.trim().is_empty())
    else {
        return false;
    };
    if decode_sha256_hex(&sth.root_hash_hex).is_none() {
        return false;
    }
    let root_lower = sth.root_hash_hex.to_ascii_lowercase();
    let Ok(signable) = canonicalize_utf8(&WitnessSignable {
        origin: &sth.origin,
        tree_size: sth.tree_size,
        root_hash_hex: &root_lower,
        timestamp_epoch_sec: sth.timestamp_epoch_sec,
        hub_signature: &sth.hub_signature,
    }) else {
        return false;
    };
    ed25519::verify(witness_pub, STH_WITNESS_DOMAIN, &signable, sig)
}

pub fn verify_consistency_proof(
    first_size: u64,
    first_root_hex: &str,
    second_size: u64,
    second_root_hex: &str,
    proof_hex: &[String],
) -> bool {
    if first_size > second_size {
        return false;
    }
    let (Some(first_root), Some(second_root)) = (
        decode_sha256_hex(first_root_hex),
        decode_sha256_hex(second_root_hex),
    ) else {
        return false;
    };
    if first_size == 0 {
        if !proof_hex.is_empty() || !constant_time_eq(&first_root, &EMPTY_SHA256) {
            return false;
        }
        return second_size != 0 || constant_time_eq(&second_root, &EMPTY_SHA256);
    }
    if first_size == second_size {
        return proof_hex.is_empty() && constant_time_eq(&first_root, &second_root);
    }
    if proof_hex.is_empty() {
        return false;
    }
    let mut proof = Vec::with_capacity(proof_hex.len());
    for h in proof_hex {
        let Some(d) = decode_sha256_hex(h) else {
            return false;
        };
        proof.push(d);
    }
    let mut fn_v = first_size - 1;
    let mut sn_v = second_size - 1;
    let (mut fr, mut sr, mut idx) = if first_size.is_power_of_two() {
        (first_root, first_root, 0usize)
    } else {
        (proof[0], proof[0], 1usize)
    };
    while (fn_v & 1) == 1 {
        fn_v >>= 1;
        sn_v >>= 1;
    }
    while idx < proof.len() {
        if sn_v == 0 {
            return false;
        }
        let c = proof[idx];
        if (fn_v & 1) == 1 || fn_v == sn_v {
            fr = merkle_node(&c, &fr);
            sr = merkle_node(&c, &sr);
            while (fn_v & 1) == 0 && fn_v != 0 {
                fn_v >>= 1;
                sn_v >>= 1;
            }
        } else {
            sr = merkle_node(&sr, &c);
        }
        fn_v >>= 1;
        sn_v >>= 1;
        idx += 1;
    }
    sn_v == 0 && constant_time_eq(&fr, &first_root) && constant_time_eq(&sr, &second_root)
}

pub fn verify_inclusion_proof(
    leaf_hash: &[u8; 32],
    index: u64,
    tree_size: u64,
    audit_path_hex: &[String],
    expected_root_hex: &str,
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let Some(expected_root) = decode_sha256_hex(expected_root_hex) else {
        return false;
    };
    let mut fn_v = index;
    let mut sn_v = tree_size - 1;
    let mut r = *leaf_hash;
    for p_hex in audit_path_hex {
        if sn_v == 0 {
            return false;
        }
        let Some(p) = decode_sha256_hex(p_hex) else {
            return false;
        };
        if (fn_v & 1) == 1 || fn_v == sn_v {
            r = merkle_node(&p, &r);
            while (fn_v & 1) == 0 && fn_v != 0 {
                fn_v >>= 1;
                sn_v >>= 1;
            }
        } else {
            r = merkle_node(&r, &p);
        }
        fn_v >>= 1;
        sn_v >>= 1;
    }
    sn_v == 0 && constant_time_eq(&r, &expected_root)
}

fn append_leaf_hash_locked(levels: &mut Vec<Vec<[u8; 32]>>, leaf_hash: [u8; 32]) {
    let mut current = leaf_hash;
    let mut level = 0usize;
    loop {
        if level == levels.len() {
            levels.push(Vec::new());
        }
        let nodes = &mut levels[level];
        nodes.push(current);
        let count = nodes.len();
        if count.is_multiple_of(2) {
            current = merkle_node(&nodes[count - 2], &nodes[count - 1]);
            level += 1;
        } else {
            break;
        }
    }
}

fn compute_subtree_hash_locked(levels: &[Vec<[u8; 32]>], lo: usize, hi: usize) -> [u8; 32] {
    let n = hi - lo;
    if n == 0 {
        return EMPTY_SHA256;
    }
    if n.is_power_of_two() && (lo & (n - 1)) == 0 {
        let level = n.trailing_zeros() as usize;
        let idx = lo >> level;
        return levels[level][idx];
    }
    let k = highest_one_bit(n - 1);
    let left = compute_subtree_hash_locked(levels, lo, lo + k);
    let right = compute_subtree_hash_locked(levels, lo + k, hi);
    merkle_node(&left, &right)
}

fn build_inclusion_path_locked(
    levels: &[Vec<[u8; 32]>],
    index: usize,
    lo: usize,
    hi: usize,
    out: &mut Vec<String>,
) {
    let n = hi - lo;
    if n <= 1 {
        return;
    }
    let k = highest_one_bit(n - 1);
    if index < k {
        build_inclusion_path_locked(levels, index, lo, lo + k, out);
        out.push(hex::encode(compute_subtree_hash_locked(levels, lo + k, hi)));
    } else {
        build_inclusion_path_locked(levels, index - k, lo + k, hi, out);
        out.push(hex::encode(compute_subtree_hash_locked(levels, lo, lo + k)));
    }
}

fn build_consistency_subproof_locked(
    levels: &[Vec<[u8; 32]>],
    m: usize,
    lo: usize,
    hi: usize,
    complete_subtree: bool,
    out: &mut Vec<String>,
) {
    let n = hi - lo;
    if m == n {
        if !complete_subtree {
            out.push(hex::encode(compute_subtree_hash_locked(levels, lo, hi)));
        }
        return;
    }
    let k = highest_one_bit(n - 1);
    if m <= k {
        build_consistency_subproof_locked(levels, m, lo, lo + k, complete_subtree, out);
        out.push(hex::encode(compute_subtree_hash_locked(levels, lo + k, hi)));
    } else {
        build_consistency_subproof_locked(levels, m - k, lo + k, hi, false, out);
        out.push(hex::encode(compute_subtree_hash_locked(levels, lo, lo + k)));
    }
}

fn highest_one_bit(x: usize) -> usize {
    1usize << (usize::BITS - 1 - x.leading_zeros())
}

fn decode_sha256_hex(h: &str) -> Option<[u8; 32]> {
    if h.len() != 64 {
        return None;
    }
    let bytes = hex::decode(h).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}
