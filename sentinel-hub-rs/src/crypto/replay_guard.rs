use crate::crypto::ed25519;
use crate::crypto::request_signer::{
    build_canonical_request, SignedHeaders, REQUEST_DOMAIN,
};
use crate::crypto::{constant_time_eq_str, sha256_hex};
use axum::http::HeaderMap;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_SKEW_SEC: i64 = 60;
pub const DEFAULT_NONCE_TTL_SEC: i64 = 120;
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;
pub const DEFAULT_MAX_ENTRIES_PER_KEY: usize = 4_096;
const MIN_NONCE_LENGTH: usize = 8;
const MAX_NONCE_LENGTH: usize = 128;
const PERIODIC_PRUNE_MASK: usize = 1023;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    None,
    MissingHeaders,
    TimestampOutOfRange,
    BodyHashMismatch,
    UnknownKey,
    InvalidSignature,
    ReplayDetected,
    ReplayCacheFull,
}

impl RejectReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::MissingHeaders => "MISSING_HEADERS",
            Self::TimestampOutOfRange => "TIMESTAMP_OUT_OF_RANGE",
            Self::BodyHashMismatch => "BODY_HASH_MISMATCH",
            Self::UnknownKey => "UNKNOWN_KEY",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::ReplayDetected => "REPLAY_DETECTED",
            Self::ReplayCacheFull => "REPLAY_CACHE_FULL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub accepted: bool,
    pub reason: RejectReason,
    pub detail: String,
}

impl VerifyResult {
    pub fn ok() -> Self {
        Self {
            accepted: true,
            reason: RejectReason::None,
            detail: "OK".to_string(),
        }
    }

    pub fn reject(reason: RejectReason, detail: impl Into<String>) -> Self {
        Self {
            accepted: false,
            reason,
            detail: detail.into(),
        }
    }
}

struct ReplayState {
    by_key: HashMap<String, HashMap<String, i64>>,
    total_entries: usize,
}

/// 4-stage DoS-safe anti-replay and Ed25519 signature verification guard:
/// 1. Timestamp within ±60s (zero crypto/alloc)
/// 2. Body SHA-256 constant-time match
/// 3. Lazy Ed25519 public key lookup & signature verification
/// 4. Post-auth bounded (keyId, nonce) TTL cache (prevents unauthenticated cache poisoning)
pub struct ReplayGuard {
    max_skew_sec: i64,
    nonce_ttl_sec: i64,
    max_entries: usize,
    max_entries_per_key: usize,
    state: Mutex<ReplayState>,
    accepted_counter: AtomicUsize,
    last_prune_sec: AtomicI64,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_SKEW_SEC,
            DEFAULT_NONCE_TTL_SEC,
            DEFAULT_MAX_ENTRIES,
            DEFAULT_MAX_ENTRIES_PER_KEY,
        )
    }
}

impl ReplayGuard {
    pub fn new(
        max_skew_sec: i64,
        nonce_ttl_sec: i64,
        max_entries: usize,
        max_entries_per_key: usize,
    ) -> Self {
        Self {
            max_skew_sec,
            nonce_ttl_sec,
            max_entries,
            max_entries_per_key: max_entries_per_key.min(max_entries),
            state: Mutex::new(ReplayState {
                by_key: HashMap::new(),
                total_entries: 0,
            }),
            accepted_counter: AtomicUsize::new(0),
            last_prune_sec: AtomicI64::new(i64::MIN),
        }
    }

    pub fn verify_headers<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
        key_lookup: F,
    ) -> VerifyResult
    where
        F: FnOnce(&str) -> Option<[u8; 32]>,
    {
        let paths = [path.to_string()];
        self.verify_headers_any_path(method, &paths, body, headers, key_lookup)
    }

    pub fn verify_headers_any_path<F>(
        &self,
        method: &str,
        candidate_paths: &[String],
        body: &[u8],
        headers: &HeaderMap,
        key_lookup: F,
    ) -> VerifyResult
    where
        F: FnOnce(&str) -> Option<[u8; 32]>,
    {
        let Some(parsed) = SignedHeaders::from_header_map(headers) else {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Missing or malformed X-YS-* authentication headers",
            );
        };
        self.verify_any_path(method, candidate_paths, body, &parsed, key_lookup)
    }

    /// Executes cheap O(1) Stage 1 (timestamp) & Stage 2 (body SHA-256) checks BEFORE any DB key lookup.
    pub fn precheck_stage1_and_stage2(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &SignedHeaders,
    ) -> VerifyResult {
        if method.trim().is_empty()
            || path.trim().is_empty()
            || headers.key_id.trim().is_empty()
            || headers.nonce.trim().is_empty()
            || headers.body_sha256_hex.trim().is_empty()
            || headers.signature.trim().is_empty()
        {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Missing required signed request fields",
            );
        }
        if headers.nonce.len() < MIN_NONCE_LENGTH || headers.nonce.len() > MAX_NONCE_LENGTH {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Nonce length out of allowed range",
            );
        }
        if headers.body_sha256_hex.len() != 64 {
            return VerifyResult::reject(
                RejectReason::BodyHashMismatch,
                "Invalid X-YS-Body-SHA256 hex length",
            );
        }
        let now_sec = now_epoch_sec();
        let min_allowed = now_sec.saturating_sub(self.max_skew_sec);
        let max_allowed = now_sec.saturating_add(self.max_skew_sec);
        let ts = headers.timestamp_sec;
        if ts < 0 || ts < min_allowed || ts > max_allowed {
            return VerifyResult::reject(
                RejectReason::TimestampOutOfRange,
                format!(
                    "Request timestamp {ts} outside allowed window [{}, {max_allowed}]",
                    min_allowed.max(0)
                ),
            );
        }
        let actual_body_sha = sha256_hex(body);
        let claimed_sha = headers.body_sha256_hex.to_ascii_lowercase();
        if !constant_time_eq_str(&actual_body_sha, &claimed_sha) {
            return VerifyResult::reject(
                RejectReason::BodyHashMismatch,
                "Request body SHA-256 mismatch",
            );
        }
        VerifyResult::ok()
    }

    pub fn verify<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &SignedHeaders,
        key_lookup: F,
    ) -> VerifyResult
    where
        F: FnOnce(&str) -> Option<[u8; 32]>,
    {
        let paths = [path.to_string()];
        self.verify_any_path(method, &paths, body, headers, key_lookup)
    }

    /// Verifies signed headers against one or more equivalent canonical request paths
    /// (e.g. Hub-relative `/api/v1/...` and reverse-proxy prefixed `/sentinel/api/v1/...`)
    /// without double-consuming the replay nonce.
    pub fn verify_any_path<F>(
        &self,
        method: &str,
        candidate_paths: &[String],
        body: &[u8],
        headers: &SignedHeaders,
        key_lookup: F,
    ) -> VerifyResult
    where
        F: FnOnce(&str) -> Option<[u8; 32]>,
    {
        if method.trim().is_empty()
            || candidate_paths.is_empty()
            || candidate_paths.iter().all(|p| p.trim().is_empty())
            || headers.key_id.trim().is_empty()
            || headers.nonce.trim().is_empty()
            || headers.body_sha256_hex.trim().is_empty()
            || headers.signature.trim().is_empty()
        {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Missing required signed request fields",
            );
        }
        if headers.nonce.len() < MIN_NONCE_LENGTH || headers.nonce.len() > MAX_NONCE_LENGTH {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Nonce length out of allowed range",
            );
        }
        if headers.body_sha256_hex.len() != 64 {
            return VerifyResult::reject(
                RejectReason::BodyHashMismatch,
                "Invalid X-YS-Body-SHA256 hex length",
            );
        }

        // Stage 1: Timestamp window (±60s)
        let now_sec = now_epoch_sec();
        let min_allowed = now_sec.saturating_sub(self.max_skew_sec);
        let max_allowed = now_sec.saturating_add(self.max_skew_sec);
        let ts = headers.timestamp_sec;
        if ts < 0 || ts < min_allowed || ts > max_allowed {
            return VerifyResult::reject(
                RejectReason::TimestampOutOfRange,
                format!(
                    "Request timestamp {ts} outside allowed window [{}, {max_allowed}]",
                    min_allowed.max(0)
                ),
            );
        }

        // Stage 2: Body SHA-256 constant-time match
        let actual_body_sha = sha256_hex(body);
        let claimed_sha = headers.body_sha256_hex.to_ascii_lowercase();
        if !constant_time_eq_str(&actual_body_sha, &claimed_sha) {
            return VerifyResult::reject(
                RejectReason::BodyHashMismatch,
                "Request body SHA-256 mismatch",
            );
        }

        // Stage 3: Ed25519 signature verification (lazy key lookup)
        let mut canonicals = Vec::with_capacity(candidate_paths.len());
        for p in candidate_paths {
            if p.trim().is_empty() {
                continue;
            }
            match build_canonical_request(
                method,
                p,
                &headers.key_id,
                ts,
                &headers.nonce,
                &actual_body_sha,
            ) {
                Ok(c) => canonicals.push(c),
                Err(e) => return VerifyResult::reject(RejectReason::MissingHeaders, e),
            }
        }
        if canonicals.is_empty() {
            return VerifyResult::reject(
                RejectReason::MissingHeaders,
                "Missing required signed request path",
            );
        }

        let Some(pub_key) = key_lookup(&headers.key_id) else {
            return VerifyResult::reject(
                RejectReason::UnknownKey,
                format!("Unknown keyId: {}", headers.key_id),
            );
        };

        let matched = canonicals.iter().any(|canonical| {
            ed25519::verify(
                &pub_key,
                REQUEST_DOMAIN,
                canonical.as_bytes(),
                &headers.signature,
            )
        });
        if !matched {
            return VerifyResult::reject(
                RejectReason::InvalidSignature,
                "Ed25519 request signature verification failed",
            );
        }

        // Stage 4: Post-auth atomic replay cache insertion
        let expires_at = now_sec
            .saturating_add(self.nonce_ttl_sec)
            .max(ts.saturating_add(self.max_skew_sec).saturating_add(1));

        {
            let mut st = self.state.lock();
            let key_len = st
                .by_key
                .get(&headers.key_id)
                .map(|b| b.len())
                .unwrap_or(0);
            if st.total_entries >= self.max_entries || key_len >= self.max_entries_per_key {
                self.prune_locked(&mut st, now_sec);
            }

            if let Some(bucket) = st.by_key.get_mut(&headers.key_id) {
                if let Some(&existing_exp) = bucket.get(&headers.nonce) {
                    if existing_exp > now_sec {
                        return VerifyResult::reject(
                            RejectReason::ReplayDetected,
                            format!("Duplicate nonce for keyId {}", headers.key_id),
                        );
                    }
                    bucket.insert(headers.nonce.clone(), expires_at);
                    return VerifyResult::ok();
                }
                if bucket.len() >= self.max_entries_per_key {
                    return VerifyResult::reject(
                        RejectReason::ReplayCacheFull,
                        format!(
                            "Per-key replay cache capacity ({}) reached for keyId {}",
                            self.max_entries_per_key, headers.key_id
                        ),
                    );
                }
            }
            if st.total_entries >= self.max_entries {
                return VerifyResult::reject(
                    RejectReason::ReplayCacheFull,
                    "Replay cache capacity reached",
                );
            }
            st.by_key
                .entry(headers.key_id.clone())
                .or_default()
                .insert(headers.nonce.clone(), expires_at);
            st.total_entries += 1;
        }

        if (self.accepted_counter.fetch_add(1, Ordering::Relaxed) + 1) & PERIODIC_PRUNE_MASK == 0 {
            let prev = self.last_prune_sec.load(Ordering::Relaxed);
            if now_sec > prev
                && self
                    .last_prune_sec
                    .compare_exchange(prev, now_sec, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                let mut st = self.state.lock();
                self.prune_locked(&mut st, now_sec);
            }
        }

        VerifyResult::ok()
    }

    pub fn size(&self) -> usize {
        self.state.lock().total_entries
    }

    fn prune_locked(&self, st: &mut ReplayState, now_sec: i64) {
        let mut removed = 0usize;
        st.by_key.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|_, exp| *exp > now_sec);
            removed += before - bucket.len();
            !bucket.is_empty()
        });
        st.total_entries = st.total_entries.saturating_sub(removed);
    }
}

fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
