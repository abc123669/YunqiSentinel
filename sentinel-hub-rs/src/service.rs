use crate::config::{set_owner_only_permissions, HubConfig, HUB_VERSION};
use crate::crypto::canonical_json::canonicalize_utf8;
use crate::crypto::ed25519::{
    self, decode_public_key_base64, derive_key_id, encode_public_key_base64, load_or_generate,
    random_bytes, random_nonce_b64url, LoadedKeyPair,
};
use crate::crypto::evidence::{self, verify_bundle};
use crate::crypto::intel_feed;
use crate::crypto::merkle_audit::{compute_entry_hash, MerkleAuditLog, GENESIS_PREV_HASH};
use crate::crypto::replay_guard::{
    RejectReason, ReplayGuard, DEFAULT_MAX_SKEW_SEC, DEFAULT_NONCE_TTL_SEC,
};
use crate::crypto::{constant_time_eq_str, sha256_hex};
use crate::db::HubDatabase;
use crate::error::{HubError, HubResult};
use crate::ipdb::feeds::ALL_FEEDS;
use crate::ipdb::ip_util::parse_ip_opt;
use crate::ipdb::service::{FeedRefreshStatus, IpIntelService};
use crate::models::{
    AnomalyAlert, ApiTokenRecord, AppealCase, AppealResolveRequest, AppealResolveResponse,
    AppealSubmitRequest, AuditEntriesResponse, AuditLogEntry, AuthKind, AuthPrincipal,
    BootstrapCredentials, CircuitBreakerVerdict, ConsistencyProofResponse, EnforcementAction,
    EnrollmentTokenRecord, EvasionSignalRow, EvasionTelemetryRequest, EvasionTelemetryResponse,
    EvidenceArtifact, EvidenceBundle, EvidenceTier, FederationReport, GovernanceRole,
    HubHealthResponse, IdentityNamespace, IncidentCategory, InclusionProofResponse,
    IntelFeedEntry, IpCategory, IpFeedInfo, IpFeedsResponse, IpRiskVerdict, PlayerIdentity,
    PlayerRiskLookupResponse, PunishmentPublishRequest, PunishmentRevokeRequest,
    PunishmentSyncEvent, ReportDetailResponse, ReportRecord, ReportStatus,
    ReportSubmissionRequest, ReportSubmissionResponse, ReviewVote, ServerInviteRequest,
    ServerInviteResponse, ServerNodeInfo, ServerRecord, ServerRegisterRequest,
    ServerRegisterResponse, Severity, SignedIntelFeed, SignedTreeHead, StoredAnomalyAlert,
    VerificationResult, VoteSubmissionRequest, VoteSubmissionResponse, WantedLevel,
};
use crate::risk::credibility::CredibilityGovernanceEngine;
use crate::risk::scoring::{AdjudicatedIncident, RiskScoringEngine};
use crate::sse::{
    SseEventBroker, EVT_ANOMALY_ALERT, EVT_APPEAL_UPDATED, EVT_PUNISHMENT_SYNCED,
    EVT_REPORT_CREATED, EVT_REVIEW_VOTED, EVT_SERVER_REGISTERED,
};
use axum::http::HeaderMap;
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};
use uuid::Uuid;

pub const REGISTER_POP_DOMAIN: &str = "YS-REGISTER-V1";
pub const VOTE_DOMAIN: &str = "YS-VOTE-V1";
pub const PUNISHMENT_DOMAIN: &str = "YS-PUNISHMENT-V1";
pub const REDACTED_ARTIFACT_CONTENT_JSON: &str =
    r#"{"redacted":"Sign in with Reviewer/Admin Bearer token to inspect raw forensic payload"}"#;
pub const REGISTER_REPLAY_MAX_ENTRIES: usize = 4_096;

const EVASION_TTL_SECONDS: i64 = 30 * 24 * 3600;
const INTEL_FEED_TTL_SECONDS: i64 = 24 * 3600;
const INTEL_FEED_CACHE_SECONDS: i64 = 60;
const INVITE_TTL_SECONDS: i64 = 7 * 24 * 3600;
const BOOTSTRAP_INVITE_TTL_SECONDS: i64 = 30 * 24 * 3600;
const COARSE_COORD_GRID: i32 = 256;
const APPEAL_TOKEN_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

struct AuditChainCursor {
    last_verified_seq: i64,
    last_verified_hash: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignableVote<'a> {
    vote_id: &'a str,
    report_id: &'a str,
    reviewer_key_id: &'a str,
    reviewer_cluster_id: &'a str,
    decision: &'a str,
    recommended_severity: &'a str,
    verified_tier: &'a str,
    rationale: &'a str,
    voted_at_epoch_sec: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignablePunishment<'a> {
    event_id: &'a str,
    server_key_id: &'a str,
    operator_cluster_id: &'a str,
    target: &'a PlayerIdentity,
    action: &'a str,
    reason: &'a str,
    bundle_sha256: &'a str,
    issued_at_epoch_sec: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_epoch_sec: Option<i64>,
}

pub struct HubGovernanceService {
    config: RwLock<HubConfig>,
    db: HubDatabase,
    hub_identity: LoadedKeyPair,
    audit_log: MerkleAuditLog,
    audit_lock: AsyncMutex<AuditChainCursor>,
    audit_chain_valid: AtomicBool,
    ip_intel: IpIntelService,
    risk_engine: RiskScoringEngine,
    credibility_engine: CredibilityGovernanceEngine,
    sse_broker: Arc<SseEventBroker>,
    replay_guard: ReplayGuard,
    register_replay_guard: ReplayGuard,
    register_proof_seen: SyncMutex<HashMap<String, i64>>,
    intel_feed_cache: AsyncMutex<Option<(i64, i64, SignedIntelFeed, String)>>,
    started_at_epoch_sec: i64,
    bootstrap_credentials: Option<BootstrapCredentials>,
}

impl HubGovernanceService {
    pub async fn new(
        config: HubConfig,
        sse_broker: Arc<SseEventBroker>,
    ) -> Result<Self, String> {
        let started_at_epoch_sec = now_epoch_sec();
        let hub_identity = load_or_generate(&config.key_file(), "hub", &config.key_passphrase)?;
        let db = HubDatabase::connect(&config).await?;

        let ip_intel = IpIntelService::new(
            config.ipdb_cache_dir(),
            config.github_mirror_prefix.clone(),
            config.enable_large_asn_feed,
        );
        ip_intel.load_from_cache_and_seed();

        let persisted_entries = db.load_all_audit_entries().await?;
        let audit_log = MerkleAuditLog::load(persisted_entries.clone())?;
        let cursor = if let Some(tail) = persisted_entries.last() {
            AuditChainCursor {
                last_verified_seq: tail.seq,
                last_verified_hash: tail.entry_hash.to_ascii_lowercase(),
            }
        } else {
            AuditChainCursor {
                last_verified_seq: -1,
                last_verified_hash: GENESIS_PREV_HASH.to_string(),
            }
        };

        let mut svc = Self {
            config: RwLock::new(config.clone()),
            db,
            hub_identity,
            audit_log,
            audit_lock: AsyncMutex::new(cursor),
            audit_chain_valid: AtomicBool::new(true),
            ip_intel,
            risk_engine: RiskScoringEngine::default(),
            credibility_engine: CredibilityGovernanceEngine::default(),
            sse_broker,
            replay_guard: ReplayGuard::default(),
            register_replay_guard: ReplayGuard::new(
                DEFAULT_MAX_SKEW_SEC,
                DEFAULT_NONCE_TTL_SEC,
                REGISTER_REPLAY_MAX_ENTRIES,
                REGISTER_REPLAY_MAX_ENTRIES,
            ),
            register_proof_seen: SyncMutex::new(HashMap::new()),
            intel_feed_cache: AsyncMutex::new(None),
            started_at_epoch_sec,
            bootstrap_credentials: None,
        };

        if persisted_entries.is_empty() {
            let genesis_payload = json!({
                "hubName": config.hub_name,
                "hubKeyId": svc.hub_identity.key_id,
                "version": HUB_VERSION
            });
            svc.append_audit_entry(
                &svc.hub_identity.key_id.clone(),
                "HUB_INITIALIZED",
                &sha256_hex(svc.hub_identity.key_id.as_bytes()),
                &genesis_payload,
            )
            .await
            .map_err(|e| e.message)?;
        }

        svc.bootstrap_credentials = svc
            .bootstrap_if_first_run()
            .await
            .map_err(|e| e.message)?;
        let _ = svc.purge_expired_evasion_signals().await;
        Ok(svc)
    }

    pub fn config(&self) -> HubConfig {
        self.config.read().clone()
    }

    pub fn update_effective_port(&self, bound_port: u16) {
        let mut guard = self.config.write();
        *guard = guard.with_effective_port(bound_port);
    }

    pub fn hub_key_id(&self) -> &str {
        &self.hub_identity.key_id
    }

    pub fn hub_public_key_base64(&self) -> &str {
        &self.hub_identity.public_key_base64
    }

    pub fn sse_broker(&self) -> &Arc<SseEventBroker> {
        &self.sse_broker
    }

    pub fn replay_guard(&self) -> &ReplayGuard {
        &self.replay_guard
    }

    pub fn register_replay_guard(&self) -> &ReplayGuard {
        &self.register_replay_guard
    }

    pub fn ip_intel(&self) -> &IpIntelService {
        &self.ip_intel
    }

    pub fn database(&self) -> &HubDatabase {
        &self.db
    }

    pub fn bootstrap_credentials(&self) -> Option<&BootstrapCredentials> {
        self.bootstrap_credentials.as_ref()
    }

    // ---- Bootstrap & Token Management ----

    async fn bootstrap_if_first_run(&self) -> HubResult<Option<BootstrapCredentials>> {
        if self.db.count_api_tokens().await? > 0 {
            return Ok(None);
        }
        let now = now_epoch_sec();
        let owner_token = format!("ys_owner_{}", random_nonce_b64url(24));
        let reviewer_token = format!("ys_rev_{}", random_nonce_b64url(24));
        let enroll_token = format!("ys_join_{}", random_nonce_b64url(24));
        let reviewer_key_id = format!("rev_{}", &sha256_hex(reviewer_token.as_bytes())[..12]);

        self.db
            .insert_api_token(&ApiTokenRecord {
                token_hash: sha256_hex(owner_token.as_bytes()),
                role: GovernanceRole::Owner,
                actor_key_id: self.hub_identity.key_id.clone(),
                cluster_id: "hub-steward-council".to_string(),
                display_name: "Hub Owner".to_string(),
                created_at_epoch_sec: now,
            })
            .await?;

        self.db
            .insert_api_token(&ApiTokenRecord {
                token_hash: sha256_hex(reviewer_token.as_bytes()),
                role: GovernanceRole::Reviewer,
                actor_key_id: reviewer_key_id,
                cluster_id: "independent-review-council".to_string(),
                display_name: "Bootstrap Reviewer".to_string(),
                created_at_epoch_sec: now,
            })
            .await?;

        self.db
            .insert_enrollment_token(&EnrollmentTokenRecord {
                token_hash: sha256_hex(enroll_token.as_bytes()),
                server_name: "Primary-Server".to_string(),
                operator_cluster_id: "cluster-primary".to_string(),
                role: GovernanceRole::MemberServer,
                used: false,
                expires_at_epoch_sec: now + BOOTSTRAP_INVITE_TTL_SECONDS,
                created_at_epoch_sec: now,
            })
            .await?;

        let creds = BootstrapCredentials {
            hub_key_id: self.hub_identity.key_id.clone(),
            hub_public_key_base64: self.hub_identity.public_key_base64.clone(),
            owner_token,
            reviewer_token,
            initial_enrollment_token: enroll_token,
            initial_server_name: "Primary-Server".to_string(),
            initial_cluster_id: "cluster-primary".to_string(),
        };
        self.write_and_print_bootstrap_credentials(&creds);
        Ok(Some(creds))
    }

    pub async fn issue_api_token(
        &self,
        role: GovernanceRole,
        actor_key_id: &str,
        cluster_id: &str,
        display_name: &str,
    ) -> HubResult<String> {
        let prefix = match role {
            GovernanceRole::Owner => "ys_owner_",
            GovernanceRole::Steward => "ys_steward_",
            GovernanceRole::Reviewer => "ys_rev_",
            GovernanceRole::Moderator => "ys_mod_",
            GovernanceRole::MemberServer => "ys_srv_",
            GovernanceRole::Readonly => "ys_ro_",
        };
        let raw_token = format!("{prefix}{}", random_nonce_b64url(24));
        let token_hash = sha256_hex(raw_token.as_bytes());
        let actor = if actor_key_id.trim().is_empty() {
            format!("actor_{}", &token_hash[..12])
        } else {
            actor_key_id.trim().to_string()
        };
        let cluster = if cluster_id.trim().is_empty() {
            "independent-review-council".to_string()
        } else {
            cluster_id.trim().to_string()
        };
        let display = if display_name.trim().is_empty() {
            role.as_str().to_string()
        } else {
            display_name.trim().to_string()
        };

        self.db
            .insert_api_token(&ApiTokenRecord {
                token_hash,
                role,
                actor_key_id: actor,
                cluster_id: cluster,
                display_name: display,
                created_at_epoch_sec: now_epoch_sec(),
            })
            .await?;
        Ok(raw_token)
    }

    fn write_and_print_bootstrap_credentials(&self, creds: &BootstrapCredentials) {
        let cfg = self.config();
        let content = format!(
            "======================================================================\n\
             YunqiSentinel Federation Hub - Bootstrap Credentials (SAVE SECURELY!)\n\
             ======================================================================\n\
             Hub Name        : {}\n\
             Hub Key ID      : {}\n\
             Hub Public Key  : {}\n\n\
             [Owner Bearer Token - Full Admin / Steward / WebUI Sign-In]\n\
             {}\n\n\
             [Independent Reviewer Bearer Token - Review & Appeal Adjudication]\n\
             {}\n\n\
             [Initial Server Enrollment Token - 1-Line Join Command]\n\
             Token   : {}\n\
             Command : /ys join {} {}\n\
             ======================================================================\n\
             NOTE: Only SHA-256 hashes of these tokens are stored in the Hub DB.\n",
            cfg.hub_name,
            creds.hub_key_id,
            creds.hub_public_key_base64,
            creds.owner_token,
            creds.reviewer_token,
            creds.initial_enrollment_token,
            cfg.public_url,
            creds.initial_enrollment_token,
        );
        let file = cfg.bootstrap_credentials_file();
        if let Err(e) = fs::write(&file, &content) {
            warn!("Could not write bootstrap credentials file: {e}");
        } else {
            set_owner_only_permissions(&file);
        }
        println!("{content}");
    }

    // ---- Auth Helpers ----

    pub async fn authenticate_bearer_token(&self, raw_token: &str) -> HubResult<Option<AuthPrincipal>> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let hash = sha256_hex(trimmed.as_bytes());
        Ok(self.db.find_api_token_by_hash(&hash).await?.map(|rec| AuthPrincipal {
            kind: AuthKind::BearerToken,
            role: rec.role,
            actor_key_id: rec.actor_key_id,
            cluster_id: rec.cluster_id,
            display_name: rec.display_name,
            server_node: None,
        }))
    }

    pub async fn lookup_server_public_key(&self, key_id: &str) -> HubResult<Option<[u8; 32]>> {
        let trimmed = key_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let Some(rec) = self.db.find_server_by_key_id(trimmed).await? else {
            return Ok(None);
        };
        if is_server_permanently_revoked(&rec) {
            return Ok(None);
        }
        Ok(decode_public_key_base64(&rec.info.public_key_base64).ok())
    }

    pub async fn is_server_permanently_revoked_by_id(&self, key_id: &str) -> HubResult<bool> {
        let trimmed = key_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        Ok(self
            .db
            .find_server_by_key_id(trimmed)
            .await?
            .map(|r| is_server_permanently_revoked(&r))
            .unwrap_or(false))
    }

    pub async fn resolve_server_principal(&self, key_id: &str) -> HubResult<Option<AuthPrincipal>> {
        let Some(rec) = self.db.find_server_by_key_id(key_id).await? else {
            return Ok(None);
        };
        if is_server_permanently_revoked(&rec) {
            return Err(HubError::forbidden("Server key revoked"));
        }
        self.db
            .update_server_last_seen(key_id, now_epoch_sec())
            .await;
        Ok(Some(AuthPrincipal {
            kind: AuthKind::Ed25519Server,
            role: rec.role,
            actor_key_id: rec.info.key_id.clone(),
            cluster_id: rec.info.operator_cluster_id.clone(),
            display_name: rec.info.server_name.clone(),
            server_node: Some(rec.info),
        }))
    }

    // ---- Health ----

    pub async fn get_health(&self) -> HubResult<HubHealthResponse> {
        let index = self.ip_intel.current_index();
        let loaded_ranges = (index.ipv4_cidr_count()
            + index.ipv6_cidr_count()
            + index.ipv4_asn_range_count()
            + index.ipv6_asn_range_count()) as i32;
        let cfg = self.config();
        let now = now_epoch_sec();
        Ok(HubHealthResponse {
            status: "OK".to_string(),
            version: HUB_VERSION.to_string(),
            hub_key_id: self.hub_identity.key_id.clone(),
            hub_name: cfg.hub_name,
            hub_public_key_base64: self.hub_identity.public_key_base64.clone(),
            tree_size: self.audit_log.tree_size(),
            root_hash_hex: self.audit_log.root_hash_hex(),
            connected_servers: self.db.count_servers().await?,
            open_reports: self.db.count_open_reports().await?,
            pending_appeals: self.db.count_pending_appeals().await?,
            ipdb_loaded_ranges: loaded_ranges,
            uptime_sec: (now - self.started_at_epoch_sec).max(0),
        })
    }

    // ---- Server Enrollment & Registration ----

    pub async fn list_servers(&self) -> HubResult<Vec<ServerNodeInfo>> {
        let recs = self.db.list_server_records().await?;
        Ok(recs.into_iter().map(|r| r.info).collect())
    }

    pub async fn create_server_invite(
        &self,
        caller: &AuthPrincipal,
        req: ServerInviteRequest,
    ) -> HubResult<ServerInviteResponse> {
        require_role(caller, GovernanceRole::Steward)?;
        let server_name = req
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Member-Server")
            .to_string();
        let cluster_id = req
            .operator_cluster_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("cluster-{}", &Uuid::new_v4().to_string()[..8]));
        let role = req.role.unwrap_or(GovernanceRole::MemberServer);
        if role == GovernanceRole::Owner {
            return Err(HubError::forbidden(
                "Cannot mint server enrollment tokens with OWNER role",
            ));
        }
        if role == GovernanceRole::Steward && caller.role != GovernanceRole::Owner {
            return Err(HubError::forbidden("Only OWNER may enroll STEWARD nodes"));
        }

        let now = now_epoch_sec();
        let raw_token = format!("ys_join_{}", random_nonce_b64url(24));
        self.db
            .insert_enrollment_token(&EnrollmentTokenRecord {
                token_hash: sha256_hex(raw_token.as_bytes()),
                server_name,
                operator_cluster_id: cluster_id,
                role,
                used: false,
                expires_at_epoch_sec: now + INVITE_TTL_SECONDS,
                created_at_epoch_sec: now,
            })
            .await?;

        let hub_url = self.config().public_url;
        let one_line = format!("/ys join {hub_url} {raw_token}");
        Ok(ServerInviteResponse {
            enrollment_token: raw_token,
            one_line_join_command: one_line,
            hub_url,
        })
    }

    pub async fn register_server(
        &self,
        req: ServerRegisterRequest,
        bearer_caller: Option<&AuthPrincipal>,
        method: &str,
        candidate_paths: &[String],
        raw_body: &[u8],
        headers: &HeaderMap,
    ) -> HubResult<ServerRegisterResponse> {
        let pub_b64_raw = req
            .public_key_base64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::bad_request("publicKeyBase64 is required"))?;

        let server_raw_pub = decode_public_key_base64(pub_b64_raw)
            .map_err(|e| HubError::bad_request(format!("Invalid Ed25519 publicKeyBase64: {e}")))?;
        let canonical_pub_b64 = encode_public_key_base64(&server_raw_pub);

        let effective_key_id = match req.key_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => derive_key_id(&server_raw_pub, "srv").map_err(HubError::bad_request)?,
            Some(kid) => {
                let sep = kid.find('_').ok_or_else(|| {
                    HubError::bad_request("Invalid keyId format (expected '<prefix>_<16hex>')")
                })?;
                if sep == 0 {
                    return Err(HubError::bad_request(
                        "Invalid keyId format (expected '<prefix>_<16hex>')",
                    ));
                }
                let prefix = &kid[..sep];
                if prefix.eq_ignore_ascii_case("hub") {
                    return Err(HubError::bad_request(
                        "Key ID prefix 'hub_' is reserved for Hub identity keys",
                    ));
                }
                let expected = derive_key_id(&server_raw_pub, prefix).map_err(HubError::bad_request)?;
                if expected != kid {
                    return Err(HubError::bad_request(format!(
                        "keyId does not match publicKeyBase64 fingerprint (expected {expected})"
                    )));
                }
                kid.to_string()
            }
        };

        // STEP 1: Validate authorization BEFORE replay checks (prevents unauth cache poisoning)
        let now = now_epoch_sec();
        let enroll_token_opt = req
            .enrollment_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let enrollment_token_hash = if let Some(tok) = enroll_token_opt {
            let h = sha256_hex(tok.as_bytes());
            if self.db.peek_valid_enrollment_token(&h, now).await?.is_none() {
                return Err(HubError::unauthorized(
                    "Invalid, expired, or already-used enrollment token",
                ));
            }
            Some(h)
        } else if bearer_caller.is_some_and(|b| b.role.is_at_least(GovernanceRole::Steward)) {
            None
        } else {
            return Err(HubError::unauthorized(
                "Valid enrollmentToken or STEWARD/OWNER Bearer token is required",
            ));
        };

        let existing_opt = self.db.find_server_by_key_id(&effective_key_id).await?;
        if existing_opt
            .as_ref()
            .is_some_and(is_server_permanently_revoked)
        {
            return Err(HubError::forbidden("Server key revoked"));
        }

        // STEP 2: Verify Proof-of-Possession via dedicated register_replay_guard or proofSignature
        let mut pop_verified = false;
        let has_signed_headers = headers.contains_key("x-ys-signature");
        if has_signed_headers {
            let res = self.register_replay_guard.verify_headers_any_path(
                method,
                candidate_paths,
                raw_body,
                headers,
                |id| {
                    if id == effective_key_id {
                        Some(server_raw_pub)
                    } else {
                        None
                    }
                },
            );
            if !res.accepted {
                return Err(match res.reason {
                    RejectReason::ReplayDetected => HubError::conflict(format!(
                        "Registration request replay detected: {}",
                        res.detail
                    )),
                    RejectReason::ReplayCacheFull => {
                        HubError::too_many_requests("Registration replay cache capacity reached")
                    }
                    _ => HubError::unauthorized(format!(
                        "Ed25519 Proof-of-Possession header verification failed: {}",
                        res.detail
                    )),
                });
            }
            pop_verified = true;
        } else if let Some(proof_sig) = req
            .proof_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let proof_ts = req.proof_timestamp_sec.ok_or_else(|| {
                HubError::unauthorized("proofTimestampSec is required with proofSignature")
            })?;
            let skew = (now - proof_ts).abs();
            if skew > DEFAULT_MAX_SKEW_SEC {
                return Err(HubError::unauthorized(format!(
                    "proofTimestampSec skew {skew}s exceeds ±{DEFAULT_MAX_SKEW_SEC}s"
                )));
            }
            let token_part = enroll_token_opt.unwrap_or("");
            let payload_kid = format!("{effective_key_id}|{token_part}|{proof_ts}");
            let payload_pub = format!("{canonical_pub_b64}|{token_part}|{proof_ts}");
            pop_verified = ed25519::verify(
                &server_raw_pub,
                REGISTER_POP_DOMAIN,
                payload_kid.as_bytes(),
                proof_sig,
            ) || ed25519::verify(
                &server_raw_pub,
                REGISTER_POP_DOMAIN,
                payload_pub.as_bytes(),
                proof_sig,
            );
            if !pop_verified {
                return Err(HubError::unauthorized(
                    "Invalid Ed25519 Proof-of-Possession signature",
                ));
            }
            self.record_register_proof_replay_or_err(&effective_key_id, proof_ts, proof_sig, now)?;
        }

        if !pop_verified {
            return Err(HubError::unauthorized(
                "Ed25519 Proof-of-Possession signature (X-YS-* headers or proofSignature) is required",
            ));
        }

        // STEP 3: Atomically consume single-use enrollment token ONLY after auth & PoP succeed
        let consumed_invite = if let Some(ref hash) = enrollment_token_hash {
            Some(
                self.db
                    .consume_enrollment_token(hash, now)
                    .await?
                    .ok_or_else(|| {
                        HubError::unauthorized("Invalid, expired, or already-used enrollment token")
                    })?,
            )
        } else {
            None
        };

        let submitted_name = req.server_name.as_deref().unwrap_or("").trim();
        let adopt_invite_name =
            submitted_name.is_empty() || submitted_name.eq_ignore_ascii_case("MyMinecraftServer");
        let invite_name = consumed_invite.as_ref().map(|i| i.server_name.as_str());
        let server_name = if adopt_invite_name {
            first_non_blank(invite_name, Some(submitted_name), &effective_key_id)
        } else {
            submitted_name.to_string()
        };
        let cluster_id = if let Some(ref inv) = consumed_invite {
            first_non_blank(
                Some(inv.operator_cluster_id.as_str()),
                req.operator_cluster_id.as_deref(),
                &effective_key_id,
            )
        } else {
            first_non_blank(
                req.operator_cluster_id.as_deref(),
                Some(&effective_key_id),
                &effective_key_id,
            )
        };
        let role = consumed_invite
            .as_ref()
            .map(|i| i.role)
            .unwrap_or(GovernanceRole::MemberServer);
        let is_steward = role.is_at_least(GovernanceRole::Steward);

        let platform = first_non_blank(req.platform.as_deref(), Some("Paper"), "Paper");
        let platform_version =
            first_non_blank(req.platform_version.as_deref(), Some("1.21.x"), "1.21.x");
        let plugin_version =
            first_non_blank(req.plugin_version.as_deref(), Some(HUB_VERSION), HUB_VERSION);

        let record = if let Some(prev) = existing_opt {
            ServerRecord {
                info: ServerNodeInfo {
                    key_id: effective_key_id.clone(),
                    server_name,
                    operator_cluster_id: prev.info.operator_cluster_id.clone(),
                    public_key_base64: canonical_pub_b64,
                    platform: platform.clone(),
                    platform_version,
                    plugin_version,
                    credibility_score: prev.info.credibility_score,
                    appeal_survival_rate: prev.info.appeal_survival_rate,
                    slashed: prev.info.slashed,
                    steward: prev.info.steward || is_steward,
                    registered_at_epoch_sec: prev.info.registered_at_epoch_sec,
                    last_seen_epoch_sec: now,
                },
                ..prev
            }
        } else {
            let initial_cred = if is_steward { 0.85 } else { 0.60 };
            ServerRecord {
                info: ServerNodeInfo {
                    key_id: effective_key_id.clone(),
                    server_name,
                    operator_cluster_id: cluster_id,
                    public_key_base64: canonical_pub_b64,
                    platform: platform.clone(),
                    platform_version,
                    plugin_version,
                    credibility_score: initial_cred,
                    appeal_survival_rate: 1.0,
                    slashed: false,
                    steward: is_steward,
                    registered_at_epoch_sec: now,
                    last_seen_epoch_sec: now,
                },
                upheld_appeals: 0,
                overturned_appeals: 0,
                total_adjudicated: 0,
                rejected_reports: 0,
                total_reports: 0,
                slash_factor: 1.0,
                role,
            }
        };

        self.db.upsert_server(&record).await?;

        self.append_audit_entry(
            &effective_key_id,
            "SERVER_REGISTERED",
            &sha256_hex(effective_key_id.as_bytes()),
            &json!({
                "keyId": effective_key_id,
                "operatorClusterId": record.info.operator_cluster_id,
                "platform": platform,
                "steward": record.info.steward
            }),
        )
        .await?;

        self.sse_broker.broadcast(
            EVT_SERVER_REGISTERED,
            &json!({
                "keyId": effective_key_id,
                "serverName": record.info.server_name,
                "operatorClusterId": record.info.operator_cluster_id,
                "platform": platform,
                "steward": record.info.steward
            }),
        );

        let sth = self.issue_signed_tree_head()?;
        let cfg = self.config();
        Ok(ServerRegisterResponse {
            server: record.info,
            hub_key_id: self.hub_identity.key_id.clone(),
            hub_name: cfg.hub_name,
            hub_public_key_base64: self.hub_identity.public_key_base64.clone(),
            sth,
        })
    }

    // ---- Reports & Signed Evidence Bundles ----

    pub async fn list_reports(
        &self,
        status_filter: Option<ReportStatus>,
        target_filter: Option<&str>,
        limit: i32,
    ) -> HubResult<Vec<FederationReport>> {
        self.db.list_reports(status_filter, target_filter, limit).await
    }

    pub async fn submit_report(
        &self,
        caller: &AuthPrincipal,
        req: ReportSubmissionRequest,
    ) -> HubResult<ReportSubmissionResponse> {
        require_role(caller, GovernanceRole::MemberServer)?;

        let bundle = req.bundle;
        let target = req
            .target
            .or_else(|| bundle.as_ref().and_then(|b| b.subject.clone()))
            .ok_or_else(|| HubError::bad_request("target identity is required"))?
            .normalized();

        let reporter = req
            .reporter
            .map(PlayerIdentity::normalized)
            .unwrap_or_else(|| PlayerIdentity {
                namespace: IdentityNamespace::OfflineLocal,
                uuid: caller.actor_key_id.to_ascii_lowercase(),
                username: caller.display_name.clone(),
                local_server_id: caller.actor_key_id.clone(),
            });

        let category = req
            .category
            .or_else(|| bundle.as_ref().and_then(|b| b.category))
            .unwrap_or(IncidentCategory::Other);
        let severity = req
            .severity
            .or_else(|| bundle.as_ref().and_then(|b| b.proposed_severity))
            .unwrap_or(Severity::Moderate);
        let requested_tier = req
            .evidence_tier
            .or_else(|| bundle.as_ref().and_then(|b| b.evidence_tier))
            .unwrap_or(EvidenceTier::E0Assertion);
        let target_is_privileged = req
            .target_is_privileged
            .unwrap_or_else(|| bundle.as_ref().is_some_and(|b| b.target_is_privileged));
        let reason = first_non_blank(
            req.reason.as_deref(),
            bundle.as_ref().map(|b| b.summary.as_str()),
            "Incident report submitted",
        );

        let report_id = req
            .report_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("rpt_{}", &Uuid::new_v4().simple().to_string()[..16]));

        if self.db.find_report_by_id(&report_id).await?.is_some() {
            return Err(HubError::conflict(format!("Duplicate reportId: {report_id}")));
        }

        // Strict origin binding: signed EvidenceBundles may ONLY be submitted by the authenticated Ed25519 owner!
        let server_key_id = if let Some(ref b) = bundle {
            let b_kid = b.server_key_id.trim();
            if b_kid.is_empty() {
                return Err(HubError::bad_request(
                    "EvidenceBundle serverKeyId is required",
                ));
            }
            if caller.kind != AuthKind::Ed25519Server || caller.actor_key_id != b_kid {
                return Err(HubError::forbidden(
                    "Authenticated Ed25519 server keyId must match EvidenceBundle serverKeyId",
                ));
            }
            b_kid.to_string()
        } else {
            caller.actor_key_id.clone()
        };

        let server_rec_opt = self.db.find_server_by_key_id(&server_key_id).await?;
        let operator_cluster_id = server_rec_opt
            .as_ref()
            .map(|s| s.info.operator_cluster_id.clone())
            .unwrap_or_else(|| caller.cluster_id.clone());
        let server_credibility = server_rec_opt
            .as_ref()
            .map(|s| s.info.credibility_score)
            .unwrap_or(0.60);

        let (verification, bundle_id, bundle_sha256, tier) = if let Some(ref b) = bundle {
            let signing_server = server_rec_opt.as_ref().ok_or_else(|| {
                HubError::bad_request(format!(
                    "Bundle serverKeyId is not a registered server: {server_key_id}"
                ))
            })?;
            let pub_key = decode_public_key_base64(&signing_server.info.public_key_base64)
                .map_err(HubError::internal)?;
            let ver = verify_bundle(b, Some(&pub_key));
            if !ver.valid {
                let breaker = self
                    .trigger_tamper_circuit_breaker(caller, signing_server, &ver.reason)
                    .await?;
                let mut extra = Map::new();
                extra.insert(
                    "verification".to_string(),
                    serde_json::to_value(&ver).unwrap_or(Value::Null),
                );
                extra.insert(
                    "circuitBreakerTriggered".to_string(),
                    Value::Bool(breaker.triggered),
                );
                extra.insert(
                    "circuitBreaker".to_string(),
                    serde_json::to_value(&breaker).unwrap_or(Value::Null),
                );
                return Err(HubError::bad_request_extra(
                    format!("Tampered or invalid EvidenceBundle rejected: {}", ver.reason),
                    extra,
                ));
            }
            if let Some(ref subj) = b.subject
                && subj.canonical_key() != target.canonical_key()
            {
                return Err(HubError::bad_request(
                    "EvidenceBundle subject does not match report target",
                ));
            }

            let bid = if b.bundle_id.trim().is_empty() {
                format!("bnd_{}", &Uuid::new_v4().simple().to_string()[..16])
            } else {
                b.bundle_id.trim().to_string()
            };
            let bsha = ver.bundle_sha256.clone();
            self.db
                .insert_evidence_bundle(&bid, &bsha, &server_key_id, b, true, now_epoch_sec())
                .await?;
            let capped_tier = if requested_tier == EvidenceTier::E0Assertion
                || !Self::has_target_evidence(b, &target)
            {
                EvidenceTier::E0Assertion
            } else {
                EvidenceTier::E1Telemetry
            };
            (ver, bid, bsha, capped_tier)
        } else {
            (
                VerificationResult::invalid("No EvidenceBundle attached (E0 assertion)", ""),
                String::new(),
                String::new(),
                EvidenceTier::E0Assertion,
            )
        };

        let recusal = self.credibility_engine.check_conflict_of_interest(
            &operator_cluster_id,
            req.target_affiliation_cluster_id.as_deref(),
            target_is_privileged,
        );
        let rival_conflict = req.rival_cluster.unwrap_or(false);
        let escalate_to_steward = recusal.escalate_to_stewards || rival_conflict;
        let requires_steward = escalate_to_steward || target_is_privileged;
        let initial_status = if escalate_to_steward {
            ReportStatus::EscalatedSteward
        } else {
            ReportStatus::Open
        };

        let now = now_epoch_sec();
        let appeal_token = generate_appeal_token();

        let mut report = FederationReport {
            report_id: report_id.clone(),
            server_key_id: server_key_id.clone(),
            operator_cluster_id: operator_cluster_id.clone(),
            reporter,
            target: target.clone(),
            target_is_privileged,
            category,
            severity,
            evidence_tier: tier,
            reason: reason.clone(),
            bundle_id,
            bundle_sha256: bundle_sha256.clone(),
            status: initial_status,
            created_at_epoch_sec: now,
            updated_at_epoch_sec: now,
            corroborating_clusters: 1,
        };

        self.db
            .insert_report(&ReportRecord {
                report: report.clone(),
                appeal_token: appeal_token.clone(),
                server_credibility_at_time: server_credibility,
                requires_steward,
                prior_status: None,
            })
            .await?;

        let clusters = self
            .db
            .count_distinct_active_clusters_for_target(&target.canonical_key())
            .await?
            .max(1);
        if clusters > 1 {
            self.db
                .update_corroborating_clusters_for_target(&target.canonical_key(), clusters, now)
                .await?;
            report.corroborating_clusters = clusters;
            report.updated_at_epoch_sec = now;
        }

        if let Some(mut s) = server_rec_opt {
            s.info.last_seen_epoch_sec = now;
            s.total_reports += 1;
            self.db.upsert_server(&s).await?;
        }

        self.append_audit_entry(
            &server_key_id,
            "EVIDENCE_SUBMIT",
            &sha256_hex(target.canonical_key().as_bytes()),
            &json!({
                "reportId": report_id,
                "serverKeyId": server_key_id,
                "operatorClusterId": operator_cluster_id,
                "category": category.as_str(),
                "severity": severity.as_str(),
                "evidenceTier": tier.as_str(),
                "bundleSha256": bundle_sha256,
                "status": initial_status.as_str(),
                "targetIsPrivileged": target_is_privileged
            }),
        )
        .await?;

        let target_name = if target.username.is_empty() {
            &target.uuid
        } else {
            &target.username
        };
        self.sse_broker.broadcast(
            EVT_REPORT_CREATED,
            &json!({
                "reportId": report_id,
                "serverKeyId": server_key_id,
                "operatorClusterId": operator_cluster_id,
                "targetName": target_name,
                "category": category.as_str(),
                "severity": severity.as_str(),
                "evidenceTier": tier.as_str(),
                "status": initial_status.as_str(),
                "reason": reason
            }),
        );

        Ok(ReportSubmissionResponse {
            report,
            appeal_token,
            verification,
            escalated_to_steward: escalate_to_steward,
        })
    }

    pub async fn get_report_detail(
        &self,
        report_id: &str,
        authenticated: bool,
    ) -> HubResult<ReportDetailResponse> {
        let rec = self
            .db
            .find_report_by_id(report_id)
            .await?
            .ok_or_else(|| HubError::not_found(format!("Report not found: {report_id}")))?;
        let report = rec.report;
        let bundle = self.db.find_evidence_bundle_by_id(&report.bundle_id).await?;
        let votes = self.db.list_votes_for_report(report_id).await?;

        let verification = if let Some(ref b) = bundle {
            let pub_opt = self
                .db
                .find_server_by_key_id(&b.server_key_id)
                .await?
                .and_then(|s| decode_public_key_base64(&s.info.public_key_base64).ok());
            verify_bundle(b, pub_opt.as_ref())
        } else {
            VerificationResult::invalid("No signed evidence bundle attached", &report.bundle_sha256)
        };

        let response_bundle = match bundle {
            Some(b) if !authenticated => Some(redact_bundle_artifacts(&b)),
            other => other,
        };

        Ok(ReportDetailResponse {
            report,
            bundle: response_bundle,
            votes,
            verification,
        })
    }

    pub async fn vote_on_report(
        &self,
        caller: &AuthPrincipal,
        report_id: &str,
        req: VoteSubmissionRequest,
    ) -> HubResult<VoteSubmissionResponse> {
        require_role(caller, GovernanceRole::Reviewer)?;
        let decision = req
            .decision
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HubError::bad_request("decision (CONFIRM | REJECT | ESCALATE) is required")
            })?;
        if decision != "CONFIRM" && decision != "REJECT" && decision != "ESCALATE" {
            return Err(HubError::bad_request(
                "Invalid decision: must be CONFIRM, REJECT, or ESCALATE",
            ));
        }

        let record = self
            .db
            .find_report_by_id(report_id)
            .await?
            .ok_or_else(|| HubError::not_found(format!("Report not found: {report_id}")))?;
        let report = &record.report;

        // Hard conflict-of-interest recusal
        if caller
            .cluster_id
            .eq_ignore_ascii_case(&report.operator_cluster_id)
            || caller
                .actor_key_id
                .eq_ignore_ascii_case(&report.server_key_id)
        {
            return Err(HubError::forbidden(format!(
                "Conflict of Interest: reviewer from cluster '{}' is strictly recused from voting on reports submitted by their own cluster.",
                caller.cluster_id
            )));
        }

        if (report.status == ReportStatus::EscalatedSteward
            || record.requires_steward
            || report.target_is_privileged)
            && !caller.role.is_at_least(GovernanceRole::Steward)
        {
            return Err(HubError::forbidden(
                "Escalated or privileged-target reports require independent STEWARD or OWNER governance authority.",
            ));
        }

        if report.status == ReportStatus::Appealed {
            return Err(HubError::conflict("Resolve the pending appeal before voting"));
        }
        if report.status == ReportStatus::Overturned {
            return Err(HubError::conflict(
                "Cannot vote on an already overturned report",
            ));
        }
        if self
            .db
            .has_reviewer_voted(report_id, &caller.actor_key_id)
            .await?
        {
            return Err(HubError::conflict(format!(
                "Reviewer {} has already voted on report {report_id}",
                caller.actor_key_id
            )));
        }

        let rec_severity = req.recommended_severity.unwrap_or(report.severity);
        let verified_tier = req.verified_tier.unwrap_or_else(|| {
            if report.bundle_id.trim().is_empty() {
                report.evidence_tier
            } else {
                EvidenceTier::E2PeerVerified
            }
        });
        let rationale = req.rationale.unwrap_or_default().trim().to_string();
        let now = now_epoch_sec();
        let vote_id = format!("vot_{}", &Uuid::new_v4().simple().to_string()[..16]);

        let signable = SignableVote {
            vote_id: &vote_id,
            report_id,
            reviewer_key_id: &caller.actor_key_id,
            reviewer_cluster_id: &caller.cluster_id,
            decision: &decision,
            recommended_severity: rec_severity.as_str(),
            verified_tier: verified_tier.as_str(),
            rationale: &rationale,
            voted_at_epoch_sec: now,
        };
        let canonical = canonicalize_utf8(&signable).map_err(HubError::internal)?;
        let vote_sig = ed25519::sign(&self.hub_identity.key_pair, VOTE_DOMAIN, &canonical)
            .map_err(HubError::internal)?;

        let vote = ReviewVote {
            vote_id: vote_id.clone(),
            report_id: report_id.to_string(),
            reviewer_key_id: caller.actor_key_id.clone(),
            reviewer_cluster_id: caller.cluster_id.clone(),
            decision: decision.clone(),
            recommended_severity: rec_severity,
            verified_tier,
            rationale,
            voted_at_epoch_sec: now,
            signature: vote_sig,
        };
        self.db.insert_review_vote(&vote).await?;

        let all_votes = self.db.list_votes_for_report(report_id).await?;
        let mut confirm_reviewers = HashSet::new();
        let mut reject_reviewers = HashSet::new();
        for v in &all_votes {
            if v.decision.eq_ignore_ascii_case("CONFIRM") {
                confirm_reviewers.insert(v.reviewer_key_id.clone());
            } else if v.decision.eq_ignore_ascii_case("REJECT") {
                reject_reviewers.insert(v.reviewer_key_id.clone());
            }
        }

        let mut new_status = report.status;
        let mut new_severity = report.severity;
        let mut new_tier = report.evidence_tier;
        let mut next_requires_steward = record.requires_steward;
        let required = self.config().review_quorum as usize;

        if decision == "ESCALATE" {
            new_status = ReportStatus::EscalatedSteward;
            next_requires_steward = true;
        } else if decision == "CONFIRM" {
            if confirm_reviewers.len() >= required
                || caller.role.is_at_least(GovernanceRole::Steward)
            {
                new_status = ReportStatus::Confirmed;
                new_severity = rec_severity;
                new_tier = if !self.has_stored_evidence(report).await? {
                    EvidenceTier::E0Assertion
                } else if verified_tier == EvidenceTier::E3Corroborated
                    && self.has_independent_confirmation(report).await?
                {
                    EvidenceTier::E3Corroborated
                } else {
                    EvidenceTier::E2PeerVerified
                };
            } else {
                new_status = ReportStatus::UnderReview;
            }
        } else if decision == "REJECT" {
            if reject_reviewers.len() >= required
                || caller.role.is_at_least(GovernanceRole::Steward)
            {
                new_status = ReportStatus::Rejected;
                self.record_rejected_report_on_server(&report.server_key_id)
                    .await?;
            } else {
                new_status = ReportStatus::UnderReview;
            }
        }

        self.db
            .update_report_state_with_governance(
                report_id,
                new_status,
                new_severity,
                new_tier,
                next_requires_steward,
                record.prior_status,
                now,
            )
            .await?;

        let active_clusters = self
            .db
            .count_distinct_active_clusters_for_target(&report.target.canonical_key())
            .await?;
        if active_clusters > 0 {
            self.db
                .update_corroborating_clusters_for_target(
                    &report.target.canonical_key(),
                    active_clusters,
                    now,
                )
                .await?;
        }

        let updated_report = self
            .db
            .find_report_by_id(report_id)
            .await?
            .map(|r| r.report)
            .unwrap_or_else(|| report.clone());

        self.append_audit_entry(
            &caller.actor_key_id,
            "REVIEW_VOTE",
            &sha256_hex(report.target.canonical_key().as_bytes()),
            &json!({
                "voteId": vote_id,
                "reportId": report_id,
                "reviewerKeyId": caller.actor_key_id,
                "reviewerClusterId": caller.cluster_id,
                "decision": decision,
                "newStatus": new_status.as_str(),
                "newTier": new_tier.as_str()
            }),
        )
        .await?;

        self.sse_broker.broadcast(
            EVT_REVIEW_VOTED,
            &json!({
                "voteId": vote_id,
                "reportId": report_id,
                "decision": decision,
                "status": new_status.as_str(),
                "evidenceTier": new_tier.as_str(),
                "reviewerKeyId": caller.actor_key_id
            }),
        );

        Ok(VoteSubmissionResponse {
            vote,
            report: updated_report,
        })
    }

    // Signatures authenticate the sender. Spatial fallback can contain only bystanders.
    fn has_target_evidence(bundle: &EvidenceBundle, target: &PlayerIdentity) -> bool {
        if target.uuid.trim().is_empty()
            || !bundle.subject.as_ref().is_some_and(|s| s.canonical_key() == target.canonical_key())
            || !bundle.evidence_tier.is_some_and(|tier| tier.is_at_least(EvidenceTier::E1Telemetry))
        {
            return false;
        }
        let matches_actor = |row: &Value| {
            row["action"].as_str().is_some_and(|s| {
                let action = s.trim();
                !action.is_empty() && !action.eq_ignore_ascii_case("PLAYER_JOIN")
                    && !action.eq_ignore_ascii_case("PLAYER_QUIT")
            })
                && ["actorId", "causeId"].iter().any(|&key| {
                    row[key].as_str().is_some_and(|id| {
                        id == target.canonical_key() || id.eq_ignore_ascii_case(&target.uuid)
                    })
                })
        };
        bundle.artifacts.iter().any(|artifact| {
            if artifact.id.trim().eq_ignore_ascii_case("report-metadata") {
                return false;
            }
            let Some(data) = artifact.content_json.as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok()) else {
                return false;
            };
            if let Some(rows) = data.as_array() {
                return rows.iter().any(matches_actor);
            }
            if data.get("actorId").is_some() || data.get("causeId").is_some() {
                return matches_actor(&data);
            }
            // Aggregate counters must be scoped by the signed subject, not a username.
            ["tnt", "tntPrimed", "tntPlacedOrPrimed", "npcOrEntitySpawns",
             "dangerousCommandsExecuted", "blocksDestroyed", "containersEmptied"]
                .iter().any(|&key| data[key].as_f64().is_some_and(|n| n.is_finite() && n > 0.0))
        })
    }

    // Older versions promoted any signed metadata to E1+. Recheck historical reports too.
    async fn has_stored_evidence(&self, report: &FederationReport) -> HubResult<bool> {
        if report.evidence_tier == EvidenceTier::E0Assertion || report.bundle_id.trim().is_empty() {
            return Ok(false);
        }
        Ok(self.db.find_evidence_bundle_by_id(&report.bundle_id).await?.is_some_and(|b| {
            b.server_key_id == report.server_key_id && Self::has_target_evidence(&b, &report.target)
        }))
    }

    async fn has_independent_confirmation(&self, report: &FederationReport) -> HubResult<bool> {
        let key = report.target.canonical_key();
        for rr in self.db.find_reports_for_player(&key).await? {
            let other = &rr.report;
            if other.status == ReportStatus::Confirmed && other.target.canonical_key() == key
                && !other.operator_cluster_id.eq_ignore_ascii_case(&report.operator_cluster_id)
                && self.has_stored_evidence(other).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- Dynamic Player Risk Evaluation ----

    pub async fn evaluate_player_risk(
        &self,
        query: &str,
        namespace_filter: Option<IdentityNamespace>,
    ) -> HubResult<PlayerRiskLookupResponse> {
        self.evaluate_risk(query, namespace_filter, false).await
    }

    async fn evaluate_risk(
        &self,
        query: &str,
        namespace_filter: Option<IdentityNamespace>,
        feed_only: bool,
    ) -> HubResult<PlayerRiskLookupResponse> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(HubError::bad_request(
                "Player query (UUID or username) is required",
            ));
        }

        let effective_ns = namespace_filter.or_else(|| {
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("mojang:") {
                Some(IdentityNamespace::MojangOnline)
            } else if lower.starts_with("xuid:") {
                Some(IdentityNamespace::BedrockXuid)
            } else if lower.starts_with("offline:") {
                Some(IdentityNamespace::OfflineLocal)
            } else {
                None
            }
        });

        // Never allow a username to shadow a UUID or canonical key in the database OR query.
        let lower = trimmed.to_ascii_lowercase();
        let canonical = ["mojang:", "xuid:", "offline:"].iter().any(|&p| lower.starts_with(p));
        let lookup = if canonical { trimmed.rsplit(':').next().unwrap_or(trimmed) } else { trimmed };
        let uuid_query = Uuid::parse_str(trimmed).ok();
        let matches = |id: &PlayerIdentity| {
            if canonical {
                id.canonical_key().eq_ignore_ascii_case(trimmed)
            } else {
                uuid_query.is_none() || Uuid::parse_str(&id.uuid).ok() == uuid_query
            }
        };
        let mut raw_reports = self.db.find_reports_for_player(trimmed).await?;
        let mut raw_punishments = self.db.find_punishments_for_player(lookup).await?;
        raw_reports.retain(|rr| matches(&rr.report.target));
        raw_punishments.retain(|p| matches(&p.target));

        let (report_records, punishments) = if let Some(ns) = effective_ns {
            (
                raw_reports
                    .into_iter()
                    .filter(|rr| rr.report.target.namespace == ns)
                    .collect::<Vec<_>>(),
                raw_punishments
                    .into_iter()
                    .filter(|p| p.target.namespace == ns)
                    .collect::<Vec<_>>(),
            )
        } else {
            let has_federatable = raw_reports.iter().any(|rr| rr.report.target.is_federatable())
                || raw_punishments.iter().any(|p| p.target.is_federatable());
            if has_federatable {
                (
                    raw_reports
                        .into_iter()
                        .filter(|rr| rr.report.target.is_federatable())
                        .collect::<Vec<_>>(),
                    raw_punishments
                        .into_iter()
                        .filter(|p| p.target.is_federatable())
                        .collect::<Vec<_>>(),
                )
            } else {
                (raw_reports, raw_punishments)
            }
        };

        let identity = resolve_identity(trimmed, effective_ns, &report_records, &punishments);
        let key = identity.canonical_key();
        if report_records.iter().any(|rr| rr.report.target.canonical_key() != key)
            || punishments.iter().any(|p| p.target.canonical_key() != key)
        {
            return Err(HubError::bad_request("Ambiguous player identity; specify UUID or canonical key"));
        }
        let server_records = self.db.list_server_records().await?;
        let server_map: HashMap<String, ServerRecord> = server_records
            .into_iter()
            .map(|sr| (sr.info.key_id.clone(), sr))
            .collect();
        let api_token_roles = self.db.find_all_api_token_roles().await?;

        let mut reports = Vec::with_capacity(report_records.len());
        let mut incidents = Vec::new();
        let mut confirmed_clusters = HashSet::new();
        let mut eligible = Vec::new();
        for rr in &report_records {
            let r = &rr.report;
            let confirmed = r.status == ReportStatus::Confirmed && self.has_stored_evidence(r).await?;
            if confirmed || !feed_only {
                reports.push(r.clone());
            }
            if confirmed {
                eligible.push(rr);
                confirmed_clusters.insert(r.operator_cluster_id.trim().to_ascii_lowercase());
            }
        }
        for rr in eligible {
            let r = &rr.report;
            let votes = self.db.list_votes_for_report(&r.report_id).await?;
            let mut independent_confirms = 0i32;
            let mut steward_confirms = 0i32;
            for v in &votes {
                if v.decision.eq_ignore_ascii_case("CONFIRM")
                    && !v.reviewer_cluster_id.eq_ignore_ascii_case(&r.operator_cluster_id)
                {
                    independent_confirms += 1;
                    if has_steward_authority(&v.reviewer_key_id, &server_map, &api_token_roles) {
                        steward_confirms += 1;
                    }
                }
            }

            let mut cred = rr.server_credibility_at_time;
            if let Some(live) = server_map.get(&r.server_key_id) {
                if live.info.slashed {
                    cred = cred.min(live.info.credibility_score);
                } else if cred <= 0.0 {
                    cred = live.info.credibility_score;
                }
            }

            let mut evidence_tier = r.evidence_tier;
            if evidence_tier == EvidenceTier::E3Corroborated && confirmed_clusters.len() < 2 {
                evidence_tier = EvidenceTier::E2PeerVerified;
            }
            let emergency_approved = r.severity == Severity::Critical && steward_confirms >= 2;

            incidents.push(
                AdjudicatedIncident {
                    incident_id: r.report_id.clone(),
                    server_key_id: r.server_key_id.clone(),
                    operator_cluster_id: r.operator_cluster_id.clone(),
                    category: r.category,
                    severity: r.severity,
                    evidence_tier,
                    server_credibility_at_time: cred,
                    occurred_at_epoch_sec: r.created_at_epoch_sec,
                    local_only: !r.target.is_federatable(),
                    overturned: false,
                    verified_reviewer_count: independent_confirms,
                    emergency_council_approved: emergency_approved,
                }
                .normalized(),
            );
        }

        let evasion_risk = self.compute_conservative_evasion_risk(&identity).await?;
        let profile = self
            .risk_engine
            .evaluate(identity, &incidents, &[], evasion_risk, now_epoch_sec());

        Ok(PlayerRiskLookupResponse {
            profile,
            reports,
            punishments,
        })
    }

    // ---- Official / Public Signed Risk Intelligence Feed (Pull-Only, Zero-Upload) ----

    pub async fn get_signed_intel_feed(&self) -> HubResult<(SignedIntelFeed, String)> {
        let now = now_epoch_sec();
        let current_tree_size = self.audit_log.tree_size();
        {
            let cache = self.intel_feed_cache.lock().await;
            if let Some((cached_tree_size, generated_at, ref feed, ref etag)) = *cache
                && cached_tree_size == current_tree_size
                && (now - generated_at) < INTEL_FEED_CACHE_SECONDS
            {
                return Ok((feed.clone(), etag.clone()));
            }
        }

        let target_keys = self.db.list_active_federatable_target_keys().await?;
        let mut entries = Vec::with_capacity(target_keys.len());

        for canonical_key in target_keys {
            let lookup = self.evaluate_risk(&canonical_key, None, true).await?;
            let profile = lookup.profile;
            if lookup.reports.is_empty() || !profile.identity.is_federatable() {
                continue;
            }
            if profile.wanted_level == WantedLevel::L0Clean && profile.dynamic_risk <= 0.0 {
                continue;
            }
            let latest_report_id = lookup.reports[0].report_id.clone();
            entries.push(IntelFeedEntry {
                identity: profile.identity,
                trust_score: profile.trust_score,
                dynamic_risk: profile.dynamic_risk,
                federated_risk: profile.federated_risk,
                evasion_risk: profile.evasion_risk,
                wanted_level: profile.wanted_level,
                active_strike_count: profile.active_strike_count,
                corroborating_clusters: profile.corroborating_clusters,
                evaluated_at_epoch_sec: profile.evaluated_at_epoch_sec,
                explanations: profile.explanations,
                latest_report_id,
            });
        }

        let tree_size = self.audit_log.tree_size();
        let root_hash_hex = self.audit_log.root_hash_hex();
        let cfg = self.config();
        let feed = intel_feed::sign_feed(
            &self.hub_identity.key_pair,
            &self.hub_identity.public_key_base64,
            &self.hub_origin(),
            &self.hub_identity.key_id,
            &cfg.hub_name,
            now,
            now + INTEL_FEED_TTL_SECONDS,
            tree_size,
            &root_hash_hex,
            entries,
        )
        .map_err(HubError::internal)?;

        let short_sha = &feed.entries_sha256[..16.min(feed.entries_sha256.len())];
        let etag = format!("\"ys-feed-{tree_size}-{short_sha}\"");

        let mut cache = self.intel_feed_cache.lock().await;
        *cache = Some((tree_size, now, feed.clone(), etag.clone()));
        Ok((feed, etag))
    }

    async fn has_sanction(&self, key: &str, now: i64) -> HubResult<bool> {
        let uuid = key.rsplit(':').next().unwrap_or(key);
        for event in self.db.find_punishments_for_player(uuid).await? {
            if !event.revoked && key.eq_ignore_ascii_case(&event.target.canonical_key())
                && event.expires_at_epoch_sec.is_none_or(|exp| exp <= 0 || exp > now)
                && matches!(event.action, EnforcementAction::DenyJoin | EnforcementAction::TempBan | EnforcementAction::SoftQuarantine)
            {
                return Ok(true);
            }
        }
        for rr in self.db.find_reports_for_player(key).await? {
            let r = &rr.report;
            if key.eq_ignore_ascii_case(&r.target.canonical_key()) && r.status == ReportStatus::Confirmed
                && matches!(r.severity, Severity::Severe | Severity::Critical)
                && self.has_stored_evidence(r).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn compute_conservative_evasion_risk(&self, identity: &PlayerIdentity) -> HubResult<f64> {
        if !identity.is_federatable() {
            return Ok(0.0);
        }
        let now = now_epoch_sec();
        let cutoff = now - EVASION_TTL_SECONDS;
        let canonical = identity.canonical_key();
        let signals = self
            .db
            .find_recent_evasion_signals_for_player(&canonical, cutoff)
            .await?;
        if signals.is_empty() {
            return Ok(0.0);
        }
        let mut max_signal_score = 0.0_f64;
        let mut sanctioned_cache: HashMap<String, bool> = HashMap::new();
        for sig in &signals {
            let correlated = self
                .db
                .find_distinct_players_by_ip_token(&sig.ip_token, cutoff)
                .await?;
            let distinct_accounts = correlated.len();
            if distinct_accounts <= 1 {
                continue;
            }
            let mut has_other_sanctioned = false;
            for other_key in &correlated {
                if other_key.eq_ignore_ascii_case(&canonical) {
                    continue;
                }
                let sanctioned = if let Some(&cached) = sanctioned_cache.get(other_key) {
                    cached
                } else {
                    let s = self.has_sanction(other_key, now).await?;
                    sanctioned_cache.insert(other_key.clone(), s);
                    s
                };
                if sanctioned {
                    has_other_sanctioned = true;
                    break;
                }
            }
            if !has_other_sanctioned {
                continue;
            }
            let cat = IpCategory::from_str_opt(&sig.asn_category).unwrap_or(IpCategory::Unknown);
            let n_excess = ((distinct_accounts as f64) - 2.0).max(0.0);
            let dampened = 35.0 / (1.0 + 0.6 * n_excess.powf(1.2)) * cat.evasion_multiplier();
            if dampened > max_signal_score {
                max_signal_score = dampened;
            }
        }
        Ok(max_signal_score.min(35.0))
    }

    // ---- Appeals & Overturn Reversal ----

    pub async fn list_appeals(&self, include_tokens: bool) -> HubResult<Vec<AppealCase>> {
        self.db.list_appeals(include_tokens).await
    }

    pub async fn submit_appeal(&self, req: AppealSubmitRequest) -> HubResult<AppealCase> {
        let report_id = req
            .report_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HubError::bad_request("reportId, appealToken, and statement are all required")
            })?;
        let appeal_token = req
            .appeal_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HubError::bad_request("reportId, appealToken, and statement are all required")
            })?;
        let statement = req
            .statement
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HubError::bad_request("reportId, appealToken, and statement are all required")
            })?;

        let report_rec = self
            .db
            .find_report_by_id(report_id)
            .await?
            .ok_or_else(|| HubError::not_found(format!("Report not found: {report_id}")))?;

        if !constant_time_eq_str(&report_rec.appeal_token, appeal_token) {
            return Err(HubError::forbidden(format!(
                "Invalid appealToken for report {report_id}"
            )));
        }
        let current_status = report_rec.report.status;
        if matches!(
            current_status,
            ReportStatus::Rejected | ReportStatus::Overturned
        ) {
            return Err(HubError::bad_request(format!(
                "Cannot submit appeal for report in terminal status {}",
                current_status.as_str()
            )));
        }
        if self.db.has_pending_appeal_for_report(report_id).await? {
            return Err(HubError::conflict(format!(
                "An open appeal already exists for report {report_id}"
            )));
        }

        let now = now_epoch_sec();
        let appeal_id = format!("apl_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let r = &report_rec.report;
        let appeal = AppealCase {
            appeal_id: appeal_id.clone(),
            report_id: report_id.to_string(),
            appeal_token: report_rec.appeal_token.clone(),
            appellant: r.target.clone(),
            statement: statement.to_string(),
            status: "OPEN".to_string(),
            reviewer_key_id: None,
            verdict_note: None,
            created_at_epoch_sec: now,
            resolved_at_epoch_sec: 0,
        };
        self.db.insert_appeal(&appeal).await?;

        let preserve_requires_steward = report_rec.requires_steward
            || r.status == ReportStatus::EscalatedSteward
            || r.target_is_privileged;
        let saved_prior = if r.status != ReportStatus::Appealed {
            Some(r.status)
        } else {
            report_rec.prior_status
        };
        self.db
            .update_report_state_with_governance(
                &r.report_id,
                ReportStatus::Appealed,
                r.severity,
                r.evidence_tier,
                preserve_requires_steward,
                saved_prior,
                now,
            )
            .await?;

        self.append_audit_entry(
            "player_appeal",
            "APPEAL_OPENED",
            &sha256_hex(r.target.canonical_key().as_bytes()),
            &json!({
                "appealId": appeal_id,
                "reportId": report_id,
                "status": "OPEN"
            }),
        )
        .await?;

        let target_name = if r.target.username.is_empty() {
            &r.target.uuid
        } else {
            &r.target.username
        };
        self.sse_broker.broadcast(
            EVT_APPEAL_UPDATED,
            &json!({
                "appealId": appeal_id,
                "reportId": report_id,
                "status": "OPEN",
                "targetName": target_name
            }),
        );

        Ok(appeal)
    }

    pub async fn resolve_appeal(
        &self,
        caller: &AuthPrincipal,
        appeal_id: &str,
        req: AppealResolveRequest,
    ) -> HubResult<AppealResolveResponse> {
        require_role(caller, GovernanceRole::Reviewer)?;
        let decision = req
            .decision
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::bad_request("decision (OVERTURN | UPHOLD) is required"))?;
        if decision != "OVERTURN" && decision != "UPHOLD" {
            return Err(HubError::bad_request(
                "Invalid appeal decision: must be OVERTURN or UPHOLD",
            ));
        }

        let existing = self
            .db
            .find_appeal_by_id(appeal_id)
            .await?
            .ok_or_else(|| HubError::not_found(format!("Appeal not found: {appeal_id}")))?;
        if !is_appeal_pending_status(&existing.status) {
            return Err(HubError::conflict(format!(
                "Appeal {appeal_id} is already resolved ({})",
                existing.status
            )));
        }

        let report_rec = self
            .db
            .find_report_by_id(&existing.report_id)
            .await?
            .ok_or_else(|| {
                HubError::not_found(format!("Associated report not found: {}", existing.report_id))
            })?;
        let report = &report_rec.report;

        // Hard recusal
        if caller
            .cluster_id
            .eq_ignore_ascii_case(&report.operator_cluster_id)
            || caller
                .actor_key_id
                .eq_ignore_ascii_case(&report.server_key_id)
        {
            return Err(HubError::forbidden(format!(
                "Conflict of Interest: reviewers from cluster '{}' cannot adjudicate appeals against their own cluster's reports.",
                caller.cluster_id
            )));
        }

        let requires_steward = report.target_is_privileged
            || report_rec.requires_steward
            || report.status == ReportStatus::EscalatedSteward
            || report_rec.prior_status == Some(ReportStatus::EscalatedSteward);
        if requires_steward && !caller.role.is_at_least(GovernanceRole::Steward) {
            return Err(HubError::forbidden(
                "Appeals involving Steward-escalated or privileged-target reports require independent STEWARD or OWNER authority",
            ));
        }

        let now = now_epoch_sec();
        let verdict_note = req.verdict_note.unwrap_or_default().trim().to_string();
        let new_appeal_status = if decision == "OVERTURN" {
            "OVERTURNED"
        } else {
            "UPHELD"
        };
        let new_report_status = if decision == "OVERTURN" {
            ReportStatus::Overturned
        } else {
            match report_rec.prior_status {
                Some(ReportStatus::Confirmed) => ReportStatus::Confirmed,
                Some(ReportStatus::EscalatedSteward) => ReportStatus::EscalatedSteward,
                _ if requires_steward => ReportStatus::EscalatedSteward,
                Some(ReportStatus::UnderReview) => ReportStatus::UnderReview,
                _ => ReportStatus::Open,
            }
        };

        self.db
            .update_appeal_resolution(
                appeal_id,
                new_appeal_status,
                &caller.actor_key_id,
                &verdict_note,
                now,
            )
            .await?;
        self.db
            .update_report_state_with_governance(
                &report.report_id,
                new_report_status,
                report.severity,
                report.evidence_tier,
                requires_steward,
                None,
                now,
            )
            .await?;

        let breaker_verdict = if decision == "OVERTURN" {
            self.db
                .revoke_punishments_by_bundle_sha(
                    &report.bundle_sha256,
                    &report.target.uuid,
                    &format!("Appeal overturned ({appeal_id})"),
                    now,
                )
                .await?;
            let remaining = self
                .db
                .count_distinct_active_clusters_for_target(&report.target.canonical_key())
                .await?;
            if remaining > 0 {
                self.db
                    .update_corroborating_clusters_for_target(
                        &report.target.canonical_key(),
                        remaining,
                        now,
                    )
                    .await?;
            }
            self.record_appeal_outcome_on_server(&report.server_key_id, false)
                .await?
        } else {
            self.record_appeal_outcome_on_server(&report.server_key_id, true)
                .await?
        };

        let updated_appeal = self
            .db
            .find_appeal_by_id(appeal_id)
            .await?
            .unwrap_or(existing);
        let updated_report = self
            .db
            .find_report_by_id(&report.report_id)
            .await?
            .map(|r| r.report)
            .unwrap_or_else(|| report.clone());

        self.append_audit_entry(
            &caller.actor_key_id,
            "APPEAL_VERDICT",
            &sha256_hex(report.target.canonical_key().as_bytes()),
            &json!({
                "appealId": appeal_id,
                "reportId": report.report_id,
                "decision": decision,
                "reviewerKeyId": caller.actor_key_id,
                "issuingServerKeyId": report.server_key_id,
                "circuitBreakerTriggered": breaker_verdict.triggered
            }),
        )
        .await?;

        self.sse_broker.broadcast(
            EVT_APPEAL_UPDATED,
            &json!({
                "appealId": appeal_id,
                "reportId": report.report_id,
                "decision": decision,
                "status": new_appeal_status
            }),
        );

        Ok(AppealResolveResponse {
            appeal: updated_appeal,
            report: updated_report,
            circuit_breaker: breaker_verdict,
        })
    }

    // ---- Cross-Server Punishment & Revocation Sync ----

    pub async fn list_punishments(
        &self,
        since_epoch_sec: i64,
        limit: i32,
    ) -> HubResult<Vec<PunishmentSyncEvent>> {
        self.db.list_punishments(since_epoch_sec.max(0), limit).await
    }

    pub async fn publish_punishment(
        &self,
        caller: &AuthPrincipal,
        req: PunishmentPublishRequest,
    ) -> HubResult<PunishmentSyncEvent> {
        require_role(caller, GovernanceRole::MemberServer)?;
        let target = req
            .target
            .ok_or_else(|| HubError::bad_request("target and action are required"))?
            .normalized();
        let action = req
            .action
            .ok_or_else(|| HubError::bad_request("target and action are required"))?;

        if let Some(ref skid) = req.server_key_id
            && !skid.trim().is_empty()
            && caller.actor_key_id != skid.trim()
        {
            return Err(HubError::forbidden(
                "Punishment serverKeyId does not match authenticated caller",
            ));
        }
        if let Some(ref cid) = req.operator_cluster_id
            && !cid.trim().is_empty()
            && !caller.cluster_id.eq_ignore_ascii_case(cid.trim())
        {
            return Err(HubError::forbidden(
                "Punishment operatorClusterId does not match authenticated caller cluster",
            ));
        }

        let now = now_epoch_sec();
        let event_id = req
            .event_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("pun_{}", &Uuid::new_v4().simple().to_string()[..16]));
        if self.db.find_punishment_by_id(&event_id).await?.is_some() {
            return Err(HubError::conflict(format!(
                "Duplicate punishment eventId: {event_id}"
            )));
        }

        let reason = req.reason.unwrap_or_default().trim().to_string();
        let bundle_sha = req.bundle_sha256.unwrap_or_default().trim().to_string();
        let issued_at = match req.issued_at_epoch_sec {
            Some(ts) => {
                if ts <= 0 || ts > now + 300 {
                    return Err(HubError::bad_request("Invalid issuedAtEpochSec timestamp"));
                }
                ts
            }
            None => now,
        };

        let signable = SignablePunishment {
            event_id: &event_id,
            server_key_id: &caller.actor_key_id,
            operator_cluster_id: &caller.cluster_id,
            target: &target,
            action: action.as_str(),
            reason: &reason,
            bundle_sha256: &bundle_sha,
            issued_at_epoch_sec: issued_at,
            expires_at_epoch_sec: req.expires_at_epoch_sec,
        };
        let canonical = canonicalize_utf8(&signable).map_err(HubError::internal)?;

        let signature = if let Some(sig) = req
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let verify_key = if caller.kind == AuthKind::Ed25519Server {
                self.lookup_server_public_key(&caller.actor_key_id)
                    .await?
                    .ok_or_else(|| HubError::forbidden("Server key revoked or not registered"))?
            } else {
                self.hub_identity.raw_public_key
            };
            if !ed25519::verify(&verify_key, PUNISHMENT_DOMAIN, &canonical, sig) {
                return Err(HubError::bad_request(
                    "Invalid Ed25519 signature over canonical punishment payload",
                ));
            }
            sig.to_string()
        } else {
            ed25519::sign(&self.hub_identity.key_pair, PUNISHMENT_DOMAIN, &canonical)
                .map_err(HubError::internal)?
        };

        let event = PunishmentSyncEvent {
            event_id: event_id.clone(),
            server_key_id: caller.actor_key_id.clone(),
            operator_cluster_id: caller.cluster_id.clone(),
            target: target.clone(),
            action,
            reason: reason.clone(),
            bundle_sha256: bundle_sha.clone(),
            issued_at_epoch_sec: issued_at,
            expires_at_epoch_sec: req.expires_at_epoch_sec,
            revoked: false,
            revoked_reason: None,
            signature,
        };
        self.db.insert_punishment(&event, now).await?;

        self.append_audit_entry(
            &caller.actor_key_id,
            "PUNISHMENT_ISSUED",
            &sha256_hex(target.canonical_key().as_bytes()),
            &json!({
                "eventId": event_id,
                "serverKeyId": caller.actor_key_id,
                "operatorClusterId": caller.cluster_id,
                "action": action.as_str(),
                "bundleSha256": bundle_sha
            }),
        )
        .await?;

        let target_name = if target.username.is_empty() {
            &target.uuid
        } else {
            &target.username
        };
        self.sse_broker.broadcast(
            EVT_PUNISHMENT_SYNCED,
            &json!({
                "eventId": event_id,
                "action": action.as_str(),
                "targetName": target_name,
                "reason": reason,
                "revoked": false
            }),
        );

        Ok(event)
    }

    pub async fn revoke_punishment(
        &self,
        caller: &AuthPrincipal,
        event_id: &str,
        req: Option<PunishmentRevokeRequest>,
    ) -> HubResult<PunishmentSyncEvent> {
        require_role(caller, GovernanceRole::MemberServer)?;
        let existing = self
            .db
            .find_punishment_by_id(event_id)
            .await?
            .ok_or_else(|| HubError::not_found(format!("Punishment event not found: {event_id}")))?;

        let is_issuing = caller.actor_key_id == existing.server_key_id
            || caller
                .cluster_id
                .eq_ignore_ascii_case(&existing.operator_cluster_id);
        if !is_issuing && !caller.role.is_at_least(GovernanceRole::Moderator) {
            return Err(HubError::forbidden(
                "Only the issuing server/cluster or a MODERATOR+ may revoke this punishment",
            ));
        }

        let reason = req
            .and_then(|r| r.reason)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Revoked by {}", caller.display_name));
        let now = now_epoch_sec();
        self.db.revoke_punishment(event_id, &reason, now).await?;

        let updated = self
            .db
            .find_punishment_by_id(event_id)
            .await?
            .unwrap_or(existing.clone());

        self.append_audit_entry(
            &caller.actor_key_id,
            "PUNISHMENT_REVOKED",
            &sha256_hex(existing.target.canonical_key().as_bytes()),
            &json!({
                "eventId": event_id,
                "revokedBy": caller.actor_key_id,
                "reason": reason
            }),
        )
        .await?;

        let target_name = if existing.target.username.is_empty() {
            &existing.target.uuid
        } else {
            &existing.target.username
        };
        self.sse_broker.broadcast(
            EVT_PUNISHMENT_SYNCED,
            &json!({
                "eventId": event_id,
                "action": EnforcementAction::UnbanRevoke.as_str(),
                "targetName": target_name,
                "reason": reason,
                "revoked": true
            }),
        );

        Ok(updated)
    }

    // ---- Anomaly Alerts ----

    pub async fn list_anomalies(
        &self,
        limit: i32,
        authenticated: bool,
    ) -> HubResult<Vec<StoredAnomalyAlert>> {
        let mut list = self.db.list_anomalies(limit).await?;
        if !authenticated {
            for a in &mut list {
                a.x = coarse_mask_coord(a.x);
                a.y = 0;
                a.z = coarse_mask_coord(a.z);
            }
        }
        Ok(list)
    }

    pub async fn submit_anomaly(
        &self,
        caller: &AuthPrincipal,
        raw_alert: AnomalyAlert,
        optional_bundle: Option<EvidenceBundle>,
    ) -> HubResult<StoredAnomalyAlert> {
        require_role(caller, GovernanceRole::MemberServer)?;
        let actor = raw_alert
            .actor
            .ok_or_else(|| HubError::bad_request("AnomalyAlert with actor identity is required"))?
            .normalized();

        let now = now_epoch_sec();
        let alert_id = raw_alert
            .alert_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("alt_{}", &Uuid::new_v4().simple().to_string()[..16]));
        if self.db.exists_anomaly_by_id(&alert_id).await? {
            return Err(HubError::conflict(format!(
                "Duplicate anomaly alertId: {alert_id}"
            )));
        }

        let mut bundle_id: Option<String> = None;
        if let Some(ref b) = optional_bundle {
            let signing_key_id = b.server_key_id.trim();
            if signing_key_id.is_empty() {
                return Err(HubError::bad_request(
                    "EvidenceBundle serverKeyId is required",
                ));
            }
            // Strict anti-frame-up check
            if caller.kind != AuthKind::Ed25519Server || caller.actor_key_id != signing_key_id {
                return Err(HubError::forbidden(
                    "Authenticated Ed25519 server keyId must match EvidenceBundle serverKeyId",
                ));
            }
            let signing_server = self
                .db
                .find_server_by_key_id(signing_key_id)
                .await?
                .ok_or_else(|| {
                    HubError::bad_request(format!(
                        "Unknown EvidenceBundle serverKeyId: {signing_key_id}"
                    ))
                })?;
            let pub_key = decode_public_key_base64(&signing_server.info.public_key_base64)
                .map_err(HubError::internal)?;
            let ver = verify_bundle(b, Some(&pub_key));
            if !ver.valid {
                let breaker = self
                    .trigger_tamper_circuit_breaker(caller, &signing_server, &ver.reason)
                    .await?;
                let mut extra = Map::new();
                extra.insert(
                    "verification".to_string(),
                    serde_json::to_value(&ver).unwrap_or(Value::Null),
                );
                extra.insert(
                    "circuitBreakerTriggered".to_string(),
                    Value::Bool(breaker.triggered),
                );
                return Err(HubError::bad_request_extra(
                    format!("Anomaly EvidenceBundle verification failed: {}", ver.reason),
                    extra,
                ));
            }
            if let Some(ref subj) = b.subject
                && subj.canonical_key() != actor.canonical_key()
            {
                return Err(HubError::bad_request(
                    "EvidenceBundle subject does not match anomaly actor",
                ));
            }
            let bid = if b.bundle_id.trim().is_empty() {
                format!("bnd_{}", &Uuid::new_v4().simple().to_string()[..16])
            } else {
                b.bundle_id.trim().to_string()
            };
            self.db
                .insert_evidence_bundle(&bid, &ver.bundle_sha256, signing_key_id, b, true, now)
                .await?;
            bundle_id = Some(bid);
        }

        let stored = StoredAnomalyAlert {
            alert_id: alert_id.clone(),
            server_key_id: caller.actor_key_id.clone(),
            actor: actor.clone(),
            actor_is_privileged: raw_alert.actor_is_privileged,
            category: raw_alert.category.unwrap_or(IncidentCategory::Other),
            severity: raw_alert.severity.unwrap_or(Severity::Severe),
            rate_per_second: raw_alert.rate_per_second,
            event_count: raw_alert.event_count,
            server_mspt: raw_alert.server_mspt,
            world: raw_alert.world,
            x: raw_alert.x,
            y: raw_alert.y,
            z: raw_alert.z,
            brake_triggered: raw_alert.brake_triggered,
            description: raw_alert.description,
            detected_at_epoch_sec: if raw_alert.detected_at_epoch_sec > 0 {
                raw_alert.detected_at_epoch_sec
            } else {
                now
            },
        };
        self.db
            .insert_anomaly(&stored, bundle_id.as_deref())
            .await?;

        self.append_audit_entry(
            &caller.actor_key_id,
            "ANOMALY_ALERT",
            &sha256_hex(actor.canonical_key().as_bytes()),
            &json!({
                "alertId": alert_id,
                "serverKeyId": caller.actor_key_id,
                "category": stored.category.as_str(),
                "severity": stored.severity.as_str(),
                "actorIsPrivileged": stored.actor_is_privileged,
                "brakeTriggered": stored.brake_triggered,
                "eventCount": stored.event_count
            }),
        )
        .await?;

        self.sse_broker.broadcast(
            EVT_ANOMALY_ALERT,
            &json!({
                "alertId": alert_id,
                "serverKeyId": caller.actor_key_id,
                "category": stored.category.as_str(),
                "severity": stored.severity.as_str(),
                "description": stored.description
            }),
        );

        Ok(stored)
    }

    // ---- Tier 3 Evasion Telemetry ----

    pub async fn submit_evasion_telemetry(
        &self,
        caller: &AuthPrincipal,
        req: EvasionTelemetryRequest,
    ) -> HubResult<EvasionTelemetryResponse> {
        require_role(caller, GovernanceRole::MemberServer)?;

        if req.raw_ip.as_deref().is_some_and(|s| !s.trim().is_empty())
            || req.ip.as_deref().is_some_and(|s| !s.trim().is_empty())
        {
            return Err(HubError::bad_request(
                "Raw IP addresses are strictly forbidden in federation evasion telemetry; send rotating keyed ipToken only.",
            ));
        }

        let ip_token = req
            .ip_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::bad_request("ipToken is required"))?;

        if !is_valid_opaque_token(ip_token) {
            return Err(HubError::bad_request(
                "Invalid ipToken: raw IP literals are prohibited; must be an opaque 32-128 char HMAC token",
            ));
        }
        if let Some(prefix_tok) = req
            .prefix_token_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !is_valid_opaque_token(prefix_tok)
        {
            return Err(HubError::bad_request(
                "Invalid prefixTokenHex: raw IP literals are prohibited; must be an opaque 32-128 char HMAC token",
            ));
        }

        let canonical_player_key = req
            .canonical_player_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::bad_request("canonicalPlayerKey is required"))?;

        let default_cat = if req.shared_network == Some(true) {
            IpCategory::MobileCgnat
        } else {
            IpCategory::Unknown
        };
        let asn_category = req
            .asn_category
            .as_deref()
            .and_then(IpCategory::from_str_opt)
            .unwrap_or(default_cat);

        let now = now_epoch_sec();
        let seen_at = match req.seen_at_epoch_sec {
            Some(ts) if ts > 0 && ts <= now + 300 => ts,
            _ => now,
        };
        let cutoff = now - EVASION_TTL_SECONDS;
        let purged = self.db.purge_expired_evasion_signals(cutoff).await?;

        if seen_at >= cutoff {
            let signal_id = format!("ev_{}", &Uuid::new_v4().simple().to_string()[..16]);
            self.db
                .insert_evasion_signal(&EvasionSignalRow {
                    signal_id,
                    server_key_id: caller.actor_key_id.clone(),
                    ip_token: ip_token.to_string(),
                    canonical_player_key: canonical_player_key.to_string(),
                    asn: req.asn.unwrap_or(0).max(0),
                    asn_category: asn_category.as_str().to_string(),
                    client_sig: req.client_sig.unwrap_or_default().trim().to_string(),
                    seen_at_epoch_sec: seen_at,
                })
                .await?;
        }

        let correlated = self
            .db
            .count_distinct_players_by_ip_token(ip_token, cutoff)
            .await?;

        Ok(EvasionTelemetryResponse {
            accepted: true,
            purged_expired: purged,
            correlated_accounts: correlated,
        })
    }

    pub async fn purge_expired_evasion_signals(&self) -> HubResult<i32> {
        self.db
            .purge_expired_evasion_signals(now_epoch_sec() - EVASION_TTL_SECONDS)
            .await
    }

    // ---- IPDB Intelligence ----

    pub fn lookup_ip(&self, ip: Option<&str>) -> HubResult<IpRiskVerdict> {
        let raw = ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HubError::bad_request("Query parameter 'ip' is required"))?;
        self.ip_intel.try_lookup(raw).ok_or_else(|| {
            HubError::bad_request(format!("Invalid IPv4/IPv6 address literal: {raw}"))
        })
    }

    pub fn get_ip_feeds(&self) -> IpFeedsResponse {
        let index = self.ip_intel.current_index();
        let report = self.ip_intel.last_report();
        let mut by_id = HashMap::new();
        if let Some(ref rep) = report {
            for r in &rep.feed_results {
                by_id.insert(r.feed_id.as_str(), r);
            }
        }

        let mut feeds = Vec::with_capacity(ALL_FEEDS.len() + 1);
        let seed_count = report.as_ref().map(|r| r.seed_entries as i32).unwrap_or(0);
        let seed_updated = report
            .as_ref()
            .map(|r| r.completed_at_epoch_sec)
            .unwrap_or(self.started_at_epoch_sec);
        feeds.push(IpFeedInfo {
            id: "builtin_seed".to_string(),
            name: "Built-in Seed & CN Accelerator Registry".to_string(),
            category: "SEED_INTEL".to_string(),
            url: "classpath://seed-ranges.txt".to_string(),
            entries: seed_count,
            status: "LOADED".to_string(),
            last_updated_epoch_sec: Some(seed_updated),
            error: None,
        });

        for def in ALL_FEEDS {
            let category = def
                .category
                .map(|c| c.as_str())
                .unwrap_or("ASN_MAP")
                .to_string();
            let (entries, status, updated, error) = if let Some(res) = by_id.get(def.id) {
                let err = if res.status == FeedRefreshStatus::Failed {
                    Some(res.detail.clone())
                } else {
                    None
                };
                (
                    res.entry_count as i32,
                    res.status.as_str().to_string(),
                    res.last_updated_epoch_sec,
                    err,
                )
            } else {
                (
                    0,
                    if def.enabled_by_default {
                        "SEED_ONLY".to_string()
                    } else {
                        "OPTIONAL".to_string()
                    },
                    None,
                    None,
                )
            };
            feeds.push(IpFeedInfo {
                id: def.id.to_string(),
                name: def.description.to_string(),
                category,
                url: def.url.to_string(),
                entries,
                status,
                last_updated_epoch_sec: updated,
                error,
            });
        }

        let ipv4_entries = index.ipv4_cidr_count() as i32;
        let ipv6_entries = index.ipv6_cidr_count() as i32;
        let asn_entries =
            (index.ipv4_asn_range_count() + index.ipv6_asn_range_count() + index.dropped_asn_count())
                as i32;
        let total_entries = ipv4_entries + ipv6_entries + asn_entries;
        IpFeedsResponse {
            total_entries,
            ipv4_entries,
            ipv6_entries,
            asn_entries,
            feeds,
        }
    }

    pub async fn refresh_ip_feeds(&self, caller: &AuthPrincipal) -> HubResult<Value> {
        require_role(caller, GovernanceRole::Reviewer)?;
        let report = self.ip_intel.refresh_feeds_now().await;
        Ok(json!({
            "completedAtEpochSec": report.completed_at_epoch_sec,
            "elapsedMillis": report.elapsed_millis,
            "seedEntries": report.seed_entries,
            "feeds": self.get_ip_feeds()
        }))
    }

    pub async fn refresh_ip_feeds_background(&self) {
        let report = self.ip_intel.refresh_feeds_now().await;
        info!(
            "IPDB background refresh completed in {} ms (seed={}, feeds={})",
            report.elapsed_millis,
            report.seed_entries,
            report.feed_results.len()
        );
    }

    // ---- Transparency Audit Log (RFC 9162) ----

    pub fn issue_signed_tree_head(&self) -> HubResult<SignedTreeHead> {
        self.audit_log
            .issue_signed_tree_head(&self.hub_origin(), &self.hub_identity.key_pair, now_epoch_sec())
            .map_err(HubError::internal)
    }

    pub fn get_audit_entries(&self, limit: i32) -> HubResult<AuditEntriesResponse> {
        let clamped = limit.clamp(1, 500) as usize;
        let entries = self.audit_log.slice_tail(clamped);
        let sth = self.issue_signed_tree_head()?;
        Ok(AuditEntriesResponse {
            sth,
            chain_valid: self.audit_chain_valid.load(Ordering::Acquire),
            entries,
        })
    }

    pub fn get_consistency_proof(
        &self,
        from_size: i64,
        to_size_opt: Option<i64>,
    ) -> HubResult<ConsistencyProofResponse> {
        let current_size = self.audit_log.tree_size();
        let to_size = to_size_opt.unwrap_or(current_size);
        if from_size < 0 || to_size < 0 || from_size > to_size || to_size > current_size {
            return Err(HubError::bad_request(format!(
                "Invalid consistency range: from={from_size}, to={to_size}, treeSize={current_size}"
            )));
        }
        let first_root = self
            .audit_log
            .root_hash_at(from_size)
            .map_err(HubError::bad_request)?;
        let second_root = self
            .audit_log
            .root_hash_at(to_size)
            .map_err(HubError::bad_request)?;
        let proof = self
            .audit_log
            .generate_consistency_proof(from_size, to_size)
            .map_err(HubError::bad_request)?;
        let sth = self.issue_signed_tree_head()?;
        Ok(ConsistencyProofResponse {
            first_size: from_size,
            first_root_hash_hex: first_root,
            second_size: to_size,
            second_root_hash_hex: second_root,
            proof,
            sth,
        })
    }

    pub fn get_inclusion_proof(
        &self,
        index: i64,
        tree_size_opt: Option<i64>,
    ) -> HubResult<InclusionProofResponse> {
        let current_size = self.audit_log.tree_size();
        let target_size = tree_size_opt.unwrap_or(current_size);
        if target_size <= 0 || target_size > current_size || index < 0 || index >= target_size {
            return Err(HubError::bad_request(format!(
                "Invalid inclusion proof params: index={index}, treeSize={target_size}, current={current_size}"
            )));
        }
        let proof = self
            .audit_log
            .generate_inclusion_proof(index, target_size)
            .map_err(HubError::bad_request)?;
        let leaf = self
            .audit_log
            .leaf_hash_at(index)
            .ok_or_else(|| HubError::bad_request("Leaf index out of range"))?;
        let root_hex = self
            .audit_log
            .root_hash_at(target_size)
            .map_err(HubError::bad_request)?;
        Ok(InclusionProofResponse {
            index,
            tree_size: target_size,
            leaf_hash_hex: hex::encode(leaf),
            root_hash_hex: root_hex,
            proof,
        })
    }

    // ---- Internal Governance & Circuit Breaker Helpers ----

    async fn trigger_tamper_circuit_breaker(
        &self,
        caller: &AuthPrincipal,
        server: &ServerRecord,
        tamper_reason: &str,
    ) -> HubResult<CircuitBreakerVerdict> {
        if caller.kind != AuthKind::Ed25519Server || caller.actor_key_id != server.info.key_id {
            return Err(HubError::forbidden(
                "Refusing to trigger tamper circuit breaker against third-party server",
            ));
        }
        let rejection_rate = if server.total_reports > 0 {
            (server.rejected_reports as f64) / (server.total_reports as f64)
        } else {
            0.0
        };
        let verdict = self.credibility_engine.evaluate_rogue_owner_circuit_breaker(
            server.overturned_appeals,
            server.total_adjudicated,
            0.0,
            rejection_rate,
            true,
        );

        let now = now_epoch_sec();
        let mut slashed = server.clone();
        slashed.info.credibility_score = 0.0;
        slashed.info.slashed = true;
        slashed.info.steward = false;
        slashed.info.last_seen_epoch_sec = now;
        slashed.rejected_reports += 1;
        slashed.total_reports += 1;
        slashed.slash_factor = verdict.new_slash_factor;
        slashed.role = GovernanceRole::Readonly;
        self.db.upsert_server(&slashed).await?;

        self.append_audit_entry(
            &self.hub_identity.key_id,
            "EVIDENCE_TAMPER_DETECTED",
            &sha256_hex(server.info.key_id.as_bytes()),
            &json!({
                "serverKeyId": server.info.key_id,
                "operatorClusterId": server.info.operator_cluster_id,
                "tamperReason": tamper_reason,
                "permanentRevoke": verdict.permanent_revoke,
                "newSlashFactor": verdict.new_slash_factor
            }),
        )
        .await?;

        Ok(verdict)
    }

    async fn record_appeal_outcome_on_server(
        &self,
        server_key_id: &str,
        upheld: bool,
    ) -> HubResult<CircuitBreakerVerdict> {
        let Some(prev) = self.db.find_server_by_key_id(server_key_id).await? else {
            return Ok(CircuitBreakerVerdict {
                triggered: false,
                permanent_revoke: false,
                new_slash_factor: 1.0,
                reason: "Server not registered".to_string(),
            });
        };
        let new_upheld = prev.upheld_appeals + if upheld { 1 } else { 0 };
        let new_overturned = prev.overturned_appeals + if upheld { 0 } else { 1 };
        let new_adjudicated = prev.total_adjudicated + 1;
        let rejection_rate = if prev.total_reports > 0 {
            (prev.rejected_reports as f64) / (prev.total_reports as f64)
        } else {
            0.0
        };

        let breaker = self.credibility_engine.evaluate_rogue_owner_circuit_breaker(
            new_overturned,
            new_adjudicated,
            0.0,
            rejection_rate,
            false,
        );

        let new_slash_factor = if breaker.triggered {
            prev.slash_factor.min(breaker.new_slash_factor)
        } else {
            prev.slash_factor
        };
        let new_slashed = prev.info.slashed || breaker.triggered;
        let next_role = if new_slashed || breaker.permanent_revoke {
            GovernanceRole::Readonly
        } else {
            prev.role
        };

        let survival_rate = (new_upheld as f64) / (new_adjudicated as f64);
        let eigen_score = self
            .compute_eigen_trust_for_server(server_key_id, prev.info.steward)
            .await?;
        let age_days =
            (((now_epoch_sec() - prev.info.registered_at_epoch_sec) as f64) / 86_400.0).max(20.0);
        let new_cred = self
            .credibility_engine
            .compute_smoothed_server_credibility(
                eigen_score,
                new_upheld,
                new_adjudicated,
                age_days,
                new_slash_factor,
                new_slashed,
            );

        let mut updated = prev.clone();
        updated.info.credibility_score = round3(new_cred);
        updated.info.appeal_survival_rate = round3(survival_rate);
        updated.info.slashed = new_slashed;
        updated.info.steward = prev.info.steward && !new_slashed;
        updated.info.last_seen_epoch_sec = now_epoch_sec();
        updated.upheld_appeals = new_upheld;
        updated.overturned_appeals = new_overturned;
        updated.total_adjudicated = new_adjudicated;
        updated.slash_factor = new_slash_factor;
        updated.role = next_role;
        self.db.upsert_server(&updated).await?;

        if breaker.triggered {
            self.append_audit_entry(
                &self.hub_identity.key_id,
                "CIRCUIT_BREAKER_SLASH",
                &sha256_hex(server_key_id.as_bytes()),
                &json!({
                    "serverKeyId": server_key_id,
                    "overturnedAppeals": new_overturned,
                    "totalAdjudicated": new_adjudicated,
                    "newSlashFactor": new_slash_factor,
                    "reason": breaker.reason
                }),
            )
            .await?;
        }
        Ok(breaker)
    }

    async fn record_rejected_report_on_server(&self, server_key_id: &str) -> HubResult<()> {
        let Some(prev) = self.db.find_server_by_key_id(server_key_id).await? else {
            return Ok(());
        };
        let new_rejected = prev.rejected_reports + 1;
        let total_reports = prev.total_reports.max(new_rejected);
        let rejection_rate = (new_rejected as f64) / (total_reports as f64);
        let z_score = if total_reports >= 5 {
            ((total_reports as f64) * 0.5).min(5.0)
        } else {
            0.0
        };

        let breaker = self.credibility_engine.evaluate_rogue_owner_circuit_breaker(
            prev.overturned_appeals,
            prev.total_adjudicated,
            z_score,
            rejection_rate,
            false,
        );

        let new_slash = if breaker.triggered {
            prev.slash_factor.min(breaker.new_slash_factor)
        } else {
            prev.slash_factor
        };
        let slashed = prev.info.slashed || breaker.triggered;
        let next_role = if slashed || breaker.permanent_revoke {
            GovernanceRole::Readonly
        } else {
            prev.role
        };
        let new_cred = if breaker.triggered {
            round3(prev.info.credibility_score * new_slash)
        } else {
            prev.info.credibility_score
        };

        let mut updated = prev.clone();
        updated.info.credibility_score = new_cred;
        updated.info.slashed = slashed;
        updated.info.steward = prev.info.steward && !slashed;
        updated.info.last_seen_epoch_sec = now_epoch_sec();
        updated.rejected_reports = new_rejected;
        updated.total_reports = total_reports;
        updated.slash_factor = new_slash;
        updated.role = next_role;
        self.db.upsert_server(&updated).await?;
        Ok(())
    }

    async fn compute_eigen_trust_for_server(
        &self,
        server_key_id: &str,
        is_steward: bool,
    ) -> HubResult<f64> {
        let all = self.db.list_server_records().await?;
        if all.is_empty() {
            return Ok(if is_steward { 1.0 } else { 0.70 });
        }
        let mut ids = Vec::with_capacity(all.len());
        let mut stewards = HashSet::new();
        for r in &all {
            ids.push(r.info.key_id.clone());
            if r.info.steward {
                stewards.insert(r.info.key_id.clone());
            }
        }
        let empty = HashMap::new();
        let scores = self
            .credibility_engine
            .compute_eigen_trust(&ids, &empty, &stewards, 20);
        let computed = scores.get(server_key_id).copied().unwrap_or(0.5);
        Ok(computed.max(if is_steward { 0.85 } else { 0.55 }))
    }

    fn record_register_proof_replay_or_err(
        &self,
        key_id: &str,
        proof_ts: i64,
        proof_sig: &str,
        now: i64,
    ) -> HubResult<()> {
        let mut map = self.register_proof_seen.lock();
        if map.len() >= REGISTER_REPLAY_MAX_ENTRIES {
            map.retain(|_, exp| *exp > now);
        }
        let proof_key = sha256_hex(format!("{key_id}|{proof_ts}|{proof_sig}").as_bytes());
        let expires_at = (now + DEFAULT_NONCE_TTL_SEC).max(proof_ts + DEFAULT_MAX_SKEW_SEC + 1);
        if let Some(&existing_exp) = map.get(&proof_key)
            && existing_exp > now
        {
            return Err(HubError::conflict(
                "Registration proofSignature replay detected",
            ));
        }
        if !map.contains_key(&proof_key) && map.len() >= REGISTER_REPLAY_MAX_ENTRIES {
            return Err(HubError::too_many_requests(
                "Registration replay cache capacity reached",
            ));
        }
        map.insert(proof_key, expires_at);
        Ok(())
    }

    async fn append_audit_entry(
        &self,
        actor_key_id: &str,
        event_type: &str,
        subject_hash: &str,
        payload: &Value,
    ) -> HubResult<AuditLogEntry> {
        let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
        let mut cursor = self.audit_lock.lock().await;
        let entry = self
            .audit_log
            .append(
                actor_key_id,
                event_type,
                subject_hash,
                &payload_json,
                now_epoch_sec(),
                Some(&self.hub_identity.key_pair),
            )
            .map_err(HubError::internal)?;
        self.db.insert_audit_entry(&entry).await?;
        let computed = compute_entry_hash(&entry).unwrap_or_default();
        let link_valid = entry.seq == cursor.last_verified_seq + 1
            && constant_time_eq_str(
                &cursor.last_verified_hash,
                &entry.prev_entry_hash.to_ascii_lowercase(),
            )
            && constant_time_eq_str(&computed, &entry.entry_hash.to_ascii_lowercase());
        if link_valid {
            cursor.last_verified_seq = entry.seq;
            cursor.last_verified_hash = entry.entry_hash.to_ascii_lowercase();
        } else {
            self.audit_chain_valid.store(false, Ordering::Release);
        }
        Ok(entry)
    }

    fn hub_origin(&self) -> String {
        format!("yunqisentinel://{}", self.hub_identity.key_id)
    }

    pub async fn close(&self) {
        self.db.close().await;
    }
}

// ---- Pure Helper Functions ----

fn require_role(caller: &AuthPrincipal, min_role: GovernanceRole) -> HubResult<()> {
    if !caller.role.is_at_least(min_role) {
        return Err(HubError::forbidden(format!(
            "Insufficient governance role: requires {}, caller has {}",
            min_role.as_str(),
            caller.role.as_str()
        )));
    }
    Ok(())
}

fn is_server_permanently_revoked(rec: &ServerRecord) -> bool {
    rec.info.slashed && rec.slash_factor <= 0.0
}

fn redact_bundle_artifacts(bundle: &EvidenceBundle) -> EvidenceBundle {
    let mut cloned = bundle.clone();
    cloned.artifacts = bundle
        .artifacts
        .iter()
        .map(|a| EvidenceArtifact {
            id: a.id.clone(),
            media_type: a.media_type.clone(),
            sha256_hex: a.sha256_hex.clone(),
            size_bytes: a.size_bytes,
            redacted_fields: a.redacted_fields.clone(),
            content_json: Some(REDACTED_ARTIFACT_CONTENT_JSON.to_string()),
        })
        .collect();
    cloned
}

fn has_steward_authority(
    reviewer_key_id: &str,
    server_map: &HashMap<String, ServerRecord>,
    api_token_roles: &HashMap<String, GovernanceRole>,
) -> bool {
    if reviewer_key_id.trim().is_empty() {
        return false;
    }
    if let Some(role) = api_token_roles.get(reviewer_key_id)
        && role.is_at_least(GovernanceRole::Steward)
    {
        return true;
    }
    if let Some(srv) = server_map.get(reviewer_key_id) {
        return !srv.info.slashed && srv.role.is_at_least(GovernanceRole::Steward);
    }
    false
}

fn resolve_identity(
    query: &str,
    namespace_filter: Option<IdentityNamespace>,
    report_records: &[ReportRecord],
    punishments: &[PunishmentSyncEvent],
) -> PlayerIdentity {
    for rr in report_records {
        if rr.report.target.is_federatable() {
            return rr.report.target.clone();
        }
    }
    for p in punishments {
        if p.target.is_federatable() {
            return p.target.clone();
        }
    }
    if let Some(rr) = report_records.first() {
        return rr.report.target.clone();
    }
    if let Some(p) = punishments.first() {
        return p.target.clone();
    }

    let target_ns = namespace_filter.unwrap_or(IdentityNamespace::MojangOnline);
    let lower = query.to_ascii_lowercase();
    let clean_query = if lower.starts_with("mojang:") {
        &query["mojang:".len()..]
    } else if lower.starts_with("xuid:") {
        &query["xuid:".len()..]
    } else if lower.starts_with("offline:") {
        match query.rfind(':') {
            Some(i) => &query[i + 1..],
            None => query,
        }
    } else {
        query
    };

    let local_srv = if target_ns == IdentityNamespace::OfflineLocal {
        "unknown".to_string()
    } else {
        String::new()
    };

    if is_uuid_like(clean_query) {
        return PlayerIdentity {
            namespace: target_ns,
            uuid: normalize_uuid(clean_query),
            username: String::new(),
            local_server_id: local_srv,
        };
    }

    // Java's UUID.nameUUIDFromBytes is UUID v3 (MD5) over the raw bytes
    let synthetic = uuid_name_md5(format!("username:{}", clean_query.to_ascii_lowercase()).as_bytes());
    PlayerIdentity {
        namespace: target_ns,
        uuid: synthetic,
        username: clean_query.to_string(),
        local_server_id: local_srv,
    }
}

fn is_uuid_like(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && trimmed
                .bytes()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
    } else if trimmed.len() == 32 {
        trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        false
    }
}

fn normalize_uuid(raw: &str) -> String {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() == 32 && !clean.contains('-') {
        format!(
            "{}-{}-{}-{}-{}",
            &clean[0..8],
            &clean[8..12],
            &clean[12..16],
            &clean[16..20],
            &clean[20..32]
        )
    } else {
        clean
    }
}

/// Exact RFC 4122 UUID v3 matching Java `UUID.nameUUIDFromBytes(byte[])` bit-for-bit.
fn uuid_name_md5(input: &[u8]) -> String {
    use md5::{Digest, Md5};
    let hash = Md5::digest(input);
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    b[6] = (b[6] & 0x0f) | 0x30;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b).to_string()
}

fn is_valid_opaque_token(token: &str) -> bool {
    if token.len() < 32 || token.len() > 128 {
        return false;
    }
    if token.contains('.') || token.contains(':') || parse_ip_opt(token).is_some() {
        return false;
    }
    token
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b'_' || b == b'-')
}

fn is_appeal_pending_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_uppercase().as_str(),
        "OPEN" | "PENDING" | "APPEALED" | "UNDER_REVIEW"
    )
}

fn generate_appeal_token() -> String {
    let bytes = random_bytes(12);
    let mut s = String::with_capacity(7 + 12);
    s.push_str("YS-APL-");
    for b in bytes {
        let idx = (b as usize) % APPEAL_TOKEN_ALPHABET.len();
        s.push(APPEAL_TOKEN_ALPHABET[idx] as char);
    }
    s
}

fn coarse_mask_coord(coord: i32) -> i32 {
    coord.div_euclid(COARSE_COORD_GRID) * COARSE_COORD_GRID
}

fn first_non_blank(a: Option<&str>, b: Option<&str>, fallback: &str) -> String {
    if let Some(v) = a.map(str::trim).filter(|s| !s.is_empty()) {
        return v.to_string();
    }
    if let Some(v) = b.map(str::trim).filter(|s| !s.is_empty()) {
        return v.to_string();
    }
    fallback.to_string()
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

pub fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[allow(dead_code)]
pub fn verify_evidence_for_test(bundle: &EvidenceBundle, pub_key: &[u8; 32]) -> VerificationResult {
    evidence::verify_bundle(bundle, Some(pub_key))
}
