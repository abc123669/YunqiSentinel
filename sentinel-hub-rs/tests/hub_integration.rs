use axum::http::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};
use std::time::Duration;
use yunqisentinel_hub::config::HubConfig;
use yunqisentinel_hub::crypto::canonical_json::canonicalize_utf8;
use yunqisentinel_hub::crypto::ed25519::{
    self, decode_public_key_base64, derive_key_id, encode_public_key_base64,
    generate_seed_and_keypair, random_nonce_b64url,
};
use yunqisentinel_hub::crypto::evidence::{
    canonical_signable_bytes, compute_artifact_merkle_root, EVIDENCE_DOMAIN,
};
use yunqisentinel_hub::crypto::merkle_audit::{
    verify_consistency_proof, verify_full_chain, verify_inclusion_proof, verify_signed_tree_head,
};
use yunqisentinel_hub::crypto::request_signer::sign_request;
use yunqisentinel_hub::crypto::sha256_hex;
use yunqisentinel_hub::models::{
    AppealCase, AuditEntriesResponse, AuthVerifyResponse, ConsistencyProofResponse,
    EvasionTelemetryResponse, EvidenceArtifact, EvidenceBundle, EvidenceTier, GovernanceRole,
    HubHealthResponse, IdentityNamespace, IncidentCategory, InclusionProofResponse, IpCategory,
    IpFeedsResponse, IpRiskVerdict, PlayerIdentity, PlayerRiskLookupResponse, PunishmentSyncEvent,
    ReportDetailResponse, ReportStatus, ReportSubmissionResponse, ServerInviteResponse,
    ServerNodeInfo, ServerRegisterResponse, Severity, SignedTreeHead, StoredAnomalyAlert,
    VoteSubmissionResponse, WantedLevel,
};
use yunqisentinel_hub::server::SentinelHubServer;
use yunqisentinel_hub::service::{
    now_epoch_sec, PUNISHMENT_DOMAIN, REDACTED_ARTIFACT_CONTENT_JSON, REGISTER_POP_DOMAIN,
};
use yunqisentinel_hub::sse::{SseEventBroker, EVT_PUNISHMENT_SYNCED};

struct TestNode {
    key_pair: Ed25519KeyPair,
    key_id: String,
    pub_b64: String,
    cluster_id: String,
    used_invite_token: String,
}

fn http_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn signed_headers(node: &TestNode, method: &str, path: &str, body: &[u8]) -> HeaderMap {
    let sh = sign_request(
        &node.key_pair,
        &node.key_id,
        method,
        path,
        body,
        now_epoch_sec(),
        random_nonce_b64url(16),
    )
    .unwrap();
    let mut hm = HeaderMap::new();
    for (k, v) in sh.to_map() {
        hm.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(&v).unwrap(),
        );
    }
    hm
}

async fn post_signed(
    client: &Client,
    base_url: &str,
    node: &TestNode,
    path: &str,
    body_json: &str,
) -> reqwest::Response {
    let hm = signed_headers(node, "POST", path, body_json.as_bytes());
    client
        .post(format!("{base_url}{path}"))
        .headers(hm)
        .header("Content-Type", "application/json")
        .body(body_json.to_string())
        .send()
        .await
        .unwrap()
}

async fn enroll_server(
    client: &Client,
    base_url: &str,
    owner_token: &str,
    server_name: &str,
    cluster_id: &str,
    role: GovernanceRole,
) -> TestNode {
    let invite_resp = client
        .post(format!("{base_url}/api/v1/servers/invite"))
        .bearer_auth(owner_token)
        .json(&json!({
            "serverName": server_name,
            "operatorClusterId": cluster_id,
            "role": role.as_str()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(invite_resp.status().as_u16(), 201);
    let invite: ServerInviteResponse = invite_resp.json().await.unwrap();

    let (_seed, kp, raw_pub) = generate_seed_and_keypair().unwrap();
    let key_id = derive_key_id(&raw_pub, "srv").unwrap();
    let pub_b64 = encode_public_key_base64(&raw_pub);

    let reg_body = serde_json::to_string(&json!({
        "enrollmentToken": invite.enrollment_token,
        "keyId": key_id,
        "serverName": server_name,
        "operatorClusterId": cluster_id,
        "publicKeyBase64": pub_b64,
        "platform": "Paper",
        "platformVersion": "1.21.11",
        "pluginVersion": "1.0.0"
    }))
    .unwrap();

    let node = TestNode {
        key_pair: kp,
        key_id: key_id.clone(),
        pub_b64,
        cluster_id: cluster_id.to_string(),
        used_invite_token: invite.enrollment_token,
    };
    let reg_resp = post_signed(client, base_url, &node, "/api/v1/servers/register", &reg_body).await;
    assert_eq!(reg_resp.status().as_u16(), 201);
    let reg: ServerRegisterResponse = reg_resp.json().await.unwrap();
    assert_eq!(reg.server.key_id, key_id);
    assert_eq!(reg.server.operator_cluster_id, cluster_id);
    node
}

fn build_signed_bundle(
    node: &TestNode,
    subject: &PlayerIdentity,
    category: IncidentCategory,
    severity: Severity,
    target_is_privileged: bool,
    summary: &str,
) -> EvidenceBundle {
    let now = now_epoch_sec();
    let content = r#"{"tntPrimed":180,"blocksDestroyed":640,"world":"world"}"#;
    let artifact = EvidenceArtifact {
        id: "art-1".to_string(),
        media_type: "application/json".to_string(),
        sha256_hex: sha256_hex(content.as_bytes()),
        size_bytes: content.len() as i64,
        redacted_fields: vec!["ip_address".to_string()],
        content_json: Some(content.to_string()),
    };
    let merkle_root = compute_artifact_merkle_root(std::slice::from_ref(&artifact));
    let mut bundle = EvidenceBundle {
        bundle_version: "1.0".to_string(),
        bundle_id: format!("bnd_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        server_key_id: node.key_id.clone(),
        prev_server_bundle_sha256: "0".repeat(64),
        created_at_epoch_sec: now,
        subject: Some(subject.clone()),
        category: Some(category),
        proposed_severity: Some(severity),
        evidence_tier: Some(EvidenceTier::E1Telemetry),
        window_start_epoch_sec: now - 60,
        window_end_epoch_sec: now,
        target_is_privileged,
        summary: summary.to_string(),
        artifacts: vec![artifact],
        artifact_merkle_root: merkle_root,
        server_signature: None,
    };
    let signable = canonical_signable_bytes(&bundle).unwrap();
    let sig = ed25519::sign(&node.key_pair, EVIDENCE_DOMAIN, &signable).unwrap();
    bundle.server_signature = Some(sig);
    bundle
}

#[tokio::test]
async fn embedded_webui_health_and_rbac_work() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HubConfig::for_test(dir.path()).unwrap();
    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();

    // 1. Embedded WebUI
    let ui = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(ui.status().as_u16(), 200);
    assert!(ui.text().await.unwrap().to_ascii_lowercase().contains("<!doctype html"));

    // 2. Health & Security headers
    let h_resp = client.get(format!("{base}/api/v1/health")).send().await.unwrap();
    assert_eq!(h_resp.status().as_u16(), 200);
    assert_eq!(h_resp.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h_resp.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert!(h_resp
        .headers()
        .get("access-control-allow-headers")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("X-YS-Idempotency-Key"));

    let health: HubHealthResponse = h_resp.json().await.unwrap();
    assert_eq!(health.status, "OK");
    assert_eq!(health.hub_key_id, creds.hub_key_id);
    assert_eq!(health.hub_public_key_base64, creds.hub_public_key_base64);
    assert!(health.tree_size >= 1);
    assert!(health.ipdb_loaded_ranges > 0);
    assert!(dir.path().join("bootstrap-credentials.txt").is_file());

    // 3. /appeals redirect (exact 302 Found matching Java Hub)
    let redir = client.get(format!("{base}/appeals")).send().await.unwrap();
    assert_eq!(redir.status().as_u16(), 302);
    assert_eq!(redir.headers().get("location").unwrap(), "/#/appeals");

    // 4. Auth & RBAC
    assert_eq!(
        client
            .post(format!("{base}/api/v1/auth/verify"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/auth/verify"))
            .bearer_auth("ys_owner_invalid")
            .body("{}")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    let owner_ok: AuthVerifyResponse = client
        .post(format!("{base}/api/v1/auth/verify"))
        .bearer_auth(&creds.owner_token)
        .body("{}")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(owner_ok.role, GovernanceRole::Owner);

    // Reviewer cannot mint server invites -> 403
    let rev_invite = client
        .post(format!("{base}/api/v1/servers/invite"))
        .bearer_auth(&creds.reviewer_token)
        .json(&json!({"serverName": "S1", "operatorClusterId": "c1", "role": "MEMBER_SERVER"}))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_invite.status().as_u16(), 403);

    server.stop().await;
}

#[tokio::test]
async fn full_lifecycle_crypto_recusal_appeals_tamper_breaker_and_merkle() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HubConfig::for_test(dir.path()).unwrap();
    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();

    let server_a = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Yunqi-Survival",
        "cluster-alpha",
        GovernanceRole::MemberServer,
    )
    .await;
    let rogue = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Rogue-Server",
        "cluster-rogue",
        GovernanceRole::MemberServer,
    )
    .await;

    // Single-use invite token cannot be reused -> 401
    let reuse_body = serde_json::to_string(&json!({
        "enrollmentToken": server_a.used_invite_token,
        "keyId": server_a.key_id,
        "serverName": "Dup",
        "operatorClusterId": "cluster-alpha",
        "publicKeyBase64": server_a.pub_b64
    }))
    .unwrap();
    assert_eq!(
        post_signed(&client, &base, &server_a, "/api/v1/servers/register", &reuse_body)
            .await
            .status()
            .as_u16(),
        401
    );

    // ReplayGuard 409 on replayed anomaly request
    let griefer = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "11111111-2222-3333-4444-555555555555".to_string(),
        username: "TntGriefer".to_string(),
        local_server_id: String::new(),
    };
    let reporter = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
        username: "BuilderAlice".to_string(),
        local_server_id: String::new(),
    };

    let anom_json = serde_json::to_string(&json!({
        "serverKeyId": server_a.key_id,
        "actor": griefer,
        "actorIsPrivileged": false,
        "category": "TNT_ABUSE",
        "severity": "SEVERE",
        "ratePerSecond": 42.5,
        "eventCount": 180,
        "serverMspt": 38.2,
        "world": "world",
        "x": 1234,
        "y": 42,
        "z": -5678,
        "brakeTriggered": false,
        "description": "Burst TNT",
        "detectedAtEpochSec": now_epoch_sec()
    }))
    .unwrap();
    let fixed_hm = signed_headers(&server_a, "POST", "/api/v1/anomalies", anom_json.as_bytes());
    let first = client
        .post(format!("{base}/api/v1/anomalies"))
        .headers(fixed_hm.clone())
        .header("Content-Type", "application/json")
        .body(anom_json.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 201);

    let replay = client
        .post(format!("{base}/api/v1/anomalies"))
        .headers(fixed_hm)
        .header("Content-Type", "application/json")
        .body(anom_json)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status().as_u16(), 409);

    // Unauth GET /api/v1/anomalies coarse-masks x/y/z
    let unauth_anoms: Vec<StoredAnomalyAlert> = client
        .get(format!("{base}/api/v1/anomalies?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unauth_anoms[0].x, 1024);
    assert_eq!(unauth_anoms[0].y, 0);
    assert_eq!(unauth_anoms[0].z, -5888);

    // Early STH
    let early_sth: SignedTreeHead = client
        .get(format!("{base}/api/v1/audit/sth"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hub_pub = decode_public_key_base64(&creds.hub_public_key_base64).unwrap();
    assert!(verify_signed_tree_head(&early_sth, &hub_pub));

    // Submit valid signed EvidenceBundle
    let bundle = build_signed_bundle(
        &server_a,
        &griefer,
        IncidentCategory::GriefMassDestruction,
        Severity::Severe,
        false,
        "Detonated 180 TNT at spawn",
    );
    let rep_body = serde_json::to_string(&json!({
        "reporter": reporter,
        "target": griefer,
        "targetIsPrivileged": false,
        "category": "GRIEF_MASS_DESTRUCTION",
        "severity": "SEVERE",
        "evidenceTier": "E3_CORROBORATED", // must be capped to E1_TELEMETRY!
        "reason": "Detonated 180 TNT at spawn",
        "bundle": bundle
    }))
    .unwrap();
    let rep_resp = post_signed(&client, &base, &server_a, "/api/v1/reports", &rep_body).await;
    assert_eq!(rep_resp.status().as_u16(), 201);
    let submitted: ReportSubmissionResponse = rep_resp.json().await.unwrap();
    assert!(submitted.verification.valid);
    assert_eq!(submitted.report.evidence_tier, EvidenceTier::E1Telemetry);
    assert!(submitted.appeal_token.starts_with("YS-APL-"));

    // Unauthenticated GET /api/v1/reports/{id} redacts contentJson while verification remains valid
    let unauth_detail: ReportDetailResponse = client
        .get(format!("{base}/api/v1/reports/{}", submitted.report.report_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(unauth_detail.verification.valid);
    assert_eq!(
        unauth_detail.bundle.unwrap().artifacts[0].content_json.as_deref(),
        Some(REDACTED_ARTIFACT_CONTENT_JSON)
    );

    // Authenticated GET /api/v1/reports/{id} returns full contentJson
    let auth_detail: ReportDetailResponse = client
        .get(format!("{base}/api/v1/reports/{}", submitted.report.report_id))
        .bearer_auth(&creds.reviewer_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(auth_detail.bundle.unwrap().artifacts[0]
        .content_json
        .as_deref()
        .unwrap()
        .contains("\"tntPrimed\":180"));

    // Tampered bundle from Rogue -> 400 + permanent tamper circuit breaker
    let mut tampered = build_signed_bundle(
        &rogue,
        &griefer,
        IncidentCategory::TntAbuse,
        Severity::Critical,
        false,
        "Original",
    );
    tampered.summary = "TAMPERED AFTER SIGNING!".to_string();
    let tamper_body = serde_json::to_string(&json!({
        "reporter": reporter,
        "target": griefer,
        "category": "TNT_ABUSE",
        "severity": "CRITICAL",
        "evidenceTier": "E1_TELEMETRY",
        "reason": "Tampered",
        "bundle": tampered
    }))
    .unwrap();
    let tamper_resp = post_signed(&client, &base, &rogue, "/api/v1/reports", &tamper_body).await;
    assert_eq!(tamper_resp.status().as_u16(), 400);
    let tamper_val: Value = tamper_resp.json().await.unwrap();
    assert_eq!(tamper_val["circuitBreakerTriggered"], json!(true));

    // Revoked rogue server is now rejected with 403 on subsequent requests
    let fresh_rogue = build_signed_bundle(
        &rogue,
        &griefer,
        IncidentCategory::TntAbuse,
        Severity::Moderate,
        false,
        "After revoke",
    );
    let after_revoke_body = serde_json::to_string(&json!({
        "reporter": reporter,
        "target": griefer,
        "category": "TNT_ABUSE",
        "severity": "MODERATE",
        "evidenceTier": "E1_TELEMETRY",
        "reason": "Retry",
        "bundle": fresh_rogue
    }))
    .unwrap();
    assert_eq!(
        post_signed(&client, &base, &rogue, "/api/v1/reports", &after_revoke_body)
            .await
            .status()
            .as_u16(),
        403
    );

    // Conflict-of-interest hard recusal: same-cluster reviewer -> 403
    let insider_tok = server
        .service()
        .issue_api_token(
            GovernanceRole::Reviewer,
            "rev_alpha_1",
            "cluster-alpha",
            "Alpha Insider",
        )
        .await
        .unwrap();
    let vote_body = json!({
        "decision": "CONFIRM",
        "recommendedSeverity": "SEVERE",
        "verifiedTier": "E2_PEER_VERIFIED",
        "rationale": "Verified"
    });
    assert_eq!(
        client
            .post(format!("{base}/api/v1/reports/{}/vote", submitted.report.report_id))
            .bearer_auth(&insider_tok)
            .json(&vote_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Independent reviewer votes CONFIRM -> CONFIRMED & E2_PEER_VERIFIED
    let vote_resp: VoteSubmissionResponse = client
        .post(format!("{base}/api/v1/reports/{}/vote", submitted.report.report_id))
        .bearer_auth(&creds.reviewer_token)
        .json(&vote_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vote_resp.report.status, ReportStatus::Confirmed);
    assert_eq!(vote_resp.report.evidence_tier, EvidenceTier::E2PeerVerified);

    // Public appeal -> Owner OVERTURN -> risk drops to L0_CLEAN
    let appeal_resp = client
        .post(format!("{base}/api/v1/appeals"))
        .json(&json!({
            "reportId": submitted.report.report_id,
            "appealToken": submitted.appeal_token,
            "statement": "Authorized sandbox test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(appeal_resp.status().as_u16(), 201);
    let appeal: AppealCase = appeal_resp.json().await.unwrap();

    let resolve_resp = client
        .post(format!("{base}/api/v1/appeals/{}/resolve", appeal.appeal_id))
        .bearer_auth(&creds.owner_token)
        .json(&json!({"decision": "OVERTURN", "verdictNote": "Confirmed sandbox"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resolve_resp.status().as_u16(), 200);

    let risk_after: PlayerRiskLookupResponse = client
        .get(format!("{base}/api/v1/players/{}/risk", griefer.username))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(risk_after.profile.wanted_level, WantedLevel::L0Clean);
    assert!((risk_after.profile.dynamic_risk - 0.0).abs() < 1e-6);

    // Audit log full chain, inclusion proof, and RFC 9162 consistency proof
    let audit: AuditEntriesResponse = client
        .get(format!("{base}/api/v1/audit/entries?limit=200"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit.chain_valid);
    assert!(verify_full_chain(&audit.entries));
    assert!(verify_signed_tree_head(&audit.sth, &hub_pub));
    assert!(audit.sth.tree_size > early_sth.tree_size);

    let cons: ConsistencyProofResponse = client
        .get(format!(
            "{base}/api/v1/audit/consistency?from={}&to={}",
            early_sth.tree_size, audit.sth.tree_size
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(verify_consistency_proof(
        cons.first_size as u64,
        &cons.first_root_hash_hex,
        cons.second_size as u64,
        &cons.second_root_hash_hex,
        &cons.proof
    ));

    let incl: InclusionProofResponse = client
        .get(format!(
            "{base}/api/v1/audit/inclusion?index=0&treeSize={}",
            audit.sth.tree_size
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let leaf_bytes: [u8; 32] = hex::decode(&incl.leaf_hash_hex).unwrap().try_into().unwrap();
    assert!(verify_inclusion_proof(
        &leaf_bytes,
        0,
        incl.tree_size as u64,
        &incl.proof,
        &incl.root_hash_hex
    ));

    server.stop().await;
}

#[tokio::test]
async fn metadata_and_same_name_accounts_do_not_supply_corroboration() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = HubConfig::for_test(dir.path()).unwrap();
    cfg.review_quorum = 2;
    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();
    let node = enroll_server(
        &client, &base, &creds.owner_token, "Evidence", "cluster-evidence", GovernanceRole::MemberServer,
    ).await;
    let weak = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: uuid::Uuid::new_v4().to_string(),
        username: "SharedName".into(),
        local_server_id: String::new(),
    };
    let strong = PlayerIdentity { uuid: uuid::Uuid::new_v4().to_string(), ..weak.clone() };
    for (target, metadata) in [(&weak, true), (&strong, false)] {
        let mut bundle = build_signed_bundle(
            &node, target, IncidentCategory::TntAbuse, Severity::Critical, false, "Claim",
        );
        bundle.artifacts[0].id = "report-metadata".into();
        // Same forensic event is a bystander for the first account and direct evidence for the second.
        let content = json!([{"causeId": strong.canonical_key(), "action": "TNT_PRIME"}]).to_string();
        bundle.artifacts.push(EvidenceArtifact {
            id: "forensic-records".into(),
            media_type: "application/json".into(),
            sha256_hex: sha256_hex(content.as_bytes()),
            size_bytes: content.len() as i64,
            redacted_fields: vec![],
            content_json: Some(content),
        });
        bundle.artifact_merkle_root = compute_artifact_merkle_root(&bundle.artifacts);
        bundle.server_signature = None;
        let bytes = canonical_signable_bytes(&bundle).unwrap();
        bundle.server_signature = Some(ed25519::sign(&node.key_pair, EVIDENCE_DOMAIN, &bytes).unwrap());
        let body = json!({"target":target, "bundle":bundle, "evidenceTier":"E3_CORROBORATED"}).to_string();
        let sub: ReportSubmissionResponse = post_signed(&client, &base, &node, "/api/v1/reports", &body)
            .await.json().await.unwrap();
        assert_eq!(sub.report.evidence_tier, if metadata { EvidenceTier::E0Assertion } else { EvidenceTier::E1Telemetry });
        for (token, status) in [
            (&creds.reviewer_token, ReportStatus::UnderReview),
            (&creds.owner_token, ReportStatus::Confirmed),
        ] {
            let vote: VoteSubmissionResponse = client
                .post(format!("{base}/api/v1/reports/{}/vote", sub.report.report_id))
                .bearer_auth(token)
                .json(&json!({"decision":"CONFIRM", "verifiedTier":"E3_CORROBORATED"}))
                .send().await.unwrap().json().await.unwrap();
            assert_eq!(vote.report.status, status);
            let lookup = server.service().evaluate_player_risk(&target.uuid, None).await.unwrap();
            if metadata || status == ReportStatus::UnderReview {
                assert_eq!(lookup.profile.dynamic_risk, 0.0);
                assert_eq!(lookup.profile.active_strike_count, 0);
            } else {
                assert_eq!(vote.report.evidence_tier, EvidenceTier::E2PeerVerified);
                assert!(lookup.profile.dynamic_risk > 0.0);
            }
            if metadata {
                assert_eq!(vote.report.evidence_tier, EvidenceTier::E0Assertion);
            }
        }
    }
    assert!(server.service().evaluate_player_risk("SharedName", None).await.is_err());
    assert_eq!(server.service().get_signed_intel_feed().await.unwrap().0.entry_count, 1);
    server.stop().await;
}

#[tokio::test]
async fn single_rogue_server_capped_at_l2_and_ipdb_evasion_privacy_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HubConfig::for_test(dir.path()).unwrap();
    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();

    let spam = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Spam-Node",
        "cluster-spammer",
        GovernanceRole::MemberServer,
    )
    .await;
    let reporter = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "00000000-0000-0000-0000-000000000001".to_string(),
        username: "RogueAdmin".to_string(),
        local_server_id: String::new(),
    };
    let victim = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "99999999-8888-7777-6666-555555555555".to_string(),
        username: "InnocentPlayer".to_string(),
        local_server_id: String::new(),
    };

    for i in 0..6 {
        let bnd = build_signed_bundle(
            &spam,
            &victim,
            IncidentCategory::GriefMassDestruction,
            Severity::Critical,
            false,
            &format!("Spam #{i}"),
        );
        let body = serde_json::to_string(&json!({
            "reporter": reporter,
            "target": victim,
            "category": "GRIEF_MASS_DESTRUCTION",
            "severity": "CRITICAL",
            "evidenceTier": "E1_TELEMETRY",
            "reason": format!("Spam #{i}"),
            "bundle": bnd
        }))
        .unwrap();
        assert_eq!(
            post_signed(&client, &base, &spam, "/api/v1/reports", &body)
                .await
                .status()
                .as_u16(),
            201
        );
    }

    let risk: PlayerRiskLookupResponse = client
        .get(format!("{base}/api/v1/players/{}/risk", victim.uuid))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(risk.reports.len(), 6);
    assert_eq!(risk.profile.dynamic_risk, 0.0);
    assert_eq!(risk.profile.active_strike_count, 0);
    assert_eq!(risk.profile.wanted_level, WantedLevel::L0Clean);
    assert!(risk.profile.federated_risk <= 44.0);
    assert!(risk.profile.wanted_level.level() <= WantedLevel::L2Caution.level());

    // IPDB lookups (CGNAT, Cloudflare v4 & v6, invalid IP -> 400)
    let cgnat: IpRiskVerdict = client
        .get(format!("{base}/api/v1/ip/lookup?ip=100.64.1.5"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!cgnat.ipv6);
    assert!(cgnat.categories.contains(&IpCategory::MobileCgnat));
    assert!(cgnat.shared_network);

    let cf6: IpRiskVerdict = client
        .get(format!("{base}/api/v1/ip/lookup?ip=2606:4700:4700::1111"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cf6.ipv6);
    assert!(cf6.categories.contains(&IpCategory::TrustedCdn));
    assert_eq!(cf6.risk_score, 0);

    assert_eq!(
        client
            .get(format!("{base}/api/v1/ip/lookup?ip=not-an-ip"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    let feeds: IpFeedsResponse = client
        .get(format!("{base}/api/v1/ip/feeds"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(feeds.total_entries > 0);

    // Evasion telemetry rejects raw IPv4/IPv6 & scores 0.0 for innocent siblings
    let raw_ev = serde_json::to_string(&json!({
        "ipToken": "192.0.2.55",
        "canonicalPlayerKey": "mojang:11111111-1111-1111-1111-111111111111",
        "asn": 4134,
        "asnCategory": "MOBILE_CGNAT"
    }))
    .unwrap();
    assert_eq!(
        post_signed(&client, &base, &spam, "/api/v1/evasion/telemetry", &raw_ev)
            .await
            .status()
            .as_u16(),
        400
    );

    let shared_tok = sha256_hex(b"home-wifi-router-epoch-1");
    let sib_a = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "aaaa0000-0000-0000-0000-000000000001".to_string(),
        username: "SiblingA".to_string(),
        local_server_id: String::new(),
    };
    let sib_b = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "aaaa0000-0000-0000-0000-000000000002".to_string(),
        username: "SiblingB".to_string(),
        local_server_id: String::new(),
    };
    for sib in [&sib_a, &sib_b] {
        let ev = serde_json::to_string(&json!({
            "ipToken": shared_tok,
            "canonicalPlayerKey": sib.canonical_key(),
            "asn": 4134,
            "asnCategory": "RESIDENTIAL"
        }))
        .unwrap();
        let r = post_signed(&client, &base, &spam, "/api/v1/evasion/telemetry", &ev).await;
        assert_eq!(r.status().as_u16(), 201);
        let parsed: EvasionTelemetryResponse = r.json().await.unwrap();
        assert!(parsed.accepted);
    }
    let sib_b_risk: PlayerRiskLookupResponse = client
        .get(format!("{base}/api/v1/players/{}/risk?namespace=MOJANG_ONLINE", sib_b.uuid))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!((sib_b_risk.profile.evasion_risk - 0.0).abs() < 1e-6);

    // Ban sibling A -> sibling B gets evasion risk > 0
    let ban_a_resp = post_signed(
        &client,
        &base,
        &spam,
        "/api/v1/punishments",
        &serde_json::to_string(&json!({
            "target": sib_a,
            "action": "TEMP_BAN",
            "reason": "Grief",
            "expiresAtEpochSec": now_epoch_sec() + 3600
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(ban_a_resp.status().as_u16(), 201);
    let ban_a: PunishmentSyncEvent = ban_a_resp.json().await.unwrap();

    let sib_b_after: PlayerRiskLookupResponse = client
        .get(format!("{base}/api/v1/players/{}/risk?namespace=MOJANG_ONLINE", sib_b.uuid))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sib_b_after.profile.evasion_risk > 0.0);

    // Revoke sibling A ban -> sibling B drops back to 0.0
    assert_eq!(
        post_signed(
            &client,
            &base,
            &spam,
            &format!("/api/v1/punishments/{}/revoke", ban_a.event_id),
            r#"{"reason":"Cleared"}"#
        )
        .await
        .status()
        .as_u16(),
        200
    );
    let sib_b_revoked: PlayerRiskLookupResponse = client
        .get(format!("{base}/api/v1/players/{}/risk?namespace=MOJANG_ONLINE", sib_b.uuid))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!((sib_b_revoked.profile.evasion_risk - 0.0).abs() < 1e-6);

    // Restart hydration check
    let before_sth: SignedTreeHead = client
        .get(format!("{base}/api/v1/audit/sth"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    server.stop().await;

    let reloaded_cfg = HubConfig::for_test(dir.path()).unwrap();
    let restarted = SentinelHubServer::start(reloaded_cfg).await.unwrap();
    assert!(restarted.service().bootstrap_credentials().is_none());
    let h2: HubHealthResponse = client
        .get(format!("{}/api/v1/health", restarted.base_url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h2.hub_key_id, creds.hub_key_id);
    assert_eq!(h2.tree_size, before_sth.tree_size);
    assert_eq!(h2.root_hash_hex, before_sth.root_hash_hex);
    assert_eq!(h2.connected_servers, 1);

    let servers: Vec<ServerNodeInfo> = client
        .get(format!("{}/api/v1/servers", restarted.base_url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].key_id, spam.key_id);

    restarted.stop().await;
}

#[tokio::test]
async fn sse_live_stream_cap_and_punishment_canonical_signing() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HubConfig::for_test(dir.path()).unwrap();
    let tiny_broker = std::sync::Arc::new(SseEventBroker::new(1));
    let server = SentinelHubServer::start_with_broker(cfg, tiny_broker.clone())
        .await
        .unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();

    let node = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Edge-1",
        "cluster-edge",
        GovernanceRole::MemberServer,
    )
    .await;

    // Open 1 SSE stream (reaches cap=1)
    let sse_resp = client
        .get(format!("{base}/api/v1/events/stream"))
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status().as_u16(), 200);
    assert_eq!(tiny_broker.active_clients(), 1);

    // 2nd SSE subscriber -> 503
    let over_cap = client
        .get(format!("{base}/api/v1/events/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(over_cap.status().as_u16(), 503);

    // Publish server-signed canonical punishment and verify SSE delivers PUNISHMENT_SYNCED
    let target = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "55555555-6666-7777-8888-999999999999".to_string(),
        username: "RuleBreaker".to_string(),
        local_server_id: String::new(),
    };
    let now = now_epoch_sec();
    let event_id = "pun_signed_rust_1";
    let signable = json!({
        "eventId": event_id,
        "serverKeyId": node.key_id,
        "operatorClusterId": node.cluster_id,
        "target": target,
        "action": "TEMP_BAN",
        "reason": "Canonical signed ban",
        "bundleSha256": "a".repeat(64),
        "issuedAtEpochSec": now - 60,
        "expiresAtEpochSec": now + 3600
    });
    let sig = ed25519::sign(
        &node.key_pair,
        PUNISHMENT_DOMAIN,
        &canonicalize_utf8(&signable).unwrap(),
    )
    .unwrap();
    let pun_body = serde_json::to_string(&json!({
        "eventId": event_id,
        "serverKeyId": node.key_id,
        "operatorClusterId": node.cluster_id,
        "target": target,
        "action": "TEMP_BAN",
        "reason": "Canonical signed ban",
        "bundleSha256": "a".repeat(64),
        "issuedAtEpochSec": now - 60,
        "expiresAtEpochSec": now + 3600,
        "signature": sig
    }))
    .unwrap();
    let pub_resp = post_signed(&client, &base, &node, "/api/v1/punishments", &pun_body).await;
    assert_eq!(pub_resp.status().as_u16(), 201);

    // Read SSE chunks until PUNISHMENT_SYNCED arrives
    let mut sse_resp = sse_resp;
    let mut received = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(500), sse_resp.chunk()).await
                .unwrap_or(Ok(None))
        {
            received.push_str(&String::from_utf8_lossy(&chunk));
            if received.contains(EVT_PUNISHMENT_SYNCED) {
                break;
            }
        }
    }
    assert!(
        received.contains(EVT_PUNISHMENT_SYNCED),
        "Expected SSE stream to contain {EVT_PUNISHMENT_SYNCED}, got: {received}"
    );

    // Also verify proofSignature registration replay -> 409
    let (_s2, kp2, raw_pub2) = generate_seed_and_keypair().unwrap();
    let kid2 = derive_key_id(&raw_pub2, "srv").unwrap();
    let pub_b64_2 = encode_public_key_base64(&raw_pub2);
    let ts = now_epoch_sec();
    let proof_sig = ed25519::sign(
        &kp2,
        REGISTER_POP_DOMAIN,
        format!("{kid2}||{ts}").as_bytes(),
    )
    .unwrap();
    let proof_body = json!({
        "keyId": kid2,
        "serverName": "ProofNode",
        "operatorClusterId": "cluster-proof",
        "publicKeyBase64": pub_b64_2,
        "proofTimestampSec": ts,
        "proofSignature": proof_sig
    });
    assert_eq!(
        client
            .post(format!("{base}/api/v1/servers/register"))
            .bearer_auth(&creds.owner_token)
            .json(&proof_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/servers/register"))
            .bearer_auth(&creds.owner_token)
            .json(&proof_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );

    drop(sse_resp);
    server.stop().await;
}

#[tokio::test]
async fn p0_cross_node_frameup_overturn_breaker_bug_a_and_bug_b_and_appeal_state_machine() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = HubConfig::for_test(dir.path()).unwrap();
    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let client = http_client();

    let attacker = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Attacker-Node",
        "cluster-attacker",
        GovernanceRole::MemberServer,
    )
    .await;
    let victim = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Innocent-Node",
        "cluster-victim",
        GovernanceRole::MemberServer,
    )
    .await;

    let subject = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "11111111-aaaa-bbbb-cccc-222222222222".to_string(),
        username: "FrameTarget".to_string(),
        local_server_id: String::new(),
    };
    let reporter = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "22222222-aaaa-bbbb-cccc-333333333333".to_string(),
        username: "Reporter".to_string(),
        local_server_id: String::new(),
    };

    // 1. Cross-node frame-up MUST return 403 and NEVER slash innocent victim
    let mut forged = build_signed_bundle(
        &victim,
        &subject,
        IncidentCategory::TntAbuse,
        Severity::Critical,
        false,
        "Clean",
    );
    forged.summary = "TAMPERED FRAMEUP!".to_string();
    let frame_body = serde_json::to_string(&json!({
        "reporter": reporter,
        "target": subject,
        "category": "TNT_ABUSE",
        "severity": "CRITICAL",
        "evidenceTier": "E1_TELEMETRY",
        "reason": "Frame",
        "bundle": forged
    }))
    .unwrap();
    assert_eq!(
        post_signed(&client, &base, &attacker, "/api/v1/reports", &frame_body)
            .await
            .status()
            .as_u16(),
        403
    );
    let victim_rec = server
        .service()
        .database()
        .find_server_by_key_id(&victim.key_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!victim_rec.info.slashed);
    assert_eq!(victim_rec.role, GovernanceRole::MemberServer);

    // 2. Signed query-string enforcement: signing without "?limit=10" MUST return 401
    let bad_qs_hm = signed_headers(&victim, "GET", "/api/v1/anomalies", b"");
    assert_eq!(
        client
            .get(format!("{base}/api/v1/anomalies?limit=10"))
            .headers(bad_qs_hm)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // 3. Bug A: Appeal overturn for Player B NEVER revokes Player A's punishment even with same or empty bundleSha256!
    let player_a = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "aaaa2222-2222-4222-8222-222222222222".to_string(),
        username: "PlayerA".to_string(),
        local_server_id: String::new(),
    };
    let player_b = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "bbbb3333-3333-4333-8333-333333333333".to_string(),
        username: "PlayerB".to_string(),
        local_server_id: String::new(),
    };
    let bnd_b = build_signed_bundle(
        &victim,
        &player_b,
        IncidentCategory::GriefMassDestruction,
        Severity::Severe,
        false,
        "Player B case",
    );
    let sub_b: ReportSubmissionResponse = post_signed(
        &client,
        &base,
        &victim,
        "/api/v1/reports",
        &serde_json::to_string(&json!({
            "reporter": reporter,
            "target": player_b,
            "category": "GRIEF_MASS_DESTRUCTION",
            "severity": "SEVERE",
            "evidenceTier": "E1_TELEMETRY",
            "reason": "Player B case",
            "bundle": bnd_b
        }))
        .unwrap(),
    )
    .await
    .json()
    .await
    .unwrap();
    let sha_b = sub_b.report.bundle_sha256.clone();

    let exp = now_epoch_sec() + 86400;
    for (eid, target, sha) in [
        ("pun_b_linked", &player_b, sha_b.as_str()),
        ("pun_a_collision", &player_a, sha_b.as_str()),
        ("pun_a_empty", &player_a, ""),
    ] {
        let r = post_signed(
            &client,
            &base,
            &victim,
            "/api/v1/punishments",
            &serde_json::to_string(&json!({
                "eventId": eid,
                "target": target,
                "action": "TEMP_BAN",
                "reason": "Test ban",
                "bundleSha256": sha,
                "expiresAtEpochSec": exp
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(r.status().as_u16(), 201);
    }

    let apl_b: AppealCase = client
        .post(format!("{base}/api/v1/appeals"))
        .json(&json!({
            "reportId": sub_b.report.report_id,
            "appealToken": sub_b.appeal_token,
            "statement": "Innocent"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        client
            .post(format!("{base}/api/v1/appeals/{}/resolve", apl_b.appeal_id))
            .bearer_auth(&creds.owner_token)
            .json(&json!({"decision": "OVERTURN", "verdictNote": "Exonerated B"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    assert!(server.service().database().find_punishment_by_id("pun_b_linked").await.unwrap().unwrap().revoked);
    assert!(!server.service().database().find_punishment_by_id("pun_a_collision").await.unwrap().unwrap().revoked);
    assert!(!server.service().database().find_punishment_by_id("pun_a_empty").await.unwrap().unwrap().revoked);

    // 4. Bug B: Cold-start server credibility after 0/1 overturn smoothly dips from 0.60 (never craters to 0.0)
    let after_first = server
        .service()
        .database()
        .find_server_by_key_id(&victim.key_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after_first.info.slashed);
    assert!(
        after_first.info.credibility_score > 0.30 && after_first.info.credibility_score < 0.60,
        "Expected smooth cold-start dip, got {}",
        after_first.info.credibility_score
    );

    // 5. Overturn rate > 20% over 10 adjudicated cases triggers auto-slash & downgrades to READONLY
    let sloppy = enroll_server(
        &client,
        &base,
        &creds.owner_token,
        "Sloppy-Server",
        "cluster-sloppy",
        GovernanceRole::MemberServer,
    )
    .await;
    for i in 0..10 {
        let tgt = PlayerIdentity {
            namespace: IdentityNamespace::MojangOnline,
            uuid: uuid::Uuid::new_v4().to_string(),
            username: format!("P{i}"),
            local_server_id: String::new(),
        };
        let bnd = build_signed_bundle(
            &sloppy,
            &tgt,
            IncidentCategory::ContainerTheft,
            Severity::Moderate,
            false,
            &format!("Case {i}"),
        );
        let sub: ReportSubmissionResponse = post_signed(
            &client,
            &base,
            &sloppy,
            "/api/v1/reports",
            &serde_json::to_string(&json!({
                "reporter": reporter,
                "target": tgt,
                "category": "CONTAINER_THEFT",
                "severity": "MODERATE",
                "evidenceTier": "E1_TELEMETRY",
                "reason": format!("Case {i}"),
                "bundle": bnd
            }))
            .unwrap(),
        )
        .await
        .json()
        .await
        .unwrap();
        let apl: AppealCase = client
            .post(format!("{base}/api/v1/appeals"))
            .json(&json!({
                "reportId": sub.report.report_id,
                "appealToken": sub.appeal_token,
                "statement": format!("Appeal {i}")
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let decision = if i < 3 { "OVERTURN" } else { "UPHOLD" };
        assert_eq!(
            client
                .post(format!("{base}/api/v1/appeals/{}/resolve", apl.appeal_id))
                .bearer_auth(&creds.owner_token)
                .json(&json!({"decision": decision, "verdictNote": format!("V{i}")}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            200
        );
    }
    let sloppy_after = server
        .service()
        .database()
        .find_server_by_key_id(&sloppy.key_id)
        .await
        .unwrap()
        .unwrap();
    assert!(sloppy_after.info.slashed);
    assert_eq!(sloppy_after.role, GovernanceRole::Readonly);
    assert!(sloppy_after.info.credibility_score < 0.25);

    // 6. Sticky Steward requirement across APPEALED for rivalCluster=true reports
    let rival_bnd = build_signed_bundle(
        &victim,
        &player_a,
        IncidentCategory::HarassmentRaid,
        Severity::Severe,
        false,
        "Rival dispute",
    );
    let rival_sub: ReportSubmissionResponse = post_signed(
        &client,
        &base,
        &victim,
        "/api/v1/reports",
        &serde_json::to_string(&json!({
            "reporter": reporter,
            "target": player_a,
            "rivalCluster": true,
            "category": "HARASSMENT_RAID",
            "severity": "SEVERE",
            "evidenceTier": "E1_TELEMETRY",
            "reason": "Rival dispute",
            "bundle": rival_bnd
        }))
        .unwrap(),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(rival_sub.report.status, ReportStatus::EscalatedSteward);
    let rival_apl: AppealCase = client
        .post(format!("{base}/api/v1/appeals"))
        .json(&json!({
            "reportId": rival_sub.report.report_id,
            "appealToken": rival_sub.appeal_token,
            "statement": "Rival appeal"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Ordinary REVIEWER MUST get 403 even though status is APPEALED and targetIsPrivileged=false
    assert_eq!(
        client
            .post(format!("{base}/api/v1/appeals/{}/resolve", rival_apl.appeal_id))
            .bearer_auth(&creds.reviewer_token)
            .json(&json!({"decision": "UPHOLD", "verdictNote": "Rev try"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    // Independent OWNER/STEWARD succeeds and UPHOLD restores ESCALATED_STEWARD
    let steward_res: Value = client
        .post(format!("{base}/api/v1/appeals/{}/resolve", rival_apl.appeal_id))
        .bearer_auth(&creds.owner_token)
        .json(&json!({"decision": "UPHOLD", "verdictNote": "Steward upheld"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(steward_res["report"]["status"], json!("ESCALATED_STEWARD"));

    server.stop().await;
}

#[tokio::test]
async fn signed_intel_feed_etag_offline_exclusion_overturn_and_path_prefix_routing() {
    use yunqisentinel_hub::crypto::ed25519::decode_public_key_base64;
    use yunqisentinel_hub::crypto::intel_feed;
    use yunqisentinel_hub::models::SignedIntelFeed;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = HubConfig::for_test(dir.path()).unwrap();
    // Simulate canonical production root domain deployment: https://sentinel.yunqimc.cn
    // (must serve root /api/v1/* AND maintain built-in legacy /sentinel/api/v1/* compatibility!)
    cfg.public_url = "https://sentinel.yunqimc.cn".to_string();
    assert_eq!(cfg.base_path(), "");
    assert_eq!(cfg.mount_prefixes(), vec!["/sentinel".to_string()]);

    let server = SentinelHubServer::start(cfg).await.unwrap();
    let base = server.base_url();
    let prefixed_base = format!("{base}/sentinel");
    let creds = server.service().bootstrap_credentials().unwrap().clone();
    let hub_pub = decode_public_key_base64(&creds.hub_public_key_base64).unwrap();
    let client = http_client();

    // 1. Minimal public GET routes work BOTH at canonical root (/api/v1/...) AND legacy path (/sentinel/api/v1/...)!
    for prefix in [&base, &prefixed_base] {
        let h_resp = client.get(format!("{prefix}/api/v1/health")).send().await.unwrap();
        assert_eq!(h_resp.status().as_u16(), 200);

        let f_resp = client.get(format!("{prefix}/api/v1/intel/feed")).send().await.unwrap();
        assert_eq!(f_resp.status().as_u16(), 200);
        let etag = f_resp
            .headers()
            .get("etag")
            .expect("ETag header present")
            .to_str()
            .unwrap()
            .to_string();
        assert!(f_resp.headers().get("cache-control").is_some());
        let feed: SignedIntelFeed = f_resp.json().await.unwrap();
        assert!(intel_feed::verify_feed(&feed, Some(&hub_pub)));
        assert_eq!(feed.entry_count, 0);

        // Conditional If-None-Match -> 304 Not Modified
        let nm_resp = client
            .get(format!("{prefix}/api/v1/intel/feed"))
            .header("If-None-Match", &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(nm_resp.status().as_u16(), 304);

        // STH & consistency proof accessible under prefix
        let sth_resp = client.get(format!("{prefix}/api/v1/audit/sth")).send().await.unwrap();
        assert_eq!(sth_resp.status().as_u16(), 200);
    }

    // Root /appeals redirects to /#/appeals while legacy /sentinel/appeals redirects to /sentinel/#/appeals
    let no_redirect_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let root_app_redir = no_redirect_client
        .get(format!("{base}/appeals?reportId=rep_1"))
        .send()
        .await
        .unwrap();
    assert_eq!(root_app_redir.status().as_u16(), 302);
    assert_eq!(
        root_app_redir.headers().get("location").unwrap().to_str().unwrap(),
        "/#/appeals?reportId=rep_1"
    );
    let app_redir = no_redirect_client
        .get(format!("{prefixed_base}/appeals?reportId=rep_1"))
        .send()
        .await
        .unwrap();
    assert_eq!(app_redir.status().as_u16(), 302);
    assert_eq!(
        app_redir.headers().get("location").unwrap().to_str().unwrap(),
        "/sentinel/#/appeals?reportId=rep_1"
    );

    // 2. Enroll server under prefixed URL with Hub-relative signed path AND verify legacy prefixed signed path!
    let node = enroll_server(
        &client,
        &prefixed_base,
        &creds.owner_token,
        "Prefixed-Node-A",
        "cluster-prefix-a",
        GovernanceRole::MemberServer,
    )
    .await;

    // Submit 1 Mojang online report (Hub-relative path "/api/v1/reports")
    let online_griefer = PlayerIdentity {
        namespace: IdentityNamespace::MojangOnline,
        uuid: "069a79f4-44e9-4726-a5be-fca90e38aaf5".to_string(),
        username: "FeedTargetOnline".to_string(),
        local_server_id: String::new(),
    };
    let bnd_online = build_signed_bundle(&node, &online_griefer, IncidentCategory::TntAbuse, Severity::Severe, false, "Online grief");
    let sub_online: ReportSubmissionResponse = post_signed(
        &client,
        &prefixed_base,
        &node,
        "/api/v1/reports",
        &serde_json::to_string(&json!({
            "reportId": "rpt_feed_online",
            "target": online_griefer,
            "category": "TNT_ABUSE",
            "severity": "SEVERE",
            "evidenceTier": "E1_TELEMETRY",
            "reason": "Online TNT grief",
            "bundle": bnd_online
        }))
        .unwrap(),
    )
    .await
    .json()
    .await
    .unwrap();

    // Submit 1 OFFLINE_LOCAL report signed with legacy prefixed path "/sentinel/api/v1/reports" -> MUST ALSO authenticate,
    // AND MUST NEVER appear in /api/v1/intel/feed!
    let offline_player = PlayerIdentity {
        namespace: IdentityNamespace::OfflineLocal,
        uuid: "11111111-2222-3333-4444-555555555555".to_string(),
        username: "OfflineNeverInFeed".to_string(),
        local_server_id: node.key_id.clone(),
    };
    let bnd_offline = build_signed_bundle(&node, &offline_player, IncidentCategory::TntAbuse, Severity::Severe, false, "Offline grief");
    let offline_body = serde_json::to_string(&json!({
        "reportId": "rpt_feed_offline",
        "target": offline_player,
        "category": "TNT_ABUSE",
        "severity": "SEVERE",
        "evidenceTier": "E1_TELEMETRY",
        "reason": "Offline local only",
        "bundle": bnd_offline
    }))
    .unwrap();
    let legacy_signed_headers = yunqisentinel_hub::crypto::request_signer::sign_request(
        &node.key_pair,
        &node.key_id,
        "POST",
        "/sentinel/api/v1/reports",
        offline_body.as_bytes(),
        now_epoch_sec(),
        yunqisentinel_hub::crypto::ed25519::random_nonce_b64url(16),
    )
    .unwrap();
    let mut legacy_req = client
        .post(format!("{prefixed_base}/api/v1/reports"))
        .header("Content-Type", "application/json")
        .body(offline_body);
    for (k, v) in legacy_signed_headers.to_map() {
        legacy_req = legacy_req.header(k, v);
    }
    let legacy_resp = legacy_req.send().await.unwrap();
    assert_eq!(
        legacy_resp.status().as_u16(),
        201,
        "Legacy v1.0.0 prefixed signing path must remain compatible"
    );

    let pending = server.service().get_signed_intel_feed().await.unwrap().0;
    assert_eq!(pending.entry_count, 0, "OPEN reports must not enter the feed");
    for report_id in ["rpt_feed_online", "rpt_feed_offline"] {
        let vote: VoteSubmissionResponse = client
            .post(format!("{prefixed_base}/api/v1/reports/{report_id}/vote"))
            .bearer_auth(&creds.reviewer_token)
            .json(&json!({"decision":"CONFIRM", "verifiedTier":"E2_PEER_VERIFIED"}))
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(vote.report.status, ReportStatus::Confirmed);
        assert_eq!(vote.report.evidence_tier, EvidenceTier::E2PeerVerified);
    }
    let local = server.service().evaluate_player_risk(&offline_player.uuid, None).await.unwrap();
    assert!(local.profile.local_risk > 0.0);

    // 3. Fetch signed intel feed: MUST contain ONLY online_griefer, NEVER offline_player!
    let feed_after_submit: SignedIntelFeed = client
        .get(format!("{prefixed_base}/api/v1/intel/feed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(intel_feed::verify_feed(&feed_after_submit, Some(&hub_pub)));
    assert_eq!(feed_after_submit.entry_count, 1);
    assert_eq!(feed_after_submit.entries[0].identity.uuid, online_griefer.uuid);
    assert_eq!(feed_after_submit.entries[0].latest_report_id, "rpt_feed_online");

    // 4. Appeal + OVERTURN -> online_griefer disappears from signed intel feed immediately!
    let apl: AppealCase = client
        .post(format!("{prefixed_base}/api/v1/appeals"))
        .json(&json!({
            "reportId": "rpt_feed_online",
            "appealToken": sub_online.appeal_token,
            "statement": "False report"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let appealed = server.service().get_signed_intel_feed().await.unwrap().0;
    assert_eq!(appealed.entry_count, 0, "APPEALED must stop scoring before resolution");
    assert_eq!(
        client
            .post(format!("{prefixed_base}/api/v1/appeals/{}/resolve", apl.appeal_id))
            .bearer_auth(&creds.reviewer_token)
            .json(&json!({"decision": "OVERTURN", "verdictNote": "Cleared"}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let feed_after_overturn: SignedIntelFeed = client
        .get(format!("{prefixed_base}/api/v1/intel/feed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(intel_feed::verify_feed(&feed_after_overturn, Some(&hub_pub)));
    assert_eq!(feed_after_overturn.entry_count, 0, "Overturned report must vanish from signed intel feed");

    server.stop().await;
}
