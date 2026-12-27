use crate::config::HubConfig;
use crate::crypto::replay_guard::RejectReason;
use crate::crypto::request_signer::{
    SignedHeaders, HEADER_BODY_SHA256, HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
};
use crate::error::{HubError, HubResult};
use crate::models::{
    AnomalyAlert, AppealResolveRequest, AppealSubmitRequest, AuthPrincipal, AuthVerifyResponse,
    EvidenceBundle, EvasionTelemetryRequest, IdentityNamespace, PunishmentPublishRequest,
    PunishmentRevokeRequest, ReportStatus, ReportSubmissionRequest, ServerInviteRequest,
    ServerRegisterRequest, VoteSubmissionRequest,
};
use crate::service::HubGovernanceService;
use crate::sse::SseEventBroker;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Query, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use rust_embed::RustEmbed;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tracing::{info, warn};

const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

#[derive(RustEmbed)]
#[folder = "../webui/dist/"]
struct WebUiAssets;

pub struct SentinelHubServer {
    service: Arc<HubGovernanceService>,
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    maintenance_handles: Vec<tokio::task::JoinHandle<()>>,
    server_handle: Option<tokio::task::JoinHandle<()>>,
}

impl SentinelHubServer {
    pub async fn start(config: HubConfig) -> Result<Self, String> {
        let broker = Arc::new(SseEventBroker::default());
        Self::start_with_broker(config, broker).await
    }

    pub async fn start_with_broker(
        config: HubConfig,
        broker: Arc<SseEventBroker>,
    ) -> Result<Self, String> {
        let service = Arc::new(HubGovernanceService::new(config.clone(), broker).await?);
        let bind_addr = format!("{}:{}", config.host, config.port);
        let listener = TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| format!("Failed binding HTTP listener on {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed reading bound address: {e}"))?;
        service.update_effective_port(local_addr.port());

        let app = build_router(Arc::clone(&service));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let server_handle = tokio::spawn(async move {
            let res = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(e) = res {
                warn!("HTTP server terminated with error: {e}");
            }
        });

        let mut maintenance_handles = Vec::new();

        // Periodic 30-day evasion telemetry purge (every 6 hours)
        {
            let svc = Arc::clone(&service);
            maintenance_handles.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
                interval.tick().await; // skip immediate tick (already purged on startup)
                loop {
                    interval.tick().await;
                    match svc.purge_expired_evasion_signals().await {
                        Ok(n) if n > 0 => {
                            info!("Purged {n} expired (>30d) evasion telemetry records");
                        }
                        Err(e) => warn!("Failed to purge expired evasion telemetry: {e}"),
                        _ => {}
                    }
                }
            }));
        }

        // Optional background IPDB open-feed refresh
        if config.auto_refresh_ip_feeds {
            let svc = Arc::clone(&service);
            let period_secs = (config.ip_feed_refresh_minutes.max(5) as u64) * 60;
            maintenance_handles.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(period_secs));
                loop {
                    interval.tick().await;
                    svc.refresh_ip_feeds_background().await;
                }
            }));
        }

        let eff_cfg = service.config();
        info!(
            "YunqiSentinel Federation Hub (Rust) '{}' listening on {}:{} (publicUrl={}, hubKeyId={})",
            eff_cfg.hub_name,
            eff_cfg.host,
            local_addr.port(),
            eff_cfg.public_url,
            service.hub_key_id()
        );

        Ok(Self {
            service,
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            maintenance_handles,
            server_handle: Some(server_handle),
        })
    }

    pub fn service(&self) -> &Arc<HubGovernanceService> {
        &self.service
    }

    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn base_url(&self) -> String {
        let host = if self.service.config().host == "0.0.0.0" {
            "127.0.0.1".to_string()
        } else {
            self.service.config().host
        };
        format!("http://{host}:{}", self.port())
    }

    pub async fn stop(mut self) {
        for h in self.maintenance_handles.drain(..) {
            h.abort();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.server_handle.take() {
            let _ = h.await;
        }
        self.service.close().await;
    }
}

pub fn build_router(service: Arc<HubGovernanceService>) -> Router {
    let mut router = build_mounted_routes();
    for prefix in service.config().mount_prefixes() {
        let nested = build_mounted_routes().fallback(serve_static_or_not_found);
        router = router.nest(&prefix, nested);
    }
    router
        .fallback(serve_static_or_not_found)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&service),
            cors_and_security_headers,
        ))
        .with_state(service)
}

fn build_mounted_routes() -> Router<Arc<HubGovernanceService>> {
    Router::new()
        // Convenience appeals redirect
        .route("/appeals", get(redirect_appeals))
        .route("/appeals/", get(redirect_appeals))
        // Health, Public Signed Intel Feed & Auth
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/intel/feed", get(handle_intel_feed))
        .route("/api/v1/auth/verify", post(handle_auth_verify))
        // Live SSE Stream
        .route("/api/v1/events/stream", get(handle_sse_stream))
        // Server Nodes & Enrollment
        .route("/api/v1/servers", get(handle_list_servers))
        .route("/api/v1/servers/invite", post(handle_server_invite))
        .route("/api/v1/servers/register", post(handle_server_register))
        // Reports, Evidence Bundles & Quorum Voting
        .route(
            "/api/v1/reports",
            get(handle_list_reports).post(handle_submit_report),
        )
        .route("/api/v1/reports/{id}", get(handle_report_detail))
        .route("/api/v1/reports/{id}/vote", post(handle_vote_on_report))
        // Dynamic Player Risk Profile
        .route("/api/v1/players/{query}/risk", get(handle_player_risk))
        // Cross-Server Punishment & Revocation Sync
        .route(
            "/api/v1/punishments",
            get(handle_list_punishments).post(handle_publish_punishment),
        )
        .route(
            "/api/v1/punishments/{id}/revoke",
            post(handle_revoke_punishment),
        )
        // Appeals & Overturn Reversal
        .route(
            "/api/v1/appeals",
            get(handle_list_appeals).post(handle_submit_appeal),
        )
        .route("/api/v1/appeals/{id}/resolve", post(handle_resolve_appeal))
        // Anomaly Alerts
        .route(
            "/api/v1/anomalies",
            get(handle_list_anomalies).post(handle_submit_anomaly),
        )
        // Tier 3 Opt-In Evasion Telemetry
        .route(
            "/api/v1/evasion/telemetry",
            post(handle_evasion_telemetry),
        )
        // Offline Dual-Stack IPv4/IPv6 Intelligence
        .route("/api/v1/ip/lookup", get(handle_ip_lookup))
        .route("/api/v1/ip/feeds", get(handle_ip_feeds))
        .route("/api/v1/ip/refresh", post(handle_ip_refresh))
        // Transparency Merkle Audit Log (RFC 9162)
        .route("/api/v1/audit/entries", get(handle_audit_entries))
        .route("/api/v1/audit/sth", get(handle_audit_sth))
        .route("/api/v1/audit/consistency", get(handle_audit_consistency))
        .route("/api/v1/audit/inclusion", get(handle_audit_inclusion))
        // Embedded React WebUI (/)
        .route("/", get(serve_webui_index))
}

async fn cors_and_security_headers(
    State(svc): State<Arc<HubGovernanceService>>,
    req: Request,
    next: Next,
) -> Response {
    let cors_origin = svc.config().cors_allow_origin;
    let is_options = req.method() == Method::OPTIONS;

    let mut resp = if is_options {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&cors_origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    let allow_headers = format!(
        "Content-Type, Authorization, Accept, X-YS-Idempotency-Key, {HEADER_KEY_ID}, {HEADER_TIMESTAMP}, {HEADER_NONCE}, {HEADER_BODY_SHA256}, {HEADER_SIGNATURE}"
    );
    if let Ok(v) = HeaderValue::from_str(&allow_headers) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

// ---- Handlers ----

async fn redirect_appeals(
    State(svc): State<Arc<HubGovernanceService>>,
    OriginalUri(original_uri): OriginalUri,
    uri: Uri,
) -> Response {
    let cfg = svc.config();
    let orig_path = original_uri.path();
    let active_prefix = cfg
        .mount_prefixes()
        .into_iter()
        .find(|p| {
            orig_path == p
                || orig_path
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .unwrap_or_else(|| cfg.base_path());
    let target = match uri.query() {
        Some(qs) if !qs.is_empty() => format!("{active_prefix}/#/appeals?{qs}"),
        _ => format!("{active_prefix}/#/appeals"),
    };
    (
        StatusCode::FOUND,
        [(
            header::LOCATION,
            HeaderValue::from_str(&target).unwrap_or_else(|_| HeaderValue::from_static("/#/appeals")),
        )],
    )
        .into_response()
}

async fn handle_health(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    json_ok(svc.get_health().await?)
}

async fn handle_intel_feed(
    State(svc): State<Arc<HubGovernanceService>>,
    headers: HeaderMap,
) -> HubResult<Response> {
    let (feed, etag) = svc.get_signed_intel_feed().await?;
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && etag_matches(inm, &etag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, v);
        }
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=60"));
        h.insert(
            HeaderName::from_static("x-ys-feed-schema"),
            HeaderValue::from_static("1"),
        );
        return Ok(resp);
    }

    let mut resp = (StatusCode::OK, Json(feed)).into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=60"));
    h.insert(
        HeaderName::from_static("x-ys-feed-schema"),
        HeaderValue::from_static("1"),
    );
    Ok(resp)
}

async fn handle_auth_verify(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let principal = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    json_ok(AuthVerifyResponse {
        role: principal.role,
        actor_key_id: principal.actor_key_id,
        display_name: principal.display_name,
        cluster_id: principal.cluster_id,
    })
}

async fn handle_sse_stream(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    let Some(sub) = svc.sse_broker().try_subscribe() else {
        return Err(HubError::service_unavailable(format!(
            "SSE subscriber limit reached ({})",
            svc.sse_broker().max_clients()
        )));
    };

    let (rx, guard) = sub.into_parts();
    let initial = stream::once(async { Ok::<Event, Infallible>(Event::default().comment("connected")) });
    // Keep `guard` owned inside the stream so its Drop runs only when the SSE client disconnects!
    let live = stream::unfold(
        (BroadcastStream::new(rx), guard),
        |(mut rx_stream, guard)| async move {
            loop {
                match rx_stream.next().await {
                    Some(Ok(msg)) => {
                        let ev = Event::default().event(msg.event_type).data(msg.data_json);
                        return Some((Ok::<Event, Infallible>(ev), (rx_stream, guard)));
                    }
                    Some(Err(_lagged)) => continue,
                    None => return None,
                }
            }
        },
    );

    let sse = Sse::new(initial.chain(live))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(25)).text("heartbeat"));

    let mut resp = sse.into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}

async fn handle_list_servers(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    json_ok(svc.list_servers().await?)
}

async fn handle_server_invite(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: ServerInviteRequest = parse_json_body(&body)?;
    json_created(svc.create_server_invite(&caller, req).await?)
}

async fn handle_server_register(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let optional_bearer = authenticate_bearer_only(&svc, &headers).await?;
    let req: ServerRegisterRequest = parse_json_body(&body)?;
    let candidate_paths = candidate_signed_paths(&svc, &uri);
    let resp = svc
        .register_server(
            req,
            optional_bearer.as_ref(),
            method.as_str(),
            &candidate_paths,
            &body,
            &headers,
        )
        .await?;
    json_created(resp)
}

async fn handle_list_reports(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let status = parse_optional_report_status(params.get("status").map(String::as_str))?;
    let target = params.get("target").map(String::as_str);
    let limit = parse_int_param(params.get("limit").map(String::as_str), 100)?;
    json_ok(svc.list_reports(status, target, limit).await?)
}

async fn handle_submit_report(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: ReportSubmissionRequest = parse_json_body(&body)?;
    json_created(svc.submit_report(&caller, req).await?)
}

async fn handle_report_detail(
    State(svc): State<Arc<HubGovernanceService>>,
    AxumPath(report_id): AxumPath<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &[], false).await?;
    json_ok(svc.get_report_detail(&report_id, caller.is_some()).await?)
}

async fn handle_vote_on_report(
    State(svc): State<Arc<HubGovernanceService>>,
    AxumPath(report_id): AxumPath<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: VoteSubmissionRequest = parse_json_body(&body)?;
    json_ok(svc.vote_on_report(&caller, &report_id, req).await?)
}

async fn handle_player_risk(
    State(svc): State<Arc<HubGovernanceService>>,
    AxumPath(query): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let ns = parse_optional_namespace(params.get("namespace").map(String::as_str))?;
    json_ok(svc.evaluate_player_risk(&query, ns).await?)
}

async fn handle_list_punishments(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let since = parse_long_param(params.get("since").map(String::as_str), 0)?;
    let limit = parse_int_param(params.get("limit").map(String::as_str), 100)?;
    json_ok(svc.list_punishments(since, limit).await?)
}

async fn handle_publish_punishment(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: PunishmentPublishRequest = parse_json_body(&body)?;
    json_created(svc.publish_punishment(&caller, req).await?)
}

async fn handle_revoke_punishment(
    State(svc): State<Arc<HubGovernanceService>>,
    AxumPath(event_id): AxumPath<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: Option<PunishmentRevokeRequest> = parse_json_body_opt(&body)?;
    json_ok(svc.revoke_punishment(&caller, &event_id, req).await?)
}

async fn handle_list_appeals(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    json_ok(svc.list_appeals(false).await?)
}

async fn handle_submit_appeal(
    State(svc): State<Arc<HubGovernanceService>>,
    body: Bytes,
) -> HubResult<Response> {
    let req: AppealSubmitRequest = parse_json_body(&body)?;
    json_created(svc.submit_appeal(req).await?)
}

async fn handle_resolve_appeal(
    State(svc): State<Arc<HubGovernanceService>>,
    AxumPath(appeal_id): AxumPath<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: AppealResolveRequest = parse_json_body(&body)?;
    json_ok(svc.resolve_appeal(&caller, &appeal_id, req).await?)
}

async fn handle_list_anomalies(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &[], false).await?;
    let limit = parse_int_param(params.get("limit").map(String::as_str), 50)?;
    json_ok(svc.list_anomalies(limit, caller.is_some()).await?)
}

async fn handle_submit_anomaly(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    if body.is_empty() {
        return Err(HubError::bad_request(
            "AnomalyAlert JSON body is required",
        ));
    }
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|e| HubError::bad_request(format!("Malformed JSON request body: {e}")))?;
    let Some(obj) = parsed.as_object() else {
        return Err(HubError::bad_request("Expected JSON object"));
    };
    let (alert, bundle): (AnomalyAlert, Option<EvidenceBundle>) =
        if let Some(alert_val) = obj.get("alert").filter(|v| v.is_object()) {
            let a = serde_json::from_value(alert_val.clone())
                .map_err(|e| HubError::bad_request(format!("Invalid AnomalyAlert: {e}")))?;
            let b = match obj.get("bundle") {
                Some(v) if !v.is_null() => Some(
                    serde_json::from_value(v.clone())
                        .map_err(|e| HubError::bad_request(format!("Invalid EvidenceBundle: {e}")))?,
                ),
                _ => None,
            };
            (a, b)
        } else {
            let a = serde_json::from_value(parsed)
                .map_err(|e| HubError::bad_request(format!("Invalid AnomalyAlert: {e}")))?;
            (a, None)
        };
    json_created(svc.submit_anomaly(&caller, alert, bundle).await?)
}

async fn handle_evasion_telemetry(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    let req: EvasionTelemetryRequest = parse_json_body(&body)?;
    json_created(svc.submit_evasion_telemetry(&caller, req).await?)
}

async fn handle_ip_lookup(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    json_ok(svc.lookup_ip(params.get("ip").map(String::as_str))?)
}

async fn handle_ip_feeds(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    json_ok(svc.get_ip_feeds())
}

async fn handle_ip_refresh(
    State(svc): State<Arc<HubGovernanceService>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> HubResult<Response> {
    let caller = authenticate(&svc, &method, &uri, &headers, &body, true)
        .await?
        .expect("required auth");
    json_ok(svc.refresh_ip_feeds(&caller).await?)
}

async fn handle_audit_entries(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let limit = parse_int_param(params.get("limit").map(String::as_str), 50)?;
    json_ok(svc.get_audit_entries(limit)?)
}

async fn handle_audit_sth(State(svc): State<Arc<HubGovernanceService>>) -> HubResult<Response> {
    json_ok(svc.issue_signed_tree_head()?)
}

async fn handle_audit_consistency(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let from_raw = params
        .get("from")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| HubError::bad_request("Query parameter 'from' is required"))?;
    let from = parse_long_strict(from_raw, "from")?;
    let to = match params
        .get("to")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => Some(parse_long_strict(raw, "to")?),
        None => None,
    };
    json_ok(svc.get_consistency_proof(from, to)?)
}

async fn handle_audit_inclusion(
    State(svc): State<Arc<HubGovernanceService>>,
    Query(params): Query<HashMap<String, String>>,
) -> HubResult<Response> {
    let idx_raw = params
        .get("index")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| HubError::bad_request("Query parameter 'index' is required"))?;
    let idx = parse_long_strict(idx_raw, "index")?;
    let size = match params
        .get("treeSize")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Some(raw) => Some(parse_long_strict(raw, "treeSize")?),
        None => None,
    };
    json_ok(svc.get_inclusion_proof(idx, size)?)
}

// ---- Embedded WebUI Static File Serving ----

async fn serve_webui_index() -> Response {
    serve_embedded_file("index.html")
        .unwrap_or_else(|| HubError::not_found("WebUI assets not embedded").into_response())
}

async fn serve_static_or_not_found(uri: Uri) -> Response {
    let raw_path = uri.path();
    if raw_path.starts_with("/api/") {
        return HubError::not_found(format!("Endpoint not found: {raw_path}")).into_response();
    }
    let rel = raw_path.trim_start_matches('/');
    if !rel.is_empty()
        && let Some(resp) = serve_embedded_file(rel)
    {
        return resp;
    }
    HubError::not_found(format!("Not found: {raw_path}")).into_response()
}

fn serve_embedded_file(path: &str) -> Option<Response> {
    let file = WebUiAssets::get(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    if path.starts_with("assets/") {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    Some(resp)
}

// ---- Dual Authentication Middleware (Bearer RBAC + Ed25519 ReplayGuard) ----

async fn authenticate(
    svc: &HubGovernanceService,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    required: bool,
) -> HubResult<Option<AuthPrincipal>> {
    // 1. Bearer Admin/Reviewer Token
    if let Some(bearer) = authenticate_bearer_only(svc, headers).await? {
        return Ok(Some(bearer));
    }

    // 2. Ed25519 Signed Server Request (X-YS-*)
    let has_signed_headers =
        headers.contains_key("x-ys-signature") || headers.contains_key("x-ys-keyid");
    if has_signed_headers {
        let Some(parsed) = SignedHeaders::from_header_map(headers) else {
            return Err(HubError::unauthorized(
                "Ed25519 authentication failed (MISSING_HEADERS): Missing or malformed X-YS-* authentication headers",
            ));
        };

        let candidate_paths = candidate_signed_paths(svc, uri);
        let primary_path = candidate_paths
            .first()
            .map(String::as_str)
            .unwrap_or("/");
        // Stage 1 & 2 (O(1) timestamp window + body SHA-256) BEFORE any database lookup!
        let pre = svc
            .replay_guard()
            .precheck_stage1_and_stage2(method.as_str(), primary_path, body, &parsed);
        if !pre.accepted {
            return Err(HubError::unauthorized(format!(
                "Ed25519 authentication failed ({}): {}",
                pre.reason.as_str(),
                pre.detail
            )));
        }
        let pub_key_opt = svc.lookup_server_public_key(&parsed.key_id).await?;
        let res = svc.replay_guard().verify_any_path(
            method.as_str(),
            &candidate_paths,
            body,
            &parsed,
            |_| pub_key_opt,
        );
        if !res.accepted {
            return Err(match res.reason {
                RejectReason::ReplayDetected => {
                    HubError::conflict(format!("Replay attack rejected: {}", res.detail))
                }
                RejectReason::ReplayCacheFull => {
                    HubError::too_many_requests("Replay cache capacity reached")
                }
                RejectReason::UnknownKey
                    if svc
                        .is_server_permanently_revoked_by_id(&parsed.key_id)
                        .await? =>
                {
                    HubError::forbidden("Server key revoked")
                }
                _ => HubError::unauthorized(format!(
                    "Ed25519 authentication failed ({}): {}",
                    res.reason.as_str(),
                    res.detail
                )),
            });
        }

        let principal = svc
            .resolve_server_principal(&parsed.key_id)
            .await?
            .ok_or_else(|| {
                HubError::unauthorized(format!(
                    "Server node no longer registered: {}",
                    parsed.key_id
                ))
            })?;
        return Ok(Some(principal));
    }

    if required {
        return Err(HubError::unauthorized(
            "Authentication required: provide Authorization Bearer token or X-YS-* Ed25519 signature headers",
        ));
    }
    Ok(None)
}

async fn authenticate_bearer_only(
    svc: &HubGovernanceService,
    headers: &HeaderMap,
) -> HubResult<Option<AuthPrincipal>> {
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("Bearer ") {
        let token = trimmed[7..].trim();
        let principal = svc
            .authenticate_bearer_token(token)
            .await?
            .ok_or_else(|| HubError::unauthorized("Invalid or unrecognized Bearer token"))?;
        return Ok(Some(principal));
    }
    Err(HubError::unauthorized(
        "Unsupported Authorization scheme; expected 'Bearer <token>'",
    ))
}

fn signed_path_with_query(uri: &Uri) -> String {
    match uri.path_and_query() {
        Some(pq) => pq.as_str().to_string(),
        None => uri.path().to_string(),
    }
}

fn candidate_signed_paths(svc: &HubGovernanceService, uri: &Uri) -> Vec<String> {
    let raw = signed_path_with_query(uri);
    let prefixes = svc.config().mount_prefixes();
    let mut paths = Vec::with_capacity(prefixes.len() + 2);
    let mut push_unique = |candidate: String| {
        if !paths.iter().any(|p| p == &candidate) {
            paths.push(candidate);
        }
    };

    // If the incoming URI still carries a known prefix, add the Hub-relative path first.
    for prefix in &prefixes {
        if let Some(stripped) = raw.strip_prefix(prefix.as_str())
            && (stripped.is_empty() || stripped.starts_with('/') || stripped.starts_with('?'))
        {
            let normalized = if stripped.is_empty() || stripped.starts_with('?') {
                format!("/{stripped}")
            } else {
                stripped.to_string()
            };
            push_unique(normalized);
        }
    }

    push_unique(raw.clone());

    // Also accept legacy v1.0.0 prefixed signing paths (e.g. "/sentinel/api/v1/...") even when
    // deployed at root ("https://sentinel.yunqimc.cn") or behind a prefix-stripping reverse proxy.
    for prefix in &prefixes {
        if !raw.starts_with(prefix.as_str()) {
            push_unique(format!("{prefix}{raw}"));
        }
    }

    paths
}

fn etag_matches(if_none_match: &str, current_etag: &str) -> bool {
    let target = current_etag.trim().trim_start_matches("W/").trim();
    for part in if_none_match.split(',') {
        let candidate = part.trim();
        if candidate == "*" {
            return true;
        }
        let norm = candidate.trim_start_matches("W/").trim();
        if norm == target {
            return true;
        }
    }
    false
}

// ---- JSON & Query Parsing Helpers ----

fn json_ok<T: Serialize>(value: T) -> HubResult<Response> {
    Ok((StatusCode::OK, Json(value)).into_response())
}

fn json_created<T: Serialize>(value: T) -> HubResult<Response> {
    Ok((StatusCode::CREATED, Json(value)).into_response())
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8]) -> HubResult<T> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(HubError::bad_request("JSON request body is required"));
    }
    serde_json::from_slice(body)
        .map_err(|e| HubError::bad_request(format!("Malformed JSON request body: {e}")))
}

fn parse_json_body_opt<T: DeserializeOwned>(body: &[u8]) -> HubResult<Option<T>> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let val = serde_json::from_slice(body)
        .map_err(|e| HubError::bad_request(format!("Malformed JSON request body: {e}")))?;
    Ok(Some(val))
}

fn parse_optional_report_status(raw: Option<&str>) -> HubResult<Option<ReportStatus>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.eq_ignore_ascii_case("ALL") {
        return Ok(None);
    }
    ReportStatus::from_str_opt(s)
        .map(Some)
        .ok_or_else(|| HubError::bad_request(format!("Unknown ReportStatus filter: {s}")))
}

fn parse_optional_namespace(raw: Option<&str>) -> HubResult<Option<IdentityNamespace>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    IdentityNamespace::from_str_opt(s)
        .map(Some)
        .ok_or_else(|| HubError::bad_request(format!("Unknown IdentityNamespace filter: {s}")))
}

fn parse_int_param(raw: Option<&str>, fallback: i32) -> HubResult<i32> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(fallback);
    };
    s.parse::<i32>()
        .map_err(|_| HubError::bad_request(format!("Invalid integer parameter: {s}")))
}

fn parse_long_param(raw: Option<&str>, fallback: i64) -> HubResult<i64> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(fallback);
    };
    s.parse::<i64>()
        .map_err(|_| HubError::bad_request(format!("Invalid long parameter: {s}")))
}

fn parse_long_strict(raw: &str, name: &str) -> HubResult<i64> {
    raw.trim()
        .parse::<i64>()
        .map_err(|_| HubError::bad_request(format!("Invalid integer parameter '{name}': {raw}")))
}
