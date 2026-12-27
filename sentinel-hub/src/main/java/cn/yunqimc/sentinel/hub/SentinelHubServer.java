package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.crypto.ReplayGuard;
import cn.yunqimc.sentinel.crypto.RequestSigner;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import io.javalin.Javalin;
import io.javalin.http.Context;
import io.javalin.http.HttpStatus;
import io.javalin.http.sse.SseClient;
import io.javalin.http.staticfiles.Location;
import io.javalin.json.JsonMapper;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.reflect.Type;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Self-contained Javalin 6.7.0 HTTP, SSE, and embedded React WebUI server for the YunqiSentinel Federation Hub.
 *
 * <p>Supports clean {@link #start()}, {@link #stop()}, and {@link #port()} lifecycle so both production
 * deployments and ephemeral-port ({@code port = 0}) integration tests run seamlessly.
 */
public final class SentinelHubServer implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(SentinelHubServer.class);

    private final HubConfig config;
    private final HubGovernanceService service;
    private final Javalin app;
    private final ScheduledExecutorService maintenanceScheduler;
    private volatile boolean started;
    private volatile boolean closed;

    public SentinelHubServer(HubConfig config) {
        this(config, new HubGovernanceService(config));
    }

    public SentinelHubServer(HubConfig config, HubGovernanceService service) {
        this.config = Objects.requireNonNull(config, "config");
        this.service = Objects.requireNonNull(service, "service");
        this.maintenanceScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "yunqisentinel-hub-maintenance");
            t.setDaemon(true);
            return t;
        });
        this.app = buildJavalinApp();
    }

    public HubGovernanceService service() {
        return service;
    }

    public HubConfig config() {
        return service.config();
    }

    public Optional<HubModels.BootstrapCredentials> bootstrapCredentials() {
        return service.bootstrapCredentials();
    }

    public synchronized SentinelHubServer start() {
        if (started) {
            return this;
        }
        app.start(config.host(), config.port());
        int boundPort = app.port();
        service.updateEffectivePort(boundPort);
        started = true;

        // Periodic 30-day evasion telemetry purge (every 6 hours)
        maintenanceScheduler.scheduleAtFixedRate(() -> {
            try {
                int purged = service.purgeExpiredEvasionSignals();
                if (purged > 0) {
                    LOG.info("Purged {} expired (>30d) evasion telemetry records", purged);
                }
            } catch (RuntimeException e) {
                LOG.warn("Failed to purge expired evasion telemetry: {}", e.getMessage());
            }
        }, 6, 6, TimeUnit.HOURS);

        // Optional background IPDB open-feed refresh
        if (config.autoRefreshIpFeeds()) {
            long periodMin = Math.max(5, config.ipFeedRefreshMinutes());
            maintenanceScheduler.scheduleAtFixedRate(
                    service::refreshIpFeedsBackground,
                    0,
                    periodMin,
                    TimeUnit.MINUTES
            );
        }

        LOG.info("YunqiSentinel Federation Hub '{}' listening on {}:{} (publicUrl={}, hubKeyId={})",
                service.config().hubName(),
                config.host(),
                boundPort,
                service.config().publicUrl(),
                service.hubIdentity().keyId());
        return this;
    }

    public int port() {
        return app.port();
    }

    public String baseUrl() {
        String host = "0.0.0.0".equals(config.host()) ? "127.0.0.1" : config.host();
        return "http://" + host + ":" + port();
    }

    public synchronized void stop() {
        if (closed) {
            return;
        }
        closed = true;
        maintenanceScheduler.shutdownNow();
        try {
            if (started) {
                app.stop();
            }
        } finally {
            service.close();
        }
    }

    @Override
    public void close() {
        stop();
    }

    // ---- Javalin Configuration & Routes ----

    private Javalin buildJavalinApp() {
        boolean hasEmbeddedWebUi = SentinelHubServer.class.getResource("/webui/index.html") != null;

        Javalin javalin = Javalin.create(cfg -> {
            cfg.showJavalinBanner = false;
            cfg.http.defaultContentType = "application/json";
            cfg.http.maxRequestSize = 10L * 1024L * 1024L; // 10 MiB max evidence payload
            cfg.jsonMapper(new SentinelGsonMapper());

            if (hasEmbeddedWebUi) {
                cfg.staticFiles.add(sf -> {
                    sf.hostedPath = "/";
                    sf.directory = "/webui";
                    sf.location = Location.CLASSPATH;
                    sf.headers.put("X-Content-Type-Options", "nosniff");
                    sf.headers.put("X-Frame-Options", "DENY");
                    sf.headers.put("Referrer-Policy", "no-referrer");
                });
            }
        });

        // CORS & security headers
        javalin.before(ctx -> {
            ctx.header("Access-Control-Allow-Origin", config.corsAllowOrigin());
            ctx.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
            ctx.header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization, Accept, X-YS-Idempotency-Key, "
                            + RequestSigner.HEADER_KEY_ID + ", "
                            + RequestSigner.HEADER_TIMESTAMP + ", "
                            + RequestSigner.HEADER_NONCE + ", "
                            + RequestSigner.HEADER_BODY_SHA256 + ", "
                            + RequestSigner.HEADER_SIGNATURE
            );
            ctx.header("X-Content-Type-Options", "nosniff");
            ctx.header("X-Frame-Options", "DENY");
            ctx.header("Referrer-Policy", "no-referrer");
        });
        javalin.options("/*", ctx -> ctx.status(204));

        // Direct link convenience redirect for player self-service appeals
        javalin.get("/appeals", ctx -> {
            String qs = ctx.queryString();
            String target = (qs == null || qs.isBlank()) ? "/#/appeals" : ("/#/appeals?" + qs);
            ctx.redirect(target, HttpStatus.FOUND);
        });
        javalin.get("/appeals/", ctx -> {
            String qs = ctx.queryString();
            String target = (qs == null || qs.isBlank()) ? "/#/appeals" : ("/#/appeals?" + qs);
            ctx.redirect(target, HttpStatus.FOUND);
        });

        // Exception mapping -> structured JSON errors
        javalin.exception(HubException.class, (e, ctx) -> {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", e.getMessage());
            body.put("status", e.statusCode());
            if (!e.extraFields().isEmpty()) {
                body.putAll(e.extraFields());
            }
            ctx.status(e.statusCode()).json(body);
        });
        javalin.exception(JsonSyntaxException.class, (e, ctx) -> {
            ctx.status(400).json(Map.of("error", "Malformed JSON request body: " + e.getMessage(), "status", 400));
        });
        javalin.exception(IllegalArgumentException.class, (e, ctx) -> {
            ctx.status(400).json(Map.of("error", e.getMessage() == null ? "Invalid argument" : e.getMessage(), "status", 400));
        });
        javalin.exception(Exception.class, (e, ctx) -> {
            LOG.error("Unhandled Hub API error on {} {}: {}", ctx.method(), ctx.path(), e.getMessage(), e);
            ctx.status(500).json(Map.of("error", "Internal Hub error", "status", 500));
        });

        // ---- Health, Public Signed Intel Feed & Auth ----
        javalin.get("/api/v1/health", ctx -> ctx.json(service.getHealth()));

        javalin.get("/api/v1/intel/feed", ctx -> {
            HubGovernanceService.SignedIntelFeedEnvelope env = service.getSignedIntelFeed();
            ctx.header("ETag", env.etag());
            ctx.header("Cache-Control", "public, max-age=60");
            ctx.header("X-YS-Feed-Schema", "1");
            String inm = ctx.header("If-None-Match");
            if (inm != null && !inm.isBlank()) {
                String target = env.etag().trim();
                for (String part : inm.split(",")) {
                    String cand = part.trim();
                    if ("*".equals(cand) || target.equals(cand) || target.equals(cand.replaceFirst("^W/", ""))) {
                        ctx.status(304);
                        return;
                    }
                }
            }
            ctx.json(env.feed());
        });

        javalin.post("/api/v1/auth/verify", ctx -> {
            HubModels.AuthPrincipal principal = authenticate(ctx, true);
            ctx.json(new HubModels.AuthVerifyResponse(
                    principal.role(),
                    principal.actorKeyId(),
                    principal.displayName(),
                    principal.clusterId()
            ));
        });

        // ---- Live SSE Stream (bounded concurrent subscribers; rejects excess with 503) ----
        javalin.get("/api/v1/events/stream", ctx -> {
            if (!service.sseBroker().tryReserveSlot()) {
                ctx.status(503).json(Map.of(
                        "error", "SSE subscriber limit reached (" + service.sseBroker().maxClients() + ")",
                        "status", 503
                ));
                return;
            }
            try {
                var res = ctx.res();
                res.setStatus(200);
                res.setCharacterEncoding("UTF-8");
                res.setContentType("text/event-stream");
                res.addHeader("Cache-Control", "no-cache");
                res.addHeader("X-Accel-Buffering", "no");
                res.flushBuffer();
                ctx.async(asyncCfg -> asyncCfg.timeout = 0L, () -> service.sseBroker().registerReserved(new SseClient(ctx)));
            } catch (Exception e) {
                service.sseBroker().releaseUnusedSlot();
                throw e;
            }
        });

        // ---- Server Nodes & Enrollment ----
        javalin.get("/api/v1/servers", ctx -> ctx.json(service.listServers()));

        javalin.post("/api/v1/servers/invite", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            HubModels.ServerInviteRequest req = parseJsonBody(ctx, HubModels.ServerInviteRequest.class);
            ctx.status(201).json(service.createServerInvite(caller, req));
        });

        javalin.post("/api/v1/servers/register", ctx -> {
            HubModels.AuthPrincipal optionalBearer = authenticateBearerOnly(ctx);
            byte[] rawBody = ctx.bodyAsBytes();
            HubModels.ServerRegisterRequest req = SentinelGson.compact()
                    .fromJson(ctx.body(), HubModels.ServerRegisterRequest.class);
            String fullPath = buildSignedPath(ctx, true);
            HubModels.ServerRegisterResponse resp = service.registerServer(
                    req,
                    optionalBearer,
                    ctx.method().name(),
                    fullPath,
                    rawBody,
                    ctx.headerMap()
            );
            ctx.status(201).json(resp);
        });

        // ---- Reports, Evidence Bundles & Quorum Voting ----
        javalin.get("/api/v1/reports", ctx -> {
            ReportStatus status = parseOptionalReportStatus(ctx.queryParam("status"));
            String target = ctx.queryParam("target");
            int limit = parseIntParam(ctx.queryParam("limit"), 100);
            ctx.json(service.listReports(status, target, limit));
        });

        javalin.post("/api/v1/reports", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            HubModels.ReportSubmissionRequest req = parseJsonBody(ctx, HubModels.ReportSubmissionRequest.class);
            ctx.status(201).json(service.submitReport(caller, req));
        });

        javalin.get("/api/v1/reports/{id}", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, false);
            String reportId = ctx.pathParam("id");
            ctx.json(service.getReportDetail(reportId, caller != null));
        });

        javalin.post("/api/v1/reports/{id}/vote", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            String reportId = ctx.pathParam("id");
            HubModels.VoteSubmissionRequest req = parseJsonBody(ctx, HubModels.VoteSubmissionRequest.class);
            ctx.json(service.voteOnReport(caller, reportId, req));
        });

        // ---- Dynamic Player Risk Profile ----
        javalin.get("/api/v1/players/{query}/risk", ctx -> {
            String query = ctx.pathParam("query");
            IdentityNamespace namespace = parseOptionalNamespace(ctx.queryParam("namespace"));
            ctx.json(service.evaluatePlayerRisk(query, namespace));
        });

        // ---- Cross-Server Punishment & Revocation Sync ----
        javalin.get("/api/v1/punishments", ctx -> {
            long since = parseLongParam(ctx.queryParam("since"), 0L);
            int limit = parseIntParam(ctx.queryParam("limit"), 100);
            ctx.json(service.listPunishments(since, limit));
        });

        javalin.post("/api/v1/punishments", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            HubModels.PunishmentPublishRequest req = parseJsonBody(ctx, HubModels.PunishmentPublishRequest.class);
            PunishmentSyncEvent event = service.publishPunishment(caller, req);
            ctx.status(201).json(event);
        });

        javalin.post("/api/v1/punishments/{id}/revoke", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            String eventId = ctx.pathParam("id");
            HubModels.PunishmentRevokeRequest req = parseJsonBodyOrNull(ctx, HubModels.PunishmentRevokeRequest.class);
            ctx.json(service.revokePunishment(caller, eventId, req));
        });

        // ---- Appeals & Overturn Reversal ----
        javalin.get("/api/v1/appeals", ctx -> {
            // Public read redacts raw appeal tokens
            ctx.json(service.listAppeals(false));
        });

        javalin.post("/api/v1/appeals", ctx -> {
            // Public self-service appeal authenticated strictly by (reportId, appealToken)
            HubModels.AppealSubmitRequest req = parseJsonBody(ctx, HubModels.AppealSubmitRequest.class);
            AppealCase created = service.submitAppeal(req);
            ctx.status(201).json(created);
        });

        javalin.post("/api/v1/appeals/{id}/resolve", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            String appealId = ctx.pathParam("id");
            HubModels.AppealResolveRequest req = parseJsonBody(ctx, HubModels.AppealResolveRequest.class);
            ctx.json(service.resolveAppeal(caller, appealId, req));
        });

        // ---- Anomaly Alerts ----
        javalin.get("/api/v1/anomalies", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, false);
            int limit = parseIntParam(ctx.queryParam("limit"), 50);
            ctx.json(service.listAnomalies(limit, caller != null));
        });

        javalin.post("/api/v1/anomalies", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            String raw = ctx.body();
            if (raw == null || raw.isBlank()) {
                throw HubException.badRequest("AnomalyAlert JSON body is required");
            }
            JsonElement parsed = JsonParser.parseString(raw);
            if (!parsed.isJsonObject()) {
                throw HubException.badRequest("Expected JSON object");
            }
            JsonObject obj = parsed.getAsJsonObject();
            AnomalyAlert alert;
            EvidenceBundle bundle = null;
            if (obj.has("alert") && obj.get("alert").isJsonObject()) {
                alert = SentinelGson.compact().fromJson(obj.get("alert"), AnomalyAlert.class);
                if (obj.has("bundle") && !obj.get("bundle").isJsonNull()) {
                    bundle = SentinelGson.compact().fromJson(obj.get("bundle"), EvidenceBundle.class);
                }
            } else {
                alert = SentinelGson.compact().fromJson(obj, AnomalyAlert.class);
            }
            ctx.status(201).json(service.submitAnomaly(caller, alert, bundle));
        });

        // ---- Tier 3 Opt-In Evasion Telemetry ----
        javalin.post("/api/v1/evasion/telemetry", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            HubModels.EvasionTelemetryRequest req = parseJsonBody(ctx, HubModels.EvasionTelemetryRequest.class);
            ctx.status(201).json(service.submitEvasionTelemetry(caller, req));
        });

        // ---- Offline Dual-Stack IPv4/IPv6 Intelligence ----
        javalin.get("/api/v1/ip/lookup", ctx -> {
            String ip = ctx.queryParam("ip");
            ctx.json(service.lookupIp(ip));
        });

        javalin.get("/api/v1/ip/feeds", ctx -> ctx.json(service.getIpFeeds()));

        javalin.post("/api/v1/ip/refresh", ctx -> {
            HubModels.AuthPrincipal caller = authenticate(ctx, true);
            ctx.json(service.refreshIpFeeds(caller));
        });

        // ---- Transparency Merkle Audit Log (RFC 9162) ----
        javalin.get("/api/v1/audit/entries", ctx -> {
            int limit = parseIntParam(ctx.queryParam("limit"), 50);
            ctx.json(service.getAuditEntries(limit));
        });

        javalin.get("/api/v1/audit/sth", ctx -> ctx.json(service.issueSignedTreeHead()));

        javalin.get("/api/v1/audit/consistency", ctx -> {
            String fromRaw = ctx.queryParam("from");
            if (fromRaw == null || fromRaw.isBlank()) {
                throw HubException.badRequest("Query parameter 'from' is required");
            }
            long from = parseLongStrict(fromRaw, "from");
            String toRaw = ctx.queryParam("to");
            Long to = (toRaw == null || toRaw.isBlank()) ? null : parseLongStrict(toRaw, "to");
            ctx.json(service.getConsistencyProof(from, to));
        });

        javalin.get("/api/v1/audit/inclusion", ctx -> {
            String idxRaw = ctx.queryParam("index");
            if (idxRaw == null || idxRaw.isBlank()) {
                throw HubException.badRequest("Query parameter 'index' is required");
            }
            long idx = parseLongStrict(idxRaw, "index");
            String sizeRaw = ctx.queryParam("treeSize");
            Long size = (sizeRaw == null || sizeRaw.isBlank()) ? null : parseLongStrict(sizeRaw, "treeSize");
            ctx.json(service.getInclusionProof(idx, size));
        });

        return javalin;
    }

    // ---- Dual Authentication Middleware (Bearer RBAC + Ed25519 ReplayGuard) ----

    private HubModels.AuthPrincipal authenticate(Context ctx, boolean required) {
        // 1. Bearer Admin/Reviewer Token
        HubModels.AuthPrincipal bearer = authenticateBearerOnly(ctx);
        if (bearer != null) {
            return bearer;
        }

        // 2. Ed25519 Signed Server Request (X-YS-*)
        Map<String, String> headers = ctx.headerMap();
        boolean hasSignedHeaders = headers.keySet().stream()
                .anyMatch(k -> k != null
                        && (k.equalsIgnoreCase(RequestSigner.HEADER_SIGNATURE)
                        || k.equalsIgnoreCase(RequestSigner.HEADER_KEY_ID)));
        if (hasSignedHeaders) {
            byte[] bodyBytes = ctx.bodyAsBytes();
            String method = ctx.method().name();
            String pathWithQuery = buildSignedPath(ctx, true);

            // Strictly verify full path + query string (no insecure query-stripping fallback!)
            ReplayGuard.VerifyResult res = service.replayGuard().verifyHeaders(
                    method,
                    pathWithQuery,
                    bodyBytes,
                    headers,
                    service::lookupServerPublicKey
            );

            if (!res.accepted()) {
                if (res.reason() == ReplayGuard.RejectReason.REPLAY_DETECTED) {
                    throw HubException.conflict("Replay attack rejected: " + res.detail());
                }
                if (res.reason() == ReplayGuard.RejectReason.REPLAY_CACHE_FULL) {
                    throw HubException.tooManyRequests("Replay cache capacity reached");
                }
                if (res.reason() == ReplayGuard.RejectReason.UNKNOWN_KEY) {
                    RequestSigner.SignedHeaders parsed = RequestSigner.SignedHeaders.fromHeaderMap(headers);
                    if (parsed != null && service.isServerPermanentlyRevoked(parsed.keyId())) {
                        throw HubException.forbidden("Server key revoked");
                    }
                }
                throw HubException.unauthorized("Ed25519 authentication failed (" + res.reason() + "): " + res.detail());
            }

            RequestSigner.SignedHeaders parsed = RequestSigner.SignedHeaders.fromHeaderMap(headers);
            if (parsed == null) {
                throw HubException.unauthorized("Missing signed headers");
            }
            return service.resolveServerPrincipal(parsed.keyId())
                    .orElseThrow(() -> HubException.unauthorized("Server node no longer registered: " + parsed.keyId()));
        }

        if (required) {
            throw HubException.unauthorized("Authentication required: provide Authorization Bearer token or X-YS-* Ed25519 signature headers");
        }
        return null;
    }

    private HubModels.AuthPrincipal authenticateBearerOnly(Context ctx) {
        String authHeader = ctx.header("Authorization");
        if (authHeader == null || authHeader.isBlank()) {
            return null;
        }
        String trimmed = authHeader.trim();
        if (trimmed.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = trimmed.substring(7).trim();
            return service.authenticateBearerToken(token)
                    .orElseThrow(() -> HubException.unauthorized("Invalid or unrecognized Bearer token"));
        }
        throw HubException.unauthorized("Unsupported Authorization scheme; expected 'Bearer <token>'");
    }

    private static String buildSignedPath(Context ctx, boolean includeQuery) {
        String rawUri = ctx.req().getRequestURI();
        String path = (rawUri == null || rawUri.isEmpty()) ? ctx.path() : rawUri;
        if (!includeQuery) {
            return path;
        }
        String qs = ctx.queryString();
        return (qs == null || qs.isEmpty()) ? path : (path + "?" + qs);
    }

    private static IdentityNamespace parseOptionalNamespace(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return IdentityNamespace.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw HubException.badRequest("Unknown IdentityNamespace filter: " + raw);
        }
    }

    // ---- Parsing Utilities ----

    private static <T> T parseJsonBody(Context ctx, Class<T> clazz) {
        String raw = ctx.body();
        if (raw == null || raw.isBlank()) {
            throw HubException.badRequest("JSON request body is required");
        }
        T parsed = SentinelGson.compact().fromJson(raw, clazz);
        if (parsed == null) {
            throw HubException.badRequest("Invalid JSON request body");
        }
        return parsed;
    }

    private static <T> T parseJsonBodyOrNull(Context ctx, Class<T> clazz) {
        String raw = ctx.body();
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return SentinelGson.compact().fromJson(raw, clazz);
    }

    private static ReportStatus parseOptionalReportStatus(String raw) {
        if (raw == null || raw.isBlank() || raw.equalsIgnoreCase("ALL")) {
            return null;
        }
        try {
            return ReportStatus.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw HubException.badRequest("Unknown ReportStatus filter: " + raw);
        }
    }

    private static int parseIntParam(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw HubException.badRequest("Invalid integer parameter: " + raw);
        }
    }

    private static long parseLongParam(String raw, long fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            throw HubException.badRequest("Invalid long parameter: " + raw);
        }
    }

    private static long parseLongStrict(String raw, String name) {
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            throw HubException.badRequest("Invalid integer parameter '" + name + "': " + raw);
        }
    }

    /**
     * Javalin {@link JsonMapper} backed by shared {@link SentinelGson#compact()} for 100% consistent
     * Java 21 record serialization across Hub, Plugins, and WebUI.
     */
    private static final class SentinelGsonMapper implements JsonMapper {
        @Override
        public @NotNull String toJsonString(@NotNull Object obj, @NotNull Type type) {
            return SentinelGson.compact().toJson(obj, type);
        }

        @Override
        public <T> @NotNull T fromJsonString(@NotNull String json, @NotNull Type targetType) {
            return SentinelGson.compact().fromJson(json, targetType);
        }
    }
}
