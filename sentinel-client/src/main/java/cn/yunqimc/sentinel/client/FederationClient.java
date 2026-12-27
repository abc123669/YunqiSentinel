package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.crypto.RequestSigner;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure Java 21 ({@link java.net.http.HttpClient}) zero-trust Federation Hub client with:
 * <ul>
 *   <li>Strict pre-flight {@link ConsentTier} enforcement (Tier 0 guarantees zero network egress).</li>
 *   <li>Ed25519 canonical request signing ({@link RequestSigner}) on every authenticated server request.</li>
 *   <li>Opt-in 100% outbound transparency logging ({@link EgressTransparencyLogger}).</li>
 *   <li>Disk-backed FIFO offline spooling ({@link OfflineSpoolQueue}) with fresh re-signing on flush.</li>
 *   <li>RFC 9162 Merkle STH pinning and Hub equivocation detection ({@link SthPinStore}).</li>
 *   <li>Bounded in-memory TTL risk profile cache for offline resilience.</li>
 * </ul>
 */
public final class FederationClient implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(FederationClient.class);

    public static final String HEADER_IDEMPOTENCY_KEY = "X-YS-Idempotency-Key";
    public static final long DEFAULT_RISK_CACHE_TTL_SEC = 60L;
    public static final long DEFAULT_RISK_CACHE_STALE_GRACE_SEC = 900L;
    public static final int DEFAULT_RISK_CACHE_MAX_ENTRIES = 10_000;
    public static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB hard cap
    private static final String USER_AGENT = "YunqiSentinel-Client/1.1";

    private static final class ResponseTooLargeException extends IOException {
        ResponseTooLargeException(String message) {
            super(message);
        }
    }

    private record CachedRiskProfile(RiskProfile profile, long cachedAtEpochSec) {}

    private record HttpCallResult(boolean transportError, int statusCode, String body, String errorMessage) {
        boolean is2xx() {
            return !transportError && statusCode >= 200 && statusCode < 300;
        }

        boolean isRetryable() {
            return transportError || statusCode == 408 || statusCode == 429 || statusCode >= 500;
        }
    }

    private record SthEnvelope(SignedTreeHead sth, List<String> consistencyProof) {}

    private final FederationClientConfig config;
    private final KeyPair serverKeyPair;
    private final String serverKeyId;
    private final EgressTransparencyLogger egressLogger;
    private final OfflineSpoolQueue spoolQueue;
    private final SthPinStore sthPinStore;
    private final Clock clock;
    private final long riskCacheTtlSec;
    private final long riskCacheStaleGraceSec;
    private final ExecutorService httpExecutor;
    private final HttpClient httpClient;
    private final ConcurrentHashMap<String, CachedRiskProfile> riskCache = new ConcurrentHashMap<>();
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public FederationClient(
            FederationClientConfig config,
            Ed25519KeyManager.LoadedKeyPair loadedKeyPair,
            Path dataDir
    ) {
        this(
                config,
                loadedKeyPair == null ? null : loadedKeyPair.keyPair(),
                (config != null && !config.serverKeyId().isEmpty())
                        ? config.serverKeyId()
                        : (loadedKeyPair == null ? "" : loadedKeyPair.keyId()),
                new EgressTransparencyLogger(dataDir, config != null && config.egressAuditEnabled()),
                new OfflineSpoolQueue(dataDir),
                new SthPinStore(dataDir),
                Clock.systemUTC(),
                DEFAULT_RISK_CACHE_TTL_SEC,
                DEFAULT_RISK_CACHE_STALE_GRACE_SEC
        );
    }

    public FederationClient(
            FederationClientConfig config,
            KeyPair serverKeyPair,
            Path dataDir
    ) {
        this(
                config,
                serverKeyPair,
                resolveServerKeyId(config, serverKeyPair),
                new EgressTransparencyLogger(dataDir, config != null && config.egressAuditEnabled()),
                new OfflineSpoolQueue(dataDir),
                new SthPinStore(dataDir),
                Clock.systemUTC(),
                DEFAULT_RISK_CACHE_TTL_SEC,
                DEFAULT_RISK_CACHE_STALE_GRACE_SEC
        );
    }

    public FederationClient(
            FederationClientConfig config,
            KeyPair serverKeyPair,
            String serverKeyId,
            EgressTransparencyLogger egressLogger,
            OfflineSpoolQueue spoolQueue,
            SthPinStore sthPinStore,
            Clock clock,
            long riskCacheTtlSec,
            long riskCacheStaleGraceSec
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.serverKeyPair = serverKeyPair;
        this.serverKeyId = (serverKeyId == null || serverKeyId.isBlank())
                ? resolveServerKeyId(config, serverKeyPair)
                : serverKeyId.trim();
        this.egressLogger = Objects.requireNonNull(egressLogger, "egressLogger");
        this.spoolQueue = Objects.requireNonNull(spoolQueue, "spoolQueue");
        this.sthPinStore = Objects.requireNonNull(sthPinStore, "sthPinStore");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.riskCacheTtlSec = Math.max(0L, riskCacheTtlSec);
        this.riskCacheStaleGraceSec = Math.max(this.riskCacheTtlSec, riskCacheStaleGraceSec);

        this.httpExecutor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("ys-fed-http-", 0).factory()
        );
        HttpClient.Version version = config.hubUrl().toLowerCase(Locale.ROOT).startsWith("https://")
                ? HttpClient.Version.HTTP_2
                : HttpClient.Version.HTTP_1_1;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(config.connectTimeoutMs()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(version)
                .executor(this.httpExecutor)
                .build();
    }

    public FederationClientConfig config() {
        return config;
    }

    public String serverKeyId() {
        return serverKeyId;
    }

    public EgressTransparencyLogger egressLogger() {
        return egressLogger;
    }

    public OfflineSpoolQueue spoolQueue() {
        return spoolQueue;
    }

    public SthPinStore sthPinStore() {
        return sthPinStore;
    }

    public void invalidateRiskCache(PlayerIdentity identity) {
        if (identity != null) {
            riskCache.remove(identity.canonicalKey());
        }
    }

    public void clearRiskCache() {
        riskCache.clear();
    }

    /**
     * Checks Hub liveness and Merkle tree status ({@code GET /api/v1/health}).
     * Requires at least {@link ConsentTier#TIER_1_READ_ONLY}.
     */
    public Optional<HubHealth> checkHealth() {
        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY) || !canContactHub()) {
            return Optional.empty();
        }
        HttpCallResult res = executeRequest("GET", "/api/v1/health", null, ConsentTier.TIER_1_READ_ONLY, null, false);
        if (!res.is2xx() || res.body().isBlank()) {
            return Optional.empty();
        }
        try {
            HubHealth health = SentinelGson.compact().fromJson(res.body(), HubHealth.class);
            return Optional.ofNullable(health);
        } catch (JsonSyntaxException e) {
            LOG.warn("Malformed JSON from /api/v1/health: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Registers this server node's Ed25519 public key with the Hub using a one-time enrollment token
     * ({@code POST /api/v1/servers/register}). Requires at least {@link ConsentTier#TIER_2_VERIFIED_EVIDENCE}.
     */
    public RegistrationResult registerServer(
            String enrollmentToken,
            String serverName,
            String operatorClusterId,
            String platform,
            String platformVersion,
            String pluginVersion
    ) {
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE)) {
            return RegistrationResult.failure(0, serverKeyId,
                    "Blocked by ConsentTier: " + config.consentTier());
        }
        if (!canContactHub()) {
            return RegistrationResult.failure(0, serverKeyId, "Hub URL not configured or client closed");
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return RegistrationResult.failure(0, serverKeyId, "Ed25519 server keypair is required for registration");
        }

        String effectiveToken = firstNonBlank(enrollmentToken, config.enrollmentToken());
        String effectiveName = firstNonBlank(serverName, config.serverName());
        String effectiveCluster = firstNonBlank(operatorClusterId, config.operatorClusterId());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("enrollmentToken", effectiveToken);
        payload.put("keyId", serverKeyId);
        payload.put("publicKeyBase64", Ed25519KeyManager.encodePublicKeyBase64(serverKeyPair.getPublic()));
        payload.put("serverName", effectiveName);
        payload.put("operatorClusterId", effectiveCluster);
        payload.put("platform", platform == null ? "" : platform.trim());
        payload.put("platformVersion", platformVersion == null ? "" : platformVersion.trim());
        payload.put("pluginVersion", pluginVersion == null ? "" : pluginVersion.trim());

        String bodyJson = SentinelGson.compact().toJson(payload);
        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/servers/register",
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                null,
                true
        );

        if (!res.is2xx()) {
            return RegistrationResult.failure(
                    res.statusCode(),
                    serverKeyId,
                    extractErrorMessage(res, "Server registration failed")
            );
        }

        try {
            JsonObject obj = res.body().isBlank() ? new JsonObject() : JsonParser.parseString(res.body()).getAsJsonObject();
            ServerNodeInfo node = null;
            if (obj.has("node") && obj.get("node").isJsonObject()) {
                node = SentinelGson.compact().fromJson(obj.get("node"), ServerNodeInfo.class);
            } else if (obj.has("server") && obj.get("server").isJsonObject()) {
                node = SentinelGson.compact().fromJson(obj.get("server"), ServerNodeInfo.class);
            } else if (obj.has("keyId")) {
                node = SentinelGson.compact().fromJson(obj, ServerNodeInfo.class);
            }
            String hubKeyId = getStringOrEmpty(obj, "hubKeyId");
            String hubPub = getStringOrEmpty(obj, "hubPublicKeyBase64");
            String msg = getStringOrDefault(obj, "message", "Registered");
            String returnedKeyId = (node != null && node.keyId() != null && !node.keyId().isBlank())
                    ? node.keyId()
                    : serverKeyId;
            return RegistrationResult.ok(res.statusCode(), returnedKeyId, hubKeyId, hubPub, node, msg);
        } catch (JsonSyntaxException | IllegalStateException e) {
            return RegistrationResult.failure(res.statusCode(), serverKeyId, "Invalid registration response JSON");
        }
    }

    /**
     * Looks up a player's federated {@link RiskProfile} ({@code GET /api/v1/players/{uuid}/risk}).
     *
     * <p>Returns {@link Optional#empty()} immediately (zero egress) if {@code !identity.isFederatable()}
     * or if the current {@link ConsentTier} does not permit reads. Caches recent responses in a bounded
     * in-memory TTL cache and serves stale cached profiles during transient Hub outages for offline resilience.
     */
    public Optional<RiskProfile> lookupPlayerRisk(PlayerIdentity identity) {
        if (identity == null || !identity.isFederatable()) {
            return Optional.empty();
        }
        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY)) {
            return Optional.empty();
        }

        long nowSec = clock.instant().getEpochSecond();
        String cacheKey = identity.canonicalKey();
        CachedRiskProfile cached = riskCache.get(cacheKey);
        if (cached != null && (nowSec - cached.cachedAtEpochSec()) <= riskCacheTtlSec) {
            return Optional.of(cached.profile());
        }

        if (!canContactHub()) {
            return staleCacheFallback(cached, nowSec);
        }

        String encodedUuid = urlEncode(identity.uuid());
        String encodedNs = urlEncode(identity.namespace().name());
        String pathAndQuery = "/api/v1/players/" + encodedUuid + "/risk?namespace=" + encodedNs;

        HttpCallResult res = executeRequest("GET", pathAndQuery, null, ConsentTier.TIER_1_READ_ONLY, null, false);
        if (res.is2xx() && !res.body().isBlank()) {
            RiskProfile profile = parseRiskProfile(res.body());
            if (profile != null) {
                putRiskCache(cacheKey, profile, nowSec);
                return Optional.of(profile);
            }
            return staleCacheFallback(cached, nowSec);
        }
        if (!res.transportError() && res.statusCode() == 404) {
            riskCache.remove(cacheKey);
            return Optional.empty();
        }
        return staleCacheFallback(cached, nowSec);
    }

    /**
     * Queries the Hub's IP intelligence service ({@code GET /api/v1/ip/lookup?ip=...}).
     * Requires at least {@link ConsentTier#TIER_1_READ_ONLY}.
     */
    public Optional<IpRiskVerdict> lookupIp(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return Optional.empty();
        }
        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY) || !canContactHub()) {
            return Optional.empty();
        }
        String pathAndQuery = "/api/v1/ip/lookup?ip=" + urlEncode(ipAddress.trim());
        HttpCallResult res = executeRequest("GET", pathAndQuery, null, ConsentTier.TIER_1_READ_ONLY, null, false);
        if (!res.is2xx() || res.body().isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.ofNullable(SentinelGson.compact().fromJson(res.body(), IpRiskVerdict.class));
        } catch (JsonSyntaxException e) {
            LOG.warn("Malformed JSON from /api/v1/ip/lookup: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Submits a player incident report together with its signed {@link EvidenceBundle}
     * ({@code POST /api/v1/reports}). Automatically spools to {@link OfflineSpoolQueue} on
     * network failure, timeout, or transient 5xx/429 responses.
     */
    public SubmissionReceipt submitReport(FederationReport report, EvidenceBundle signedBundle) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(signedBundle, "signedBundle");

        String refId = firstNonBlank(report.reportId(), signedBundle.bundleId(), UUID.randomUUID().toString());
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE)) {
            return SubmissionReceipt.blockedByConsent(refId,
                    "ConsentTier " + config.consentTier() + " blocks evidence uploads");
        }
        if (report.target() == null || !report.target().isFederatable()) {
            return SubmissionReceipt.rejected(refId, 0, "Target PlayerIdentity is not federatable");
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return SubmissionReceipt.rejected(refId, 0, "Ed25519 server keypair is required to submit reports");
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("reportId", refId);
        if (report.reporter() != null) {
            payload.put("reporter", report.reporter());
        }
        payload.put("target", report.target());
        payload.put("targetIsPrivileged", report.targetIsPrivileged());
        if (report.category() != null) {
            payload.put("category", report.category());
        }
        if (report.severity() != null) {
            payload.put("severity", report.severity());
        }
        if (report.evidenceTier() != null) {
            payload.put("evidenceTier", report.evidenceTier());
        }
        payload.put("reason", report.reason() == null ? "" : report.reason());
        payload.put("bundle", signedBundle);
        String bodyJson = SentinelGson.compact().toJson(payload);
        String idempotencyKey = "report:" + refId;
        String effectiveBundleSha = firstNonBlank(
                report.bundleSha256(),
                EvidenceBundleCrypto.computeBundleSha256(signedBundle)
        );

        if (!canContactHub()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson,
                    "Hub URL unconfigured or client closed"
            ));
            return SubmissionReceipt.spooled(refId, effectiveBundleSha, 0, "Hub offline; spooled for later delivery");
        }

        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/reports",
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                idempotencyKey,
                true
        );

        if (res.is2xx()) {
            return parseSubmissionReceipt(res, refId, effectiveBundleSha);
        }
        if (res.isRetryable()) {
            String err = extractErrorMessage(res, "Transient Hub failure");
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson, err
            ));
            return SubmissionReceipt.spooled(refId, effectiveBundleSha, res.statusCode(), err);
        }
        return SubmissionReceipt.rejected(refId, res.statusCode(), extractErrorMessage(res, "Report rejected by Hub"));
    }

    /**
     * Submits a real-time {@link AnomalyAlert} with an optional signed {@link EvidenceBundle}
     * ({@code POST /api/v1/anomalies}). Automatically spools to {@link OfflineSpoolQueue} on
     * transient network or 5xx failure.
     */
    public SubmissionReceipt submitAnomalyAlert(AnomalyAlert alert, EvidenceBundle optionalBundle) {
        Objects.requireNonNull(alert, "alert");

        String refId = firstNonBlank(alert.alertId(), UUID.randomUUID().toString());
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE)) {
            return SubmissionReceipt.blockedByConsent(refId,
                    "ConsentTier " + config.consentTier() + " blocks anomaly uploads");
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return SubmissionReceipt.rejected(refId, 0, "Ed25519 server keypair is required to submit anomaly alerts");
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("alert", alert);
        if (optionalBundle != null) {
            payload.put("bundle", optionalBundle);
        }
        String bodyJson = SentinelGson.compact().toJson(payload);
        String idempotencyKey = "anomaly:" + refId;
        String bundleSha = (optionalBundle == null) ? "" : EvidenceBundleCrypto.computeBundleSha256(optionalBundle);

        if (!canContactHub()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/anomalies", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson,
                    "Hub URL unconfigured or client closed"
            ));
            return SubmissionReceipt.spooled(refId, bundleSha, 0, "Hub offline; spooled for later delivery");
        }

        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/anomalies",
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                idempotencyKey,
                true
        );

        if (res.is2xx()) {
            return parseSubmissionReceipt(res, refId, bundleSha);
        }
        if (res.isRetryable()) {
            String err = extractErrorMessage(res, "Transient Hub failure");
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/anomalies", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson, err
            ));
            return SubmissionReceipt.spooled(refId, bundleSha, res.statusCode(), err);
        }
        return SubmissionReceipt.rejected(refId, res.statusCode(), extractErrorMessage(res, "Anomaly alert rejected"));
    }

    /**
     * Publishes a signed {@link PunishmentSyncEvent} ({@code POST /api/v1/punishments}).
     * Automatically spools to {@link OfflineSpoolQueue} on network or 5xx failure.
     *
     * @return {@code true} if immediately accepted by the Hub, {@code false} if blocked, rejected, or spooled offline
     */
    public boolean publishPunishment(PunishmentSyncEvent event) {
        Objects.requireNonNull(event, "event");
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE)) {
            return false;
        }
        if (event.target() == null || !event.target().isFederatable()) {
            return false;
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return false;
        }

        String eventId = firstNonBlank(event.eventId(), UUID.randomUUID().toString());
        String bodyJson = SentinelGson.compact().toJson(event);
        String idempotencyKey = "punishment:" + eventId;

        if (!canContactHub()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/punishments", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson,
                    "Hub offline"
            ));
            return false;
        }

        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/punishments",
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                idempotencyKey,
                true
        );
        if (res.is2xx()) {
            return true;
        }
        if (res.isRetryable()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/punishments", ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson,
                    extractErrorMessage(res, "Transient Hub failure")
            ));
        }
        return false;
    }

    /**
     * Revokes a previously published punishment ({@code POST /api/v1/punishments/{eventId}/revoke}).
     * Automatically spools on transient network/5xx failure so revocations are not lost while offline.
     */
    public boolean revokePunishment(String eventId, String reason) {
        if (eventId == null || eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must not be blank");
        }
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE)) {
            return false;
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return false;
        }

        String path = "/api/v1/punishments/" + urlEncode(eventId.trim()) + "/revoke";
        Map<String, String> payload = Collections.singletonMap("reason", reason == null ? "" : reason);
        String bodyJson = SentinelGson.compact().toJson(payload);
        String idempotencyKey = "revoke:" + eventId.trim();

        if (!canContactHub()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", path, ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson, "Hub offline"
            ));
            return false;
        }

        HttpCallResult res = executeRequest(
                "POST",
                path,
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                idempotencyKey,
                true
        );
        if (res.is2xx()) {
            return true;
        }
        if (res.isRetryable()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", path, ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyJson,
                    extractErrorMessage(res, "Transient Hub failure")
            ));
        }
        return false;
    }

    /**
     * Fetches cross-server punishment events issued since {@code sinceEpochSec}
     * ({@code GET /api/v1/punishments?since=...}). Requires at least {@link ConsentTier#TIER_1_READ_ONLY}.
     */
    public List<PunishmentSyncEvent> fetchPunishmentsSince(long sinceEpochSec) {
        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY) || !canContactHub()) {
            return List.of();
        }
        long clampedSince = Math.max(0L, sinceEpochSec);
        String pathAndQuery = "/api/v1/punishments?since=" + clampedSince;
        HttpCallResult res = executeRequest("GET", pathAndQuery, null, ConsentTier.TIER_1_READ_ONLY, null, false);
        if (!res.is2xx() || res.body().isBlank()) {
            return List.of();
        }
        try {
            JsonElement parsed = JsonParser.parseString(res.body());
            JsonArray arr = null;
            if (parsed.isJsonArray()) {
                arr = parsed.getAsJsonArray();
            } else if (parsed.isJsonObject()) {
                JsonObject obj = parsed.getAsJsonObject();
                if (obj.has("punishments") && obj.get("punishments").isJsonArray()) {
                    arr = obj.getAsJsonArray("punishments");
                } else if (obj.has("items") && obj.get("items").isJsonArray()) {
                    arr = obj.getAsJsonArray("items");
                }
            }
            if (arr == null) {
                return List.of();
            }
            List<PunishmentSyncEvent> events = new ArrayList<>(arr.size());
            for (JsonElement item : arr) {
                PunishmentSyncEvent ev = SentinelGson.compact().fromJson(item, PunishmentSyncEvent.class);
                if (ev != null) {
                    events.add(ev);
                }
            }
            return List.copyOf(events);
        } catch (JsonSyntaxException e) {
            LOG.warn("Malformed JSON from /api/v1/punishments: {}", e.getMessage());
            return List.of();
        }
    }

    /**
     * Submits a player appeal against a federated report ({@code POST /api/v1/appeals}).
     * Requires at least {@link ConsentTier#TIER_2_VERIFIED_EVIDENCE}.
     */
    public Optional<AppealCase> submitAppeal(
            String reportId,
            String appealToken,
            PlayerIdentity appellant,
            String statement
    ) {
        if (reportId == null || reportId.isBlank()) {
            throw new IllegalArgumentException("reportId must not be blank");
        }
        if (appealToken == null || appealToken.isBlank()) {
            throw new IllegalArgumentException("appealToken must not be blank");
        }
        Objects.requireNonNull(appellant, "appellant");
        if (!isTierAllowed(ConsentTier.TIER_2_VERIFIED_EVIDENCE) || !canContactHub()) {
            return Optional.empty();
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("reportId", reportId.trim());
        payload.put("appealToken", appealToken.trim());
        payload.put("appellant", appellant);
        payload.put("statement", statement == null ? "" : statement);
        String bodyJson = SentinelGson.compact().toJson(payload);

        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/appeals",
                bodyJson,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                null,
                false
        );
        if (!res.is2xx() || res.body().isBlank()) {
            return Optional.empty();
        }
        try {
            JsonElement parsed = JsonParser.parseString(res.body());
            if (parsed.isJsonObject()) {
                JsonObject obj = parsed.getAsJsonObject();
                JsonElement target = (obj.has("appeal") && obj.get("appeal").isJsonObject()) ? obj.get("appeal") : obj;
                return Optional.ofNullable(SentinelGson.compact().fromJson(target, AppealCase.class));
            }
            return Optional.empty();
        } catch (JsonSyntaxException e) {
            LOG.warn("Malformed JSON from /api/v1/appeals: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Fetches the Hub's latest {@link SignedTreeHead} ({@code GET /api/v1/audit/sth}), fetches an
     * RFC 9162 consistency proof ({@code GET /api/v1/audit/consistency?from=...&to=...}) whenever
     * the tree grew past the locally pinned size (if not already embedded in the STH response), and
     * verifies &amp; pins via {@link SthPinStore}.
     *
     * <p>Never overwrites the local pin on equivocation, rollback, invalid signature, or forged proof;
     * returns {@link SthVerificationResult.Status#EQUIVOCATION_DETECTED} carrying the full
     * {@link HubEquivocationAlert}.
     */
    public SthVerificationResult fetchAuditHeadAndVerifyConsistency(PublicKey hubPublicKey) {
        Objects.requireNonNull(hubPublicKey, "hubPublicKey");
        SignedTreeHead currentPinned = sthPinStore.getPinned().orElse(null);

        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY)) {
            return SthVerificationResult.offlineOrBlocked(currentPinned,
                    "Blocked by ConsentTier: " + config.consentTier());
        }
        if (!canContactHub()) {
            return SthVerificationResult.offlineOrBlocked(currentPinned, "Hub URL not configured or client closed");
        }

        HttpCallResult sthRes = executeRequest("GET", "/api/v1/audit/sth", null, ConsentTier.TIER_1_READ_ONLY, null, false);
        if (!sthRes.is2xx() || sthRes.body().isBlank()) {
            return SthVerificationResult.offlineOrBlocked(currentPinned,
                    extractErrorMessage(sthRes, "Failed to fetch Hub STH"));
        }

        SthEnvelope envelope = parseSthEnvelope(sthRes.body());
        if (envelope == null || envelope.sth() == null) {
            return SthVerificationResult.offlineOrBlocked(currentPinned, "Malformed STH response from Hub");
        }

        SignedTreeHead newSth = envelope.sth();
        List<String> proof = envelope.consistencyProof();

        if (currentPinned != null
                && currentPinned.treeSize() > 0L
                && newSth.treeSize() > currentPinned.treeSize()
                && (proof == null || proof.isEmpty())) {
            String proofPath = "/api/v1/audit/consistency?from=" + currentPinned.treeSize()
                    + "&to=" + newSth.treeSize();
            HttpCallResult proofRes = executeRequest("GET", proofPath, null, ConsentTier.TIER_1_READ_ONLY, null, false);
            if (proofRes.is2xx() && !proofRes.body().isBlank()) {
                proof = parseProofArray(proofRes.body());
            } else if (proofRes.transportError() || proofRes.statusCode() >= 500) {
                return SthVerificationResult.offlineOrBlocked(currentPinned,
                        extractErrorMessage(proofRes, "Hub unavailable while fetching consistency proof"));
            }
        }

        try {
            return sthPinStore.verifyAndPin(newSth, proof, hubPublicKey);
        } catch (HubEquivocationAlert alert) {
            LOG.error("CRITICAL: Hub equivocation/tampering detected! reason={} detail={}",
                    alert.reason(), alert.getMessage());
            return SthVerificationResult.equivocation(alert);
        }
    }

    /**
     * Sends Tier-3 pseudonymized ban-evasion telemetry ({@code POST /api/v1/evasion/telemetry})
     * containing ONLY rotating keyed HMAC-SHA256 IP tokens and coarse ASN metadata (NEVER raw IPs).
     *
     * <p>Strictly blocked unless {@link ConsentTier#TIER_3_EVASION_TELEMETRY} is explicitly configured.
     */
    public boolean sendEvasionTelemetry(EvasionTelemetryEvent telemetry) {
        Objects.requireNonNull(telemetry, "telemetry");
        if (!isTierAllowed(ConsentTier.TIER_3_EVASION_TELEMETRY)) {
            return false;
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return false;
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("ipToken", telemetry.ipTokenHex());
        payload.put("canonicalPlayerKey", telemetry.identity().canonicalKey());
        payload.put("asn", telemetry.asn());
        payload.put("asnCategory", telemetry.asnCategory().name());
        if (!telemetry.clientSig().isEmpty()) {
            payload.put("clientSig", telemetry.clientSig());
        }
        payload.put("seenAtEpochSec", telemetry.observedAtEpochSec());
        payload.put("epochId", telemetry.epochId());
        if (!telemetry.prefixTokenHex().isEmpty()) {
            payload.put("prefixTokenHex", telemetry.prefixTokenHex());
        }
        payload.put("sharedNetwork", telemetry.sharedNetwork());

        String bodyJson = SentinelGson.compact().toJson(payload);
        String idempotencyKey = "evasion:" + telemetry.eventId();

        if (!canContactHub()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/evasion/telemetry", ConsentTier.TIER_3_EVASION_TELEMETRY,
                    bodyJson, "Hub offline"
            ));
            return false;
        }

        HttpCallResult res = executeRequest(
                "POST",
                "/api/v1/evasion/telemetry",
                bodyJson,
                ConsentTier.TIER_3_EVASION_TELEMETRY,
                idempotencyKey,
                true
        );
        if (res.is2xx()) {
            return true;
        }
        if (res.isRetryable()) {
            spoolQueue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                    idempotencyKey, "POST", "/api/v1/evasion/telemetry", ConsentTier.TIER_3_EVASION_TELEMETRY,
                    bodyJson, extractErrorMessage(res, "Transient Hub failure")
            ));
        }
        return false;
    }

    /**
     * Attempts to deliver all pending items in {@link OfflineSpoolQueue} in FIFO order, re-verifying
     * the server's active {@link ConsentTier} and generating fresh Ed25519 request signatures
     * (fresh timestamp + fresh nonce) for each delivery attempt.
     *
     * @return number of spooled items successfully delivered to the Hub
     */
    public int flushOfflineSpool() {
        if (!isTierAllowed(ConsentTier.TIER_1_READ_ONLY) || !canContactHub()) {
            return 0;
        }
        if (serverKeyPair == null || serverKeyId.isEmpty()) {
            return 0;
        }
        return spoolQueue.drain(item -> {
            if (!isTierAllowed(item.requiredTier())) {
                // Server owner downgraded ConsentTier while offline — never violate current consent.
                return OfflineSpoolQueue.DeliveryStatus.RETRY_LATER;
            }
            HttpCallResult res = executeRequest(
                    item.method(),
                    item.path(),
                    item.bodyJson(),
                    item.requiredTier(),
                    item.idempotencyKey(),
                    true
            );
            if (res.is2xx() || (!res.transportError() && res.statusCode() == 409)) {
                return OfflineSpoolQueue.DeliveryStatus.DELIVERED;
            }
            if (res.isRetryable()) {
                return OfflineSpoolQueue.DeliveryStatus.RETRY_LATER;
            }
            return OfflineSpoolQueue.DeliveryStatus.DROP_PERMANENT;
        });
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            httpClient.close();
            httpExecutor.shutdownNow();
        }
    }

    private boolean isTierAllowed(ConsentTier required) {
        return config.consentTier().level() >= required.level();
    }

    private boolean canContactHub() {
        return !closed.get() && config.hasHubUrl();
    }

    /**
     * Central outbound HTTP execution funnel enforcing defense-in-depth {@link ConsentTier} check,
     * Ed25519 request signing ({@link RequestSigner}), and {@link EgressTransparencyLogger} recording.
     */
    private HttpCallResult executeRequest(
            String method,
            String pathAndQuery,
            String bodyJson,
            ConsentTier requiredTier,
            String idempotencyKey,
            boolean requireSignature
    ) {
        // Defense-in-depth consent gate: guarantee ZERO socket I/O if disallowed.
        if (!isTierAllowed(requiredTier)) {
            return new HttpCallResult(false, 0, "", "Blocked by ConsentTier " + config.consentTier());
        }
        if (!canContactHub()) {
            return new HttpCallResult(true, 0, "", "Hub URL not configured or client closed");
        }
        if (requireSignature && (serverKeyPair == null || serverKeyId.isEmpty())) {
            return new HttpCallResult(false, 0, "", "Server Ed25519 keypair not configured");
        }

        String normalizedPath = pathAndQuery.startsWith("/") ? pathAndQuery : ("/" + pathAndQuery);
        URI targetUri = URI.create(config.hubUrl() + normalizedPath);
        // Always sign the Hub-relative API path (+ query), independent of root or reverse-proxy path prefix
        // (e.g. https://sentinel.yunqimc.cn or legacy https://yunqimc.cn/sentinel + /api/v1/reports -> signs "/api/v1/reports").
        String canonicalPath = normalizedPath;
        byte[] bodyBytes = (bodyJson == null) ? new byte[0] : bodyJson.getBytes(StandardCharsets.UTF_8);

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(targetUri)
                .timeout(Duration.ofMillis(config.requestTimeoutMs()))
                .header("Accept", "application/json")
                .header("User-Agent", USER_AGENT);

        if (idempotencyKey != null && !idempotencyKey.isBlank()) {
            reqBuilder.header(HEADER_IDEMPOTENCY_KEY, idempotencyKey);
        }

        if (serverKeyPair != null && !serverKeyId.isEmpty()) {
            long nowSec = clock.instant().getEpochSecond();
            RequestSigner.SignedHeaders signed = RequestSigner.signRequest(
                    serverKeyPair.getPrivate(),
                    serverKeyId,
                    method,
                    canonicalPath,
                    bodyBytes,
                    nowSec
            );
            for (Map.Entry<String, String> h : signed.toHeaderMap().entrySet()) {
                reqBuilder.header(h.getKey(), h.getValue());
            }
        }

        String upperMethod = method.toUpperCase(Locale.ROOT);
        if ("GET".equals(upperMethod) || "DELETE".equals(upperMethod) || "HEAD".equals(upperMethod)) {
            reqBuilder.method(upperMethod, HttpRequest.BodyPublishers.noBody());
        } else {
            reqBuilder.header("Content-Type", "application/json; charset=utf-8");
            reqBuilder.method(upperMethod, HttpRequest.BodyPublishers.ofByteArray(bodyBytes));
        }

        int httpStatus = 0;
        try {
            HttpResponse<String> response = httpClient.send(
                    reqBuilder.build(),
                    boundedUtf8BodyHandler(MAX_RESPONSE_BYTES)
            );
            httpStatus = response.statusCode();
            egressLogger.log(upperMethod, normalizedPath, config.consentTier(), bodyBytes, httpStatus);
            return new HttpCallResult(false, httpStatus, response.body() == null ? "" : response.body(), "");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            egressLogger.log(upperMethod, normalizedPath, config.consentTier(), bodyBytes, 0);
            return new HttpCallResult(true, 0, "", "Interrupted while contacting Hub");
        } catch (IOException e) {
            egressLogger.log(upperMethod, normalizedPath, config.consentTier(), bodyBytes, 0);
            Throwable cause = unwrapResponseTooLarge(e);
            if (cause instanceof ResponseTooLargeException tooLarge) {
                LOG.warn("Rejected oversized Hub HTTP response on {} {}: {}", upperMethod, normalizedPath, tooLarge.getMessage());
                return new HttpCallResult(false, 0, "", tooLarge.getMessage());
            }
            String msg = (e.getMessage() == null || e.getMessage().isBlank())
                    ? e.getClass().getSimpleName()
                    : e.getMessage();
            return new HttpCallResult(true, 0, "", msg);
        }
    }

    static HttpResponse.BodyHandler<String> boundedUtf8BodyHandler(int maxBytes) {
        return responseInfo -> {
            long contentLength = responseInfo.headers().firstValueAsLong("Content-Length").orElse(-1L);
            if (contentLength > maxBytes) {
                return new RejectingBodySubscriber(new ResponseTooLargeException(
                        "Response Content-Length " + contentLength + " exceeds maximum allowed size of " + maxBytes + " bytes"
                ));
            }
            return new BoundedUtf8BodySubscriber(maxBytes);
        };
    }

    private static Throwable unwrapResponseTooLarge(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof ResponseTooLargeException) {
                return cur;
            }
            cur = cur.getCause();
        }
        return t;
    }

    private static final class RejectingBodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final CompletableFuture<String> future = new CompletableFuture<>();
        private final IOException error;

        RejectingBodySubscriber(IOException error) {
            this.error = error;
        }

        @Override
        public CompletionStage<String> getBody() {
            return future;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            subscription.cancel();
            future.completeExceptionally(error);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {}

        @Override
        public void onError(Throwable throwable) {
            future.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            future.completeExceptionally(error);
        }
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream(1024);
        private final CompletableFuture<String> future = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private long totalBytes;
        private boolean failed;

        BoundedUtf8BodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return future;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(1);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (failed) {
                return;
            }
            for (ByteBuffer bb : items) {
                int remaining = bb.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes + remaining > maxBytes) {
                    failed = true;
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    future.completeExceptionally(new ResponseTooLargeException(
                            "Response body exceeded maximum allowed size of " + maxBytes + " bytes"
                    ));
                    return;
                }
                byte[] chunk = new byte[remaining];
                bb.get(chunk);
                buffer.write(chunk, 0, remaining);
                totalBytes += remaining;
            }
            if (subscription != null) {
                subscription.request(1);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            if (!failed) {
                failed = true;
                future.completeExceptionally(throwable);
            }
        }

        @Override
        public void onComplete() {
            if (!failed) {
                future.complete(buffer.toString(StandardCharsets.UTF_8));
            }
        }
    }

    private Optional<RiskProfile> staleCacheFallback(CachedRiskProfile cached, long nowSec) {
        if (cached != null && (nowSec - cached.cachedAtEpochSec()) <= riskCacheStaleGraceSec) {
            return Optional.of(cached.profile());
        }
        return Optional.empty();
    }

    private void putRiskCache(String cacheKey, RiskProfile profile, long nowSec) {
        if (riskCache.size() >= DEFAULT_RISK_CACHE_MAX_ENTRIES) {
            // Evict expired entries first; if still full, clear oldest quarter to stay strictly bounded.
            riskCache.entrySet().removeIf(e -> (nowSec - e.getValue().cachedAtEpochSec()) > riskCacheStaleGraceSec);
            if (riskCache.size() >= DEFAULT_RISK_CACHE_MAX_ENTRIES) {
                riskCache.clear();
            }
        }
        riskCache.put(cacheKey, new CachedRiskProfile(profile, nowSec));
    }

    private static RiskProfile parseRiskProfile(String json) {
        try {
            JsonElement root = JsonParser.parseString(json);
            if (!root.isJsonObject()) {
                return null;
            }
            JsonObject obj = root.getAsJsonObject();
            JsonElement target = (obj.has("profile") && obj.get("profile").isJsonObject())
                    ? obj.get("profile")
                    : obj;
            return SentinelGson.compact().fromJson(target, RiskProfile.class);
        } catch (JsonSyntaxException e) {
            LOG.warn("Malformed RiskProfile JSON: {}", e.getMessage());
            return null;
        }
    }

    private static SubmissionReceipt parseSubmissionReceipt(
            HttpCallResult res,
            String fallbackRefId,
            String fallbackBundleSha
    ) {
        if (res.body().isBlank()) {
            return SubmissionReceipt.accepted(res.statusCode(), fallbackRefId, fallbackBundleSha, "", "Accepted");
        }
        try {
            JsonElement root = JsonParser.parseString(res.body());
            if (!root.isJsonObject()) {
                return SubmissionReceipt.accepted(res.statusCode(), fallbackRefId, fallbackBundleSha, "", "Accepted");
            }
            JsonObject obj = root.getAsJsonObject();
            JsonObject nestedReport = (obj.has("report") && obj.get("report").isJsonObject())
                    ? obj.getAsJsonObject("report")
                    : null;
            String refId = firstNonBlank(
                    getStringOrEmpty(obj, "reportId"),
                    nestedReport != null ? getStringOrEmpty(nestedReport, "reportId") : "",
                    getStringOrEmpty(obj, "alertId"),
                    getStringOrEmpty(obj, "referenceId"),
                    fallbackRefId
            );
            String bundleSha = firstNonBlank(
                    getStringOrEmpty(obj, "bundleSha256"),
                    nestedReport != null ? getStringOrEmpty(nestedReport, "bundleSha256") : "",
                    fallbackBundleSha
            );
            String appealToken = getStringOrEmpty(obj, "appealToken");
            String msg = getStringOrDefault(obj, "message", "Accepted");
            return SubmissionReceipt.accepted(res.statusCode(), refId, bundleSha, appealToken, msg);
        } catch (JsonSyntaxException e) {
            return SubmissionReceipt.accepted(res.statusCode(), fallbackRefId, fallbackBundleSha, "", "Accepted");
        }
    }

    private static SthEnvelope parseSthEnvelope(String json) {
        try {
            JsonElement root = JsonParser.parseString(json);
            if (!root.isJsonObject()) {
                return null;
            }
            JsonObject obj = root.getAsJsonObject();
            SignedTreeHead sth;
            List<String> proof = List.of();
            if (obj.has("sth") && obj.get("sth").isJsonObject()) {
                sth = SentinelGson.compact().fromJson(obj.get("sth"), SignedTreeHead.class);
                if (obj.has("consistencyProof") && obj.get("consistencyProof").isJsonArray()) {
                    proof = extractStringList(obj.getAsJsonArray("consistencyProof"));
                } else if (obj.has("proof") && obj.get("proof").isJsonArray()) {
                    proof = extractStringList(obj.getAsJsonArray("proof"));
                }
            } else {
                sth = SentinelGson.compact().fromJson(obj, SignedTreeHead.class);
            }
            return new SthEnvelope(sth, proof);
        } catch (JsonSyntaxException e) {
            LOG.warn("Failed to parse STH JSON: {}", e.getMessage());
            return null;
        }
    }

    private static List<String> parseProofArray(String json) {
        try {
            JsonElement root = JsonParser.parseString(json);
            if (root.isJsonArray()) {
                return extractStringList(root.getAsJsonArray());
            }
            if (root.isJsonObject()) {
                JsonObject obj = root.getAsJsonObject();
                if (obj.has("proof") && obj.get("proof").isJsonArray()) {
                    return extractStringList(obj.getAsJsonArray("proof"));
                }
                if (obj.has("consistencyProof") && obj.get("consistencyProof").isJsonArray()) {
                    return extractStringList(obj.getAsJsonArray("consistencyProof"));
                }
            }
            return List.of();
        } catch (JsonSyntaxException e) {
            LOG.warn("Failed to parse consistency proof JSON: {}", e.getMessage());
            return List.of();
        }
    }

    private static List<String> extractStringList(JsonArray arr) {
        List<String> list = new ArrayList<>(arr.size());
        for (JsonElement el : arr) {
            if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString()) {
                list.add(el.getAsString());
            }
        }
        return List.copyOf(list);
    }

    private static String extractErrorMessage(HttpCallResult res, String fallback) {
        if (res.transportError()) {
            return (res.errorMessage() == null || res.errorMessage().isBlank()) ? fallback : res.errorMessage();
        }
        if (!res.body().isBlank()) {
            try {
                JsonElement root = JsonParser.parseString(res.body());
                if (root.isJsonObject()) {
                    JsonObject obj = root.getAsJsonObject();
                    String msg = firstNonBlank(
                            getStringOrEmpty(obj, "error"),
                            getStringOrEmpty(obj, "message"),
                            getStringOrEmpty(obj, "reason")
                    );
                    if (!msg.isEmpty()) {
                        return msg;
                    }
                }
            } catch (JsonSyntaxException ignored) {
                // Fall back to HTTP status string
            }
        }
        return (res.statusCode() > 0) ? ("HTTP " + res.statusCode()) : fallback;
    }

    private static String resolveServerKeyId(FederationClientConfig config, KeyPair keyPair) {
        if (config != null && !config.serverKeyId().isEmpty()) {
            return config.serverKeyId();
        }
        if (keyPair != null && keyPair.getPublic() != null) {
            return Ed25519KeyManager.deriveKeyId(keyPair.getPublic(), "srv");
        }
        return "";
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return "";
    }

    private static String getStringOrEmpty(JsonObject obj, String key) {
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString()) {
            return el.getAsString();
        }
        return "";
    }

    private static String getStringOrDefault(JsonObject obj, String key, String defaultVal) {
        String val = getStringOrEmpty(obj, key);
        return val.isBlank() ? defaultVal : val;
    }
}
