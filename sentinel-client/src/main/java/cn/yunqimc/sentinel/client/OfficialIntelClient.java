package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IntelFeedEntry;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.SignedIntelFeed;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.IntelFeedCrypto;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import javax.net.ssl.SSLContext;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Anonymous, pull-only, cryptographically verified official risk intelligence client.
 *
 * <p>Hard privacy &amp; security guarantees:
 * <ul>
 *   <li>Holds ZERO server private keys, ZERO server key IDs, ZERO enrollment tokens, and ZERO secrets.</li>
 *   <li>NEVER uploads player UUIDs, player names, IP addresses, or server metadata.</li>
 *   <li>ONLY ever issues unauthenticated {@code GET} requests to {@code /api/v1/intel/feed},
 *       {@code /api/v1/audit/sth}, {@code /api/v1/audit/consistency}, and (on explicit doctor check)
 *       {@code /api/v1/health}.</li>
 *   <li>Verifies every snapshot with Ed25519 ({@code YS-INTEL-FEED-V1}), pins Hub identity via explicit
 *       config key or HTTPS Trust-On-First-Use ({@code official-intel-trust-pin.json}), enforces rollback
 *       protection, and checks RFC 9162 STH consistency proofs ({@code official-intel-sth-pin.json}).</li>
 *   <li>Caches verified snapshots atomically on disk ({@code official-intel-cache.json}) and serves
 *       player lookups in lock-free O(1) RAM (&lt;1 µs, zero network I/O on login).</li>
 * </ul>
 */
public final class OfficialIntelClient implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(OfficialIntelClient.class);

    public static final String CACHE_FILE_NAME = "official-intel-cache.json";
    public static final String TRUST_PIN_FILE_NAME = "official-intel-trust-pin.json";
    public static final String STH_PIN_FILE_NAME = "official-intel-sth-pin.json";
    public static final long MAX_BACKOFF_SECONDS = 1_800L; // 30 minutes cap
    private static final String ANONYMOUS_USER_AGENT = "YunqiSentinel/1.1";

    public enum TrustMode {
        CONFIG_PINNED,
        TOFU_PINNED,
        UNPINNED
    }

    public enum SyncStatus {
        DISABLED,
        UPDATED,
        NOT_MODIFIED,
        OFFLINE_OR_ERROR,
        VERIFICATION_FAILED,
        EQUIVOCATION_DETECTED
    }

    public record TrustPin(
            String hubUrl,
            String origin,
            String hubKeyId,
            String hubPublicKeyBase64,
            long pinnedAtEpochSec
    ) {}

    public record SyncResult(
            SyncStatus status,
            int entryCount,
            String hubKeyId,
            long auditTreeSize,
            String message,
            HubEquivocationAlert equivocationAlert
    ) {
        public boolean ok() {
            return status == SyncStatus.UPDATED || status == SyncStatus.NOT_MODIFIED;
        }
    }

    public record IntelStatusSnapshot(
            boolean enabled,
            String hubUrl,
            TrustMode trustMode,
            String pinnedHubKeyId,
            int cachedEntryCount,
            long feedGeneratedAtEpochSec,
            long feedExpiresAtEpochSec,
            boolean stale,
            long auditTreeSize,
            long lastSyncAttemptEpochSec,
            long lastSuccessfulSyncEpochSec,
            int consecutiveFailures,
            SyncStatus lastSyncStatus,
            String lastMessage
    ) {}

    private record HttpGetResult(boolean transportError, int statusCode, String body, String etag, String error) {}

    private final OfficialIntelConfig config;
    private final Path dataDir;
    private final Path cacheFile;
    private final Path trustPinFile;
    private final SthPinStore sthPinStore;
    private final EgressTransparencyLogger egressLogger;
    private final Clock clock;
    private final ExecutorService httpExecutor;
    private final HttpClient httpClient;
    private final Object syncLock = new Object();
    private final AtomicBoolean closed = new AtomicBoolean(false);

    // Publish the index and its signed validity window together, including during refresh.
    private record Snapshot(SignedIntelFeed feed, Map<String, IntelFeedEntry> entries) {}
    private volatile Snapshot snapshot = new Snapshot(null, Map.of());
    private volatile TrustPin localTrustPin;
    private volatile String lastEtag = "";
    private volatile long lastSyncAttemptEpochSec = 0L;
    private volatile long lastSuccessfulSyncEpochSec = 0L;
    private volatile int consecutiveFailures = 0;
    private volatile SyncStatus lastSyncStatus = SyncStatus.DISABLED;
    private volatile String lastMessage = "Not yet synced";

    public OfficialIntelClient(OfficialIntelConfig config, Path dataDir) {
        this(
                config,
                dataDir,
                new EgressTransparencyLogger(dataDir, config != null && config.egressAuditEnabled()),
                new SthPinStore(dataDir, STH_PIN_FILE_NAME),
                Clock.systemUTC()
        );
    }

    public OfficialIntelClient(
            OfficialIntelConfig config,
            Path dataDir,
            EgressTransparencyLogger egressLogger,
            SthPinStore sthPinStore,
            Clock clock
    ) {
        this(config, dataDir, egressLogger, sthPinStore, clock, null);
    }

    OfficialIntelClient(
            OfficialIntelConfig config,
            Path dataDir,
            EgressTransparencyLogger egressLogger,
            SthPinStore sthPinStore,
            Clock clock,
            SSLContext testSslContext
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        this.cacheFile = dataDir.resolve(CACHE_FILE_NAME);
        this.trustPinFile = dataDir.resolve(TRUST_PIN_FILE_NAME);
        this.egressLogger = Objects.requireNonNull(egressLogger, "egressLogger");
        this.sthPinStore = Objects.requireNonNull(sthPinStore, "sthPinStore");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.localTrustPin = loadTrustPinFromDisk();

        this.httpExecutor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("ys-intel-http-", 0).factory()
        );
        HttpClient.Version version = config.hubUrl().toLowerCase(Locale.ROOT).startsWith("https://")
                ? HttpClient.Version.HTTP_2
                : HttpClient.Version.HTTP_1_1;
        HttpClient.Builder clientBuilder = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(config.connectTimeoutMs()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(version)
                .executor(this.httpExecutor);
        // Only bypass the JVM/system proxy selector when explicitly opted in by the administrator.
        // Strictly scoped to this HttpClient instance (never mutates global JVM proxy properties,
        // and never falls back automatically when directConnection is false).
        if (config.directConnection()) {
            clientBuilder.proxy(HttpClient.Builder.NO_PROXY);
        }
        if (testSslContext != null) {
            clientBuilder.sslContext(testSslContext);
        }
        this.httpClient = clientBuilder.build();
    }

    Optional<ProxySelector> httpClientProxySelector() {
        return httpClient.proxy();
    }

    public OfficialIntelConfig config() {
        return config;
    }

    public SthPinStore sthPinStore() {
        return sthPinStore;
    }

    public EgressTransparencyLogger egressLogger() {
        return egressLogger;
    }

    public Path cacheFilePath() {
        return cacheFile;
    }

    public Path trustPinFilePath() {
        return trustPinFile;
    }

    /**
     * Synchronously loads and cryptographically re-verifies any locally cached signed feed from disk
     * without making any network calls. Safe to invoke during server startup for instant offline protection.
     */
    public boolean loadCachedFeed() {
        if (!config.enabled()) {
            return false;
        }
        synchronized (syncLock) {
            if (!Files.isRegularFile(cacheFile)) {
                return false;
            }
            try {
                String raw = Files.readString(cacheFile, StandardCharsets.UTF_8);
                if (raw.isBlank()) {
                    return false;
                }
                SignedIntelFeed cached = SentinelGson.compact().fromJson(raw, SignedIntelFeed.class);
                PublicKey expectedPub = resolveExpectedHubPublicKey();
                long nowSec = clock.instant().getEpochSecond();
                IntelFeedCrypto.VerificationResult ver = IntelFeedCrypto.verifyFeed(cached, expectedPub, nowSec, true);
                if (!ver.valid()) {
                    LOG.warn("Rejected tampered/untrusted cached official intel feed at {}: {}", cacheFile, ver.reason());
                    return false;
                }
                installVerifiedFeedLocked(cached);
                lastMessage = !fresh(cached, nowSec) ? "Loaded verified cached feed (stale)" : "Loaded verified cached feed";
                return true;
            } catch (IOException | RuntimeException e) {
                LOG.warn("Failed loading cached official intel feed from {}: {}", cacheFile, e.getMessage());
                return false;
            }
        }
    }

    /**
     * Lock-free O(1) local RAM lookup of a verified official intelligence entry.
     * NEVER performs network I/O and ALWAYS returns empty for {@code OFFLINE_LOCAL} identities.
     */
    public Optional<IntelFeedEntry> lookup(PlayerIdentity identity) {
        if (!config.enabled() || identity == null || !identity.isFederatable()) {
            return Optional.empty();
        }
        Snapshot view = snapshot;
        if (closed.get() || !fresh(view.feed(), clock.instant().getEpochSecond())) {
            return Optional.empty();
        }
        return Optional.ofNullable(view.entries().get(identity.canonicalKey()));
    }

    private static boolean fresh(SignedIntelFeed feed, long now) {
        return feed != null && now < feed.expiresAtEpochSec()
                && feed.generatedAtEpochSec() <= now + IntelFeedCrypto.MAX_FUTURE_SKEW_SEC;
    }

    /**
     * Convenience lookup returning a {@link RiskProfile} directly for local policy evaluation.
     */
    public Optional<RiskProfile> lookupRiskProfile(PlayerIdentity identity) {
        return lookup(identity).map(IntelFeedEntry::toRiskProfile);
    }

    /**
     * Returns {@code true} if the periodic scheduler should attempt a background refresh now,
     * applying exponential backoff after transient network outages to avoid log/CPU churn.
     */
    public boolean shouldAttemptSyncNow() {
        if (!config.enabled() || closed.get()) {
            return false;
        }
        long now = clock.instant().getEpochSecond();
        if (lastSyncAttemptEpochSec == 0L) {
            return true;
        }
        long baseInterval = config.refreshIntervalSeconds();
        long backoffMultiplier = consecutiveFailures <= 0 ? 1L : (1L << Math.min(3, consecutiveFailures - 1));
        long requiredWait = Math.min(MAX_BACKOFF_SECONDS, baseInterval * backoffMultiplier);
        return (now - lastSyncAttemptEpochSec) >= requiredWait;
    }

    /**
     * Fetches {@code GET /api/v1/health} anonymously from the configured official intel Hub
     * (used only by explicit {@code /ys doctor} / {@code /ysproxy doctor} diagnostics).
     */
    public Optional<HubHealth> checkHubHealth() {
        if (!config.enabled() || !config.hasHubUrl() || !config.isTransportAllowed() || closed.get()) {
            return Optional.empty();
        }
        HttpGetResult res = executeAnonymousGet("/api/v1/health", null);
        if (res.transportError() || res.statusCode() < 200 || res.statusCode() >= 300 || res.body().isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.ofNullable(SentinelGson.compact().fromJson(res.body(), HubHealth.class));
        } catch (JsonSyntaxException e) {
            return Optional.empty();
        }
    }

    /**
     * Performs one pull-only sync of {@code GET /api/v1/intel/feed} plus optional RFC 9162 STH
     * verification ({@code GET /api/v1/audit/sth} + {@code /api/v1/audit/consistency}).
     *
     * <p>NEVER uploads player or server data and NEVER overwrites a valid local cache on error,
     * signature failure, rollback, or equivocation.
     */
    public SyncResult syncNow() {
        if (!config.enabled() || !config.hasHubUrl() || closed.get()) {
            lastSyncStatus = SyncStatus.DISABLED;
            lastMessage = "Official intel disabled";
            return new SyncResult(SyncStatus.DISABLED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
        }
        if (!config.isTransportAllowed()) {
            String msg = "Refused insecure non-HTTPS remote official intel URL: " + config.hubUrl();
            lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
            lastMessage = msg;
            LOG.warn(msg);
            return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), msg, null);
        }

        synchronized (syncLock) {
            long nowSec = clock.instant().getEpochSecond();
            lastSyncAttemptEpochSec = nowSec;

            SignedIntelFeed currentFeed = snapshot.feed();
            String sendEtag = fresh(currentFeed, nowSec) && !lastEtag.isBlank() ? lastEtag : null;
            HttpGetResult res = executeAnonymousGet("/api/v1/intel/feed", sendEtag);
            if (res.transportError()) {
                consecutiveFailures++;
                lastSyncStatus = SyncStatus.OFFLINE_OR_ERROR;
                lastMessage = "Network unreachable: " + res.error();
                return new SyncResult(SyncStatus.OFFLINE_OR_ERROR, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
            }

            if (res.statusCode() == 304 && sendEtag != null) {
                PublicKey pinnedPub = resolveExpectedHubPublicKey();
                if (config.verifySth() && pinnedPub != null) {
                    SthVerificationResult sthRes = verifySthWithHub(pinnedPub, currentFeed.auditTreeSize());
                    if (sthRes != null && sthRes.isEquivocation()) {
                        consecutiveFailures++;
                        lastSyncStatus = SyncStatus.EQUIVOCATION_DETECTED;
                        lastMessage = "Hub STH equivocation detected: " + sthRes.message();
                        return new SyncResult(SyncStatus.EQUIVOCATION_DETECTED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, sthRes.equivocationAlert());
                    }
                }
                if (!fresh(currentFeed, clock.instant().getEpochSecond())) {
                    return expiredSync();
                }
                consecutiveFailures = 0;
                lastSuccessfulSyncEpochSec = nowSec;
                lastSyncStatus = SyncStatus.NOT_MODIFIED;
                lastMessage = "Feed unchanged (HTTP 304)";
                return new SyncResult(SyncStatus.NOT_MODIFIED, snapshot.entries().size(), currentFeed.hubKeyId(), currentFeed.auditTreeSize(), lastMessage, null);
            }

            if (res.statusCode() < 200 || res.statusCode() >= 300 || res.body().isBlank()) {
                consecutiveFailures++;
                lastSyncStatus = SyncStatus.OFFLINE_OR_ERROR;
                lastMessage = "HTTP " + res.statusCode() + " from official intel feed";
                return new SyncResult(SyncStatus.OFFLINE_OR_ERROR, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
            }

            SignedIntelFeed parsed;
            try {
                parsed = SentinelGson.compact().fromJson(res.body(), SignedIntelFeed.class);
            } catch (JsonSyntaxException e) {
                consecutiveFailures++;
                lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
                lastMessage = "Malformed SignedIntelFeed JSON: " + e.getMessage();
                return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
            }

            PublicKey expectedPub = resolveExpectedHubPublicKey();
            IntelFeedCrypto.VerificationResult ver = IntelFeedCrypto.verifyFeed(parsed, expectedPub, clock.instant().getEpochSecond(), false);
            if (!ver.valid()) {
                consecutiveFailures++;
                lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
                lastMessage = "Signed intel feed verification failed: " + ver.reason();
                LOG.warn("Rejected official intel feed from {}: {}", config.hubUrl(), ver.reason());
                return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
            }

            // Monotonicity / anti-rollback check against previously accepted feed from same origin
            SignedIntelFeed prev = currentFeed;
            if (prev != null && prev.origin().equals(parsed.origin())) {
                if (parsed.auditTreeSize() < prev.auditTreeSize()) {
                    consecutiveFailures++;
                    lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
                    lastMessage = "Feed auditTreeSize rollback detected (" + prev.auditTreeSize() + " -> " + parsed.auditTreeSize() + ")";
                    LOG.error("CRITICAL: {}", lastMessage);
                    return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
                }
                if (parsed.generatedAtEpochSec() < prev.generatedAtEpochSec()) {
                    consecutiveFailures++;
                    lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
                    lastMessage = "Feed timestamp rollback detected (" + prev.generatedAtEpochSec() + " -> " + parsed.generatedAtEpochSec() + ")";
                    LOG.warn(lastMessage);
                    return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
                }
            }

            PublicKey verifiedPub = ver.verifiedHubPublicKey();

            // RFC 9162 STH & consistency proof verification before accepting new feed or persisting TOFU pin
            if (config.verifySth()) {
                SthVerificationResult sthRes = verifySthWithHub(verifiedPub, parsed.auditTreeSize());
                if (sthRes != null && sthRes.isEquivocation()) {
                    consecutiveFailures++;
                    lastSyncStatus = SyncStatus.EQUIVOCATION_DETECTED;
                    lastMessage = "Hub transparency log equivocation detected: " + sthRes.message();
                    LOG.error("CRITICAL: {}", lastMessage);
                    return new SyncResult(SyncStatus.EQUIVOCATION_DETECTED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, sthRes.equivocationAlert());
                }
                if (sthRes != null && sthRes.verified() && sthRes.latestSth() != null
                        && sthRes.latestSth().treeSize() < parsed.auditTreeSize()) {
                    consecutiveFailures++;
                    lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
                    lastMessage = "Feed claims auditTreeSize=" + parsed.auditTreeSize()
                            + " beyond verified STH treeSize=" + sthRes.latestSth().treeSize();
                    return new SyncResult(SyncStatus.VERIFICATION_FAILED, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
                }
            }

            if (!fresh(parsed, clock.instant().getEpochSecond())) {
                return expiredSync();
            }

            // Persist HTTPS TOFU trust pin on first verified bootstrap (if no explicit config pin)
            if (config.pinnedHubPublicKeyBase64().isEmpty() && localTrustPin == null) {
                TrustPin newPin = new TrustPin(
                        config.hubUrl(),
                        parsed.origin(),
                        parsed.hubKeyId(),
                        parsed.hubPublicKeyBase64(),
                        nowSec
                );
                persistTrustPinLocked(newPin);
                this.localTrustPin = newPin;
            }

            installVerifiedFeedLocked(parsed);
            persistCacheLocked(parsed);
            this.lastEtag = (res.etag() == null) ? "" : res.etag();
            this.consecutiveFailures = 0;
            this.lastSuccessfulSyncEpochSec = nowSec;
            this.lastSyncStatus = SyncStatus.UPDATED;
            this.lastMessage = "Verified " + parsed.entryCount() + " risk intel entries (treeSize=" + parsed.auditTreeSize() + ")";
            return new SyncResult(SyncStatus.UPDATED, parsed.entryCount(), parsed.hubKeyId(), parsed.auditTreeSize(), lastMessage, null);
        }
    }

    private SyncResult expiredSync() {
        consecutiveFailures++;
        lastSyncStatus = SyncStatus.VERIFICATION_FAILED;
        lastMessage = "Feed outside signed validity window during sync";
        return new SyncResult(lastSyncStatus, snapshot.entries().size(), pinnedHubKeyId(), currentAuditTreeSize(), lastMessage, null);
    }

    /**
     * Clears local TOFU trust pin and STH pin (explicit owner action only, e.g. after announced key rotation).
     */
    public void resetTrustPin() throws IOException {
        synchronized (syncLock) {
            this.localTrustPin = null;
            this.lastEtag = "";
            Files.deleteIfExists(trustPinFile);
            sthPinStore.resetPin();
        }
    }

    public IntelStatusSnapshot status() {
        Snapshot view = snapshot;
        SignedIntelFeed feed = view.feed();
        long now = clock.instant().getEpochSecond();
        boolean stale = feed != null && !fresh(feed, now);
        return new IntelStatusSnapshot(
                config.enabled(),
                config.hubUrl(),
                trustMode(),
                pinnedHubKeyId(),
                view.entries().size(),
                feed != null ? feed.generatedAtEpochSec() : 0L,
                feed != null ? feed.expiresAtEpochSec() : 0L,
                stale,
                currentAuditTreeSize(),
                lastSyncAttemptEpochSec,
                lastSuccessfulSyncEpochSec,
                consecutiveFailures,
                lastSyncStatus,
                lastMessage
        );
    }

    public TrustMode trustMode() {
        if (!config.pinnedHubPublicKeyBase64().isEmpty()) {
            return TrustMode.CONFIG_PINNED;
        }
        if (localTrustPin != null && !localTrustPin.hubPublicKeyBase64().isBlank()) {
            return TrustMode.TOFU_PINNED;
        }
        return TrustMode.UNPINNED;
    }

    public String pinnedHubKeyId() {
        if (!config.pinnedHubPublicKeyBase64().isEmpty()) {
            try {
                PublicKey pk = Ed25519KeyManager.decodePublicKeyBase64(config.pinnedHubPublicKeyBase64());
                return Ed25519KeyManager.deriveKeyId(pk, "hub");
            } catch (RuntimeException ignored) {
                return "INVALID_CONFIG_KEY";
            }
        }
        TrustPin pin = this.localTrustPin;
        if (pin != null && pin.hubKeyId() != null) {
            return pin.hubKeyId();
        }
        SignedIntelFeed feed = snapshot.feed();
        return feed != null ? feed.hubKeyId() : "";
    }

    private long currentAuditTreeSize() {
        SignedTreeHead pinnedSth = sthPinStore.getPinned().orElse(null);
        if (pinnedSth != null) {
            return pinnedSth.treeSize();
        }
        SignedIntelFeed feed = snapshot.feed();
        return feed != null ? feed.auditTreeSize() : 0L;
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            httpClient.close();
            httpExecutor.shutdownNow();
        }
    }

    // ---- Internal Helpers ----

    private PublicKey resolveExpectedHubPublicKey() {
        if (!config.pinnedHubPublicKeyBase64().isEmpty()) {
            return Ed25519KeyManager.decodePublicKeyBase64(config.pinnedHubPublicKeyBase64());
        }
        TrustPin pin = this.localTrustPin;
        if (pin != null && pin.hubPublicKeyBase64() != null && !pin.hubPublicKeyBase64().isBlank()) {
            return Ed25519KeyManager.decodePublicKeyBase64(pin.hubPublicKeyBase64());
        }
        return null;
    }

    private void installVerifiedFeedLocked(SignedIntelFeed feed) {
        Map<String, IntelFeedEntry> map = new HashMap<>(Math.max(16, feed.entries().size() * 2));
        for (IntelFeedEntry entry : feed.entries()) {
            if (entry != null && entry.identity() != null && entry.identity().isFederatable()) {
                map.put(entry.identity().canonicalKey(), entry);
            }
        }
        this.snapshot = new Snapshot(feed, Collections.unmodifiableMap(map));
        this.lastEtag = "";
    }

    private SthVerificationResult verifySthWithHub(PublicKey hubPub, long expectedMinTreeSize) {
        SignedTreeHead currentPinned = sthPinStore.getPinned().orElse(null);
        HttpGetResult sthRes = executeAnonymousGet("/api/v1/audit/sth", null);
        if (sthRes.transportError() || sthRes.statusCode() < 200 || sthRes.statusCode() >= 300 || sthRes.body().isBlank()) {
            // If STH endpoint is unavailable transiently, don't falsely claim equivocation
            return SthVerificationResult.offlineOrBlocked(currentPinned, "STH endpoint unavailable (HTTP " + sthRes.statusCode() + ")");
        }
        SignedTreeHead newSth;
        try {
            JsonElement root = JsonParser.parseString(sthRes.body());
            if (!root.isJsonObject()) {
                return SthVerificationResult.offlineOrBlocked(currentPinned, "Malformed STH response");
            }
            JsonObject obj = root.getAsJsonObject();
            JsonElement target = (obj.has("sth") && obj.get("sth").isJsonObject()) ? obj.get("sth") : obj;
            newSth = SentinelGson.compact().fromJson(target, SignedTreeHead.class);
        } catch (JsonSyntaxException e) {
            return SthVerificationResult.offlineOrBlocked(currentPinned, "Malformed STH JSON");
        }
        if (newSth == null) {
            return SthVerificationResult.offlineOrBlocked(currentPinned, "Null STH");
        }

        List<String> proof = List.of();
        if (currentPinned != null && currentPinned.treeSize() > 0L && newSth.treeSize() > currentPinned.treeSize()) {
            String proofPath = "/api/v1/audit/consistency?from=" + currentPinned.treeSize() + "&to=" + newSth.treeSize();
            HttpGetResult proofRes = executeAnonymousGet(proofPath, null);
            if (proofRes.statusCode() >= 200 && proofRes.statusCode() < 300 && !proofRes.body().isBlank()) {
                proof = parseProofArray(proofRes.body());
            } else if (proofRes.transportError() || proofRes.statusCode() >= 500) {
                return SthVerificationResult.offlineOrBlocked(currentPinned, "Consistency proof endpoint unavailable");
            }
        }

        try {
            return sthPinStore.verifyAndPin(newSth, proof, hubPub);
        } catch (HubEquivocationAlert alert) {
            return SthVerificationResult.equivocation(alert);
        }
    }

    private HttpGetResult executeAnonymousGet(String pathAndQuery, String ifNoneMatch) {
        if (!config.enabled() || !config.hasHubUrl() || closed.get()) {
            return new HttpGetResult(true, 0, "", "", "Disabled or closed");
        }
        String normalizedPath = pathAndQuery.startsWith("/") ? pathAndQuery : ("/" + pathAndQuery);
        URI targetUri = URI.create(config.hubUrl() + normalizedPath);

        HttpRequest.Builder req = HttpRequest.newBuilder(targetUri)
                .timeout(Duration.ofMillis(config.requestTimeoutMs()))
                .header("Accept", "application/json")
                .header("User-Agent", ANONYMOUS_USER_AGENT)
                .GET();
        if (ifNoneMatch != null && !ifNoneMatch.isBlank()) {
            req.header("If-None-Match", ifNoneMatch);
        }

        try {
            HttpResponse<String> resp = httpClient.send(
                    req.build(),
                    FederationClient.boundedUtf8BodyHandler(FederationClient.MAX_RESPONSE_BYTES)
            );
            int status = resp.statusCode();
            egressLogger.log(
                    "GET",
                    normalizedPath,
                    ConsentTier.TIER_1_READ_ONLY,
                    CryptoUtils.EMPTY_SHA256_HEX,
                    0L,
                    status,
                    ""
            );
            String etag = resp.headers().firstValue("ETag").orElse("");
            return new HttpGetResult(false, status, resp.body() == null ? "" : resp.body(), etag, "");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            egressLogger.log("GET", normalizedPath, ConsentTier.TIER_1_READ_ONLY, CryptoUtils.EMPTY_SHA256_HEX, 0L, 0, "");
            return new HttpGetResult(true, 0, "", "", "Interrupted");
        } catch (IOException e) {
            egressLogger.log("GET", normalizedPath, ConsentTier.TIER_1_READ_ONLY, CryptoUtils.EMPTY_SHA256_HEX, 0L, 0, "");
            String msg = (e.getMessage() == null || e.getMessage().isBlank()) ? e.getClass().getSimpleName() : e.getMessage();
            return new HttpGetResult(true, 0, "", "", msg);
        }
    }

    private TrustPin loadTrustPinFromDisk() {
        if (!Files.isRegularFile(trustPinFile)) {
            return null;
        }
        try {
            String raw = Files.readString(trustPinFile, StandardCharsets.UTF_8);
            if (raw.isBlank()) {
                return null;
            }
            return SentinelGson.compact().fromJson(raw, TrustPin.class);
        } catch (IOException | JsonSyntaxException e) {
            LOG.warn("Could not read trust pin from {}: {}", trustPinFile, e.getMessage());
            return null;
        }
    }

    private void persistTrustPinLocked(TrustPin pin) {
        writeAtomically(trustPinFile, SentinelGson.pretty().toJson(pin) + "\n", ".ys-trust-pin-");
    }

    private void persistCacheLocked(SignedIntelFeed feed) {
        writeAtomically(cacheFile, SentinelGson.compact().toJson(feed) + "\n", ".ys-intel-cache-");
    }

    private void writeAtomically(Path target, String content, String prefix) {
        try {
            Files.createDirectories(dataDir);
            Path tmp = Files.createTempFile(dataDir, prefix, ".tmp");
            try {
                Files.writeString(tmp, content, StandardCharsets.UTF_8);
                try {
                    Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException ignored) {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            LOG.warn("Failed writing {}: {}", target, e.getMessage());
        }
    }

    private static List<String> parseProofArray(String json) {
        try {
            JsonElement root = JsonParser.parseString(json);
            JsonArray arr = null;
            if (root.isJsonArray()) {
                arr = root.getAsJsonArray();
            } else if (root.isJsonObject()) {
                JsonObject obj = root.getAsJsonObject();
                if (obj.has("proof") && obj.get("proof").isJsonArray()) {
                    arr = obj.getAsJsonArray("proof");
                } else if (obj.has("consistencyProof") && obj.get("consistencyProof").isJsonArray()) {
                    arr = obj.getAsJsonArray("consistencyProof");
                }
            }
            if (arr == null) {
                return List.of();
            }
            List<String> out = new ArrayList<>(arr.size());
            for (JsonElement el : arr) {
                if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString()) {
                    out.add(el.getAsString());
                }
            }
            return List.copyOf(out);
        } catch (JsonSyntaxException e) {
            return List.of();
        }
    }
}
