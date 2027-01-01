package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.client.EvasionTelemetryEvent;
import cn.yunqimc.sentinel.client.FederationClient;
import cn.yunqimc.sentinel.client.FederationClientConfig;
import cn.yunqimc.sentinel.client.HubHealth;
import cn.yunqimc.sentinel.client.OfficialIntelClient;
import cn.yunqimc.sentinel.client.OfficialIntelConfig;
import cn.yunqimc.sentinel.client.RegistrationResult;
import cn.yunqimc.sentinel.client.SthVerificationResult;
import cn.yunqimc.sentinel.client.SubmissionReceipt;
import cn.yunqimc.sentinel.client.UpdateChecker;
import cn.yunqimc.sentinel.crypto.CanonicalJson;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.crypto.IpPseudonymizer;
import cn.yunqimc.sentinel.forensics.ForensicConfig;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.forensics.ForensicStats;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import cn.yunqimc.sentinel.ipdb.OpenFeedCatalog;
import cn.yunqimc.sentinel.risk.AdjudicatedIncident;
import cn.yunqimc.sentinel.risk.AdminAbuseDetector;
import cn.yunqimc.sentinel.risk.BanEvasionCorrelator;
import cn.yunqimc.sentinel.risk.CleanPlaytimeRecord;
import cn.yunqimc.sentinel.risk.EvasionCandidate;
import cn.yunqimc.sentinel.risk.EvasionDisposition;
import cn.yunqimc.sentinel.risk.EvasionVerdict;
import cn.yunqimc.sentinel.risk.RiskScoringEngine;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Central runtime lifecycle and domain orchestrator for YunqiSentinel on Paper 1.21.x / Folia.
 */
public final class SentinelPluginRuntime {
    private static final String PUNISHMENT_DOMAIN = "YS-PUNISHMENT-V1";
    private static final char[] APPEAL_TOKEN_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final long PRE_LOGIN_CACHE_TTL_MS = 60_000L;
    private static final int PRE_LOGIN_CACHE_MAX_SIZE = 4_096;
    static final long REPORT_COOLDOWN_MS = 15_000L;

    private record TimedEntry<T>(T value, long storedAtMillis) {}

    record MergedRisk(RiskProfile profile, String sourceTag) {}

    /**
     * Thread-safe bounded per-player cooldown tracker for {@code /report} spam prevention.
     */
    static final class ReportCooldownTracker {
        private static final int MAX_ENTRIES = 4_096;
        private final long cooldownMs;
        private final Clock clock;
        private final ConcurrentHashMap<UUID, Long> lastSubmitMillis = new ConcurrentHashMap<>();

        ReportCooldownTracker(long cooldownMs, Clock clock) {
            this.cooldownMs = Math.max(1_000L, cooldownMs);
            this.clock = clock != null ? clock : Clock.systemUTC();
        }

        /**
         * Returns {@code 0} if submission is allowed (and atomically records the timestamp),
         * or remaining cooldown seconds (&gt;= 1) if the player is still on cooldown.
         */
        long tryAcquireRemainingSeconds(UUID playerUuid, boolean exempt) {
            if (exempt || playerUuid == null) {
                return 0L;
            }
            long now = clock.millis();
            if (lastSubmitMillis.size() > MAX_ENTRIES) {
                evictExpired();
            }
            long[] remainingHolder = {0L};
            lastSubmitMillis.compute(playerUuid, (k, prev) -> {
                if (prev != null) {
                    long elapsed = now - prev;
                    if (elapsed < cooldownMs) {
                        remainingHolder[0] = Math.max(1L, (cooldownMs - elapsed + 999L) / 1_000L);
                        return prev;
                    }
                }
                return now;
            });
            return remainingHolder[0];
        }

        void clear(UUID playerUuid) {
            if (playerUuid != null) {
                lastSubmitMillis.remove(playerUuid);
            }
        }

        void evictExpired() {
            long cutoff = clock.millis() - cooldownMs;
            lastSubmitMillis.entrySet().removeIf(e -> e.getValue() < cutoff);
        }
    }

    public record ReportSubmissionResult(
            FederationReport report,
            String bundleSha256,
            String appealToken,
            String deliveryStatus,
            SubmissionReceipt hubReceipt
    ) {}

    public record EvaluatedRiskResult(
            RiskProfile profile,
            String sourceTag,
            EnforcementAction localPolicyAction,
            boolean quarantined,
            List<PunishmentSyncEvent> foreignPunishments
    ) {
        public EvaluatedRiskResult {
            foreignPunishments = foreignPunishments == null ? List.of() : List.copyOf(foreignPunishments);
        }
    }

    public record JoinFederationResult(
            boolean success,
            String message,
            RegistrationResult registration,
            SthVerificationResult sthVerification
    ) {}

    private final YunqiSentinelPlugin plugin;
    private final Path dataDir;
    private volatile SentinelConfig config;
    private volatile Messages messages;
    private volatile FoliaScheduler scheduler;

    private final RiskScoringEngine riskScoringEngine = new RiskScoringEngine();
    private final BanEvasionCorrelator evasionCorrelator = new BanEvasionCorrelator();
    private final AdminAbuseDetector abuseDetector = new AdminAbuseDetector();
    private final IpPseudonymizer ipPseudonymizer = new IpPseudonymizer();
    private final LocalGovernanceStore localStore;

    private volatile Ed25519KeyManager.LoadedKeyPair serverIdentity;
    private volatile ForensicEngine forensicEngine;
    private volatile IpIntelService ipIntelService;
    private volatile OfficialIntelClient officialIntelClient;
    private volatile FederationClient federationClient;
    private volatile AnomalyShieldService anomalyShield;
    private volatile UpdateChecker updateChecker;
    private volatile SentinelGuiManager guiManager;

    private final AtomicReference<IpIntelService.RefreshReport> lastIpRefresh = new AtomicReference<>();
    private final AtomicReference<SthVerificationResult> lastSthCheck = new AtomicReference<>();
    private final AtomicReference<UpdateChecker.UpdateCheckResult> lastUpdateCheck = new AtomicReference<>();
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    // Online session start timestamps for clean playtime tracking & bounded TTL pre-login risk handoff
    private final ConcurrentHashMap<UUID, Long> joinEpochSecMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, TimedEntry<RiskProfile>> recentPreLoginRisk = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, TimedEntry<IpRiskVerdict>> recentPreLoginIp = new ConcurrentHashMap<>();
    private final ReportCooldownTracker reportCooldowns = new ReportCooldownTracker(REPORT_COOLDOWN_MS, Clock.systemUTC());

    public SentinelPluginRuntime(YunqiSentinelPlugin plugin) {
        this.plugin = plugin;
        this.dataDir = plugin.getDataFolder().toPath();
        plugin.saveDefaultConfig();
        this.config = SentinelConfig.load(plugin.getConfig());
        this.messages = new Messages(this.config);
        this.scheduler = new FoliaScheduler(plugin, this.config.federation().proxyOnlineMode());
        this.localStore = new LocalGovernanceStore(this.dataDir);
    }

    public void start() {
        if (!started.compareAndSet(false, true)) {
            return;
        }
        try {
            Files.createDirectories(dataDir);
        } catch (IOException e) {
            plugin.getLogger().warning("Failed to create data directory: " + e.getMessage());
        }

        // Fast synchronous bootstrap of identity + lightweight services so listeners can bind immediately
        char[] passphrase = loadOrCreateKeyPassphrase(dataDir.resolve(".keypass"));
        try {
            this.serverIdentity = Ed25519KeyManager.loadOrGenerate(
                    dataDir.resolve("identity.yskey"), "srv", passphrase
            );
        } finally {
            CryptoUtils.zeroize(passphrase);
        }

        localStore.bindLocalServer(serverKeyId());
        this.anomalyShield = new AnomalyShieldService(
                this::config,
                abuseDetector,
                this::forensicEngine,
                serverIdentity,
                () -> scheduler.currentMspt(),
                localStore::getPrevServerBundleSha256,
                localStore::updatePrevServerBundleSha256,
                this::handleBrakeQuarantine,
                this::handleAnomalyOutcome,
                Clock.systemUTC(),
                scheduler::runAsync
        );

        rebuildFederationClient(this.config);
        this.guiManager = new SentinelGuiManager(this);

        // Load locally cached verified official risk intel synchronously (~2ms, zero network I/O)
        // so protection is active immediately even if the server boots completely offline.
        OfficialIntelClient intel = this.officialIntelClient;
        if (intel != null && this.config.effectiveOfficialIntelEnabled()) {
            intel.loadCachedFeed();
            logOfficialIntelFirstNoticeIfNeeded(this.config);
        }

        // Load lightweight offline IPDB seed + cache synchronously (~10ms) so pre-login protection
        // is 100% active before the very first player can connect; network feed refresh runs async!
        initIpIntelSeedSyncAndScheduleRefresh();

        // Heavy I/O (ForensicEngine WAL/SQLite init, UpdateChecker, background loops) runs in parallel async tasks!
        scheduler.runAsync(() -> {
            if (shuttingDown.get()) {
                return;
            }
            initForensicEngineAsync();
            plugin.getLogger().info(
                    "YunqiSentinel v" + scheduler.pluginVersion()
                            + " ready on " + scheduler.platformName()
                            + " | Node=" + serverIdentity.keyId()
                            + " | OfficialIntel=" + (config.effectiveOfficialIntelEnabled() ? "ON(SIGNED-PULL-ONLY)" : "OFF")
                            + " | Consent=" + config.federation().effectiveConsentTier().name()
                            + " | EmergencyBrake=" + (config.emergencyBrake().enabled() ? "ENABLED(EXPERIMENTAL)" : "DISABLED(SAFE)")
            );
        });
        scheduler.runAsync(() -> {
            if (shuttingDown.get()) {
                return;
            }
            initUpdateCheckerAsync();
            scheduleBackgroundJobs();
        });
    }

    private void initForensicEngineAsync() {
        SentinelConfig cfg = this.config;
        if (!cfg.forensics().enabled()) {
            return;
        }
        try {
            ForensicConfig fCfg = ForensicConfig.defaults().withRetentionDays(cfg.forensics().retentionDays());
            ForensicConfig adjusted = new ForensicConfig(
                    fCfg.retentionDays(),
                    fCfg.sealIntervalSeconds(),
                    fCfg.sealRecordThreshold(),
                    cfg.forensics().burstWindowSeconds(),
                    fCfg.playerBurstThreshold(),
                    fCfg.walFlushIntervalMillis(),
                    fCfg.walFlushBatchSize(),
                    fCfg.taintMaxEntries(),
                    fCfg.taintTtlSeconds(),
                    fCfg.clock()
            );
            this.forensicEngine = new ForensicEngine(dataDir.resolve("forensics"), adjusted);
            ForensicStats st = forensicEngine.stats();
            plugin.getLogger().info("Forensic engine loaded (.yqseg): segments=" + st.segmentCount()
                    + ", events=" + st.totalLogicalEvents() + ", retention=" + st.retentionDays() + "d");
        } catch (IOException e) {
            plugin.getLogger().severe("Failed to start ForensicEngine: " + e.getMessage());
        }
    }

    private void initIpIntelSeedSyncAndScheduleRefresh() {
        SentinelConfig cfg = this.config;
        if (!cfg.ipdb().enabled()) {
            return;
        }
        try {
            OpenFeedCatalog.CatalogConfig catalogCfg = OpenFeedCatalog.CatalogConfig.withGithubMirror(cfg.ipdb().githubMirror());
            IpIntelService service = new IpIntelService(dataDir.resolve("ipdb-cache"), catalogCfg);
            IpIntelService.RefreshReport seedReport = service.loadFromCacheAndSeed();
            this.ipIntelService = service;
            this.lastIpRefresh.set(seedReport);

            DualStackIpIndex idx = service.currentIndex();
            plugin.getLogger().info("IPDB ready in " + seedReport.elapsedMillis() + "ms (v4CIDR=" + idx.ipv4CidrCount()
                    + ", v6CIDR=" + idx.ipv6CidrCount() + ", seed=" + seedReport.seedEntries() + ")");

            if (cfg.ipdb().autoRefresh()) {
                service.refreshFeedsAsync().thenAccept(report -> {
                    lastIpRefresh.set(report);
                    DualStackIpIndex updated = service.currentIndex();
                    plugin.getLogger().info("IPDB async feed refresh finished in " + report.elapsedMillis()
                            + "ms (v4CIDR=" + updated.ipv4CidrCount() + ", v6CIDR=" + updated.ipv6CidrCount()
                            + ", droppedASNs=" + updated.droppedAsnCount() + ")");
                });
            }
        } catch (RuntimeException e) {
            plugin.getLogger().warning("IPDB seed startup encountered error: " + e.getMessage());
        }
    }

    private void initUpdateCheckerAsync() {
        SentinelConfig cfg = this.config;
        if (!cfg.updateChecker().enabled()) {
            return;
        }
        try {
            UpdateChecker checker = new UpdateChecker(scheduler.pluginVersion(), cfg.updateChecker().repo());
            this.updateChecker = checker;
            checker.checkAsync().thenAccept(result -> {
                lastUpdateCheck.set(result);
                if (result.updateAvailable()) {
                    Component msg = messages.warn(
                            "发现新版本 <aqua><latest></aqua> (当前 <gray><cur></gray>): <underlined><url></underlined>",
                            "New version available <aqua><latest></aqua> (current <gray><cur></gray>): <underlined><url></underlined>",
                            Messages.unparsed("latest", result.latestVersion()),
                            Messages.unparsed("cur", result.currentVersion()),
                            Messages.unparsed("url", result.releaseUrl())
                    );
                    scheduler.broadcastStaffComponent(msg);
                }
            });
        } catch (IllegalArgumentException e) {
            plugin.getLogger().warning("Invalid update-checker.repo: " + e.getMessage());
        }
    }

    private void scheduleBackgroundJobs() {
        // 1. Daily O(1) forensic retention purge & pseudonymizer old-key shredding (every 6 hours)
        long sixHoursMs = 6L * 3600L * 1000L;
        scheduler.runAsyncRepeating(() -> {
            if (shuttingDown.get()) return;
            ForensicEngine engine = this.forensicEngine;
            if (engine != null) {
                try {
                    int purged = engine.purgeOlderThan(config.forensics().retentionDays());
                    if (purged > 0) {
                        plugin.getLogger().info("Forensic O(1) retention purge removed " + purged + " expired .yqseg segment(s).");
                    }
                } catch (IOException e) {
                    plugin.getLogger().warning("Forensic retention purge failed: " + e.getMessage());
                }
            }
            ipPseudonymizer.shredOldKeys();
        }, 60_000L, sixHoursMs);

        // 2. Periodic IPDB refresh
        long ipRefreshMs = Math.max(15L, config.ipdb().refreshIntervalMinutes()) * 60_000L;
        scheduler.runAsyncRepeating(() -> {
            if (shuttingDown.get() || !config.ipdb().enabled() || !config.ipdb().autoRefresh()) return;
            IpIntelService ip = this.ipIntelService;
            if (ip != null) {
                IpIntelService.RefreshReport rep = ip.refreshFeedsNow();
                lastIpRefresh.set(rep);
            }
        }, ipRefreshMs, ipRefreshMs);

        // 3. Federation sync loop: offline spool flush + punishment sync + STH verification
        long syncPeriodMs = Math.max(15L, config.federation().syncIntervalSeconds()) * 1000L;
        scheduler.runAsyncRepeating(this::runFederationSyncTick, 10_000L, syncPeriodMs);

        // 4. Official signed risk intelligence pull-only sync loop (non-blocking, backoff-protected)
        scheduler.runAsyncRepeating(this::runOfficialIntelSyncTick, 5_000L, 30_000L);

        // 5. Periodic in-memory TTL eviction for pre-login caches, anomaly windows, and cooldowns
        scheduler.runAsyncRepeating(() -> {
            if (shuttingDown.get()) return;
            evictStalePreLoginCaches();
            localStore.expireRestrictions(Instant.now().getEpochSecond());
            reportCooldowns.evictExpired();
            AnomalyShieldService shield = this.anomalyShield;
            if (shield != null) {
                shield.evictStaleWindows();
            }
        }, 120_000L, 120_000L);
    }

    private void runOfficialIntelSyncTick() {
        if (shuttingDown.get()) {
            return;
        }
        SentinelConfig cfg = this.config;
        OfficialIntelClient intel = this.officialIntelClient;
        if (intel == null || !cfg.effectiveOfficialIntelEnabled()) {
            return;
        }
        if (!intel.shouldAttemptSyncNow()) {
            return;
        }
        OfficialIntelClient.SyncResult res = intel.syncNow();
        if (res.status() == OfficialIntelClient.SyncStatus.EQUIVOCATION_DETECTED) {
            Component alert = messages.error(
                    "<bold>安全警报！官方情报源透明度日志分叉/篡改 (STH Equivocation): <msg></bold>",
                    "<bold>CRITICAL SECURITY ALERT! Official intel transparency log equivocation detected: <msg></bold>",
                    Messages.unparsed("msg", res.message())
            );
            scheduler.broadcastStaffComponent(alert);
        } else if (res.status() == OfficialIntelClient.SyncStatus.UPDATED) {
            plugin.getLogger().info("Official signed risk intel synced: " + res.message());
        }
    }

    private void logOfficialIntelFirstNoticeIfNeeded(SentinelConfig cfg) {
        if (!cfg.effectiveOfficialIntelEnabled()) {
            return;
        }
        if (localStore.markOfficialIntelConsoleNoticeShownIfFirst()) {
            String url = cfg.officialIntel().hubUrl();
            if (cfg.isChinese()) {
                plugin.getLogger().info("======================================================================");
                plugin.getLogger().info("[云栖哨兵 首次告知] 已开箱启用官方签名风险情报接收 (只读拉取模式)");
                plugin.getLogger().info("  情报源: " + url + " (无需邀请码，不内置任何秘密)");
                plugin.getLogger().info("  隐私承诺: 不默认上传任何玩家 UUID/IP/聊天或服务器数据；登录查询 100% 本地内存完成。");
                plugin.getLogger().info("  证据上报: 默认关闭 (TIER_0_LOCAL_ONLY)，仅在服主执行 /ys join 或明确同意后启用。");
                plugin.getLogger().info("  关闭方式: /ys intel off 或在 config.yml 设置 official-intel.enabled: false");
                plugin.getLogger().info("  透明审计: 出站 GET 请求记录于 plugins/YunqiSentinel/egress-audit.jsonl");
                plugin.getLogger().info("======================================================================");
            } else {
                plugin.getLogger().info("======================================================================");
                plugin.getLogger().info("[YunqiSentinel First-Run Notice] Official signed risk intel enabled (pull-only)");
                plugin.getLogger().info("  Source : " + url + " (no invite code, no embedded secrets)");
                plugin.getLogger().info("  Privacy: ZERO player UUIDs, IPs, chat, or server data uploaded; login checks run 100% locally in RAM.");
                plugin.getLogger().info("  Uploads: Evidence reporting is OFF by default (TIER_0_LOCAL_ONLY) until explicit owner consent (/ys join).");
                plugin.getLogger().info("  Opt-Out: Run '/ys intel off' or set 'official-intel.enabled: false' in config.yml");
                plugin.getLogger().info("  Audit  : All outbound GETs are logged in plugins/YunqiSentinel/egress-audit.jsonl");
                plugin.getLogger().info("======================================================================");
            }
        }
    }

    static long syncCursor(long since, long startedAt, int count) {
        // since=0 is a newest-first bootstrap snapshot. Never skip a truncated incremental page.
        if (count == 0 || (since > 0 && count >= 100)) return since;
        return Math.max(since, startedAt - 5L);
    }

    // The Hub does not expose updated_at. Advance a saturated page only if its last row
    // also occurs in the next window, proving the two windows overlap. Bound extra calls.
    private long probeSyncWindow(FederationClient client, long since, long startedAt, List<PunishmentSyncEvent> page) {
        var tail = page.get(page.size() - 1);
        long step = Math.max(1L, (startedAt - since) / 2);
        for (int i = 0; i < 4 && since + step < startedAt; i++) {
            var probe = client.fetchPunishmentsSince(since + step);
            if (probe.contains(tail)) {
                probe.forEach(localStore::mergeSyncedPunishment);
                return since + step;
            }
            if (step == 1) break;
            step = Math.max(1L, step / 8);
        }
        return since;
    }

    private void runFederationSyncTick() {
        if (shuttingDown.get()) {
            return;
        }
        SentinelConfig cfg = this.config;
        FederationClient client = this.federationClient;
        if (client == null || !cfg.federation().effectiveConsentTier().allowsRead()) {
            return;
        }

        // Flush offline spool queue
        if (cfg.federation().effectiveConsentTier().allowsEvidenceUpload() && !client.spoolQueue().isEmpty()) {
            int delivered = client.flushOfflineSpool();
            if (delivered > 0) {
                plugin.getLogger().info("Flushed " + delivered + " spooled federation item(s) to Hub.");
            }
        }

        // Hub filters by updated_at, but the wire event only exposes issuedAt. Never use the
        // latter as a cursor (especially for revocations). Empty also means transport failure.
        long startedAt = Instant.now().getEpochSecond();
        long since = localStore.getLastPunishmentSyncEpochSec();
        if (since > startedAt) since = 0; // heal a legacy future-dated issuer watermark
        List<PunishmentSyncEvent> events = client.fetchPunishmentsSince(since);
        events.forEach(localStore::mergeSyncedPunishment);
        long next = syncCursor(since, startedAt, events.size());
        if (events.size() >= 100 && since > 0) {
            next = probeSyncWindow(client, since, startedAt, events);
            if (next == since) {
                // Same-second overflow cannot be paged on this protocol. Preserve the cursor.
                client.fetchPunishmentsSince(0).forEach(localStore::mergeSyncedPunishment);
                plugin.getLogger().warning("Punishment sync page saturated; no verified overlap at " + since);
            }
        }
        if (next > since) localStore.setLastPunishmentSyncEpochSec(next);

        // Verify Hub transparency log STH consistency if Hub public key is pinned
        String hubPubB64 = cfg.federation().hubPublicKeyBase64();
        if (hubPubB64 != null && !hubPubB64.isBlank()) {
            try {
                PublicKey hubPub = Ed25519KeyManager.decodePublicKeyBase64(hubPubB64);
                SthVerificationResult sthRes = client.fetchAuditHeadAndVerifyConsistency(hubPub);
                lastSthCheck.set(sthRes);
                if (sthRes.isEquivocation()) {
                    Component alert = messages.error(
                            "<bold>安全警报！检测到 Hub 透明度日志分叉/篡改 (STH Equivocation): <msg></bold>",
                            "<bold>CRITICAL SECURITY ALERT! Hub transparency log equivocation detected: <msg></bold>",
                            Messages.unparsed("msg", sthRes.message())
                    );
                    scheduler.broadcastStaffComponent(alert);
                }
            } catch (RuntimeException e) {
                plugin.getLogger().warning("Invalid hub-public-key-base64 in config.yml: " + e.getMessage());
            }
        }
    }

    public void shutdown() {
        if (!shuttingDown.compareAndSet(false, true)) {
            return;
        }
        try {
            scheduler.cancelAll();
        } catch (RuntimeException ignored) {
        }

        // Record clean playtime for any still-online players
        long nowSec = Instant.now().getEpochSecond();
        for (Map.Entry<UUID, Long> e : joinEpochSecMap.entrySet()) {
            Player p = Bukkit.getPlayer(e.getKey());
            if (p != null) {
                double hours = Math.max(0.0, (nowSec - e.getValue()) / 3600.0);
                localStore.recordCleanPlaytime(resolveIdentity(p.getUniqueId(), p.getName()), serverKeyId(), hours);
            }
        }
        joinEpochSecMap.clear();
        recentPreLoginRisk.clear();
        recentPreLoginIp.clear();
        localStore.close();

        if (forensicEngine != null) {
            try {
                forensicEngine.close();
            } catch (IOException e) {
                plugin.getLogger().warning("Error closing ForensicEngine: " + e.getMessage());
            }
        }
        if (federationClient != null) {
            federationClient.close();
        }
        if (officialIntelClient != null) {
            officialIntelClient.close();
        }
        if (ipIntelService != null) {
            ipIntelService.close();
        }
        ipPseudonymizer.close();
        if (updateChecker != null) {
            updateChecker.close();
        }
    }

    // ---- Config Reload & Updates ----

    public synchronized void reloadConfiguration() {
        plugin.reloadConfig();
        SentinelConfig reloaded = SentinelConfig.load(plugin.getConfig());
        applyUpdatedConfig(reloaded);
    }

    public synchronized void applyUpdatedConfig(SentinelConfig newConfig) {
        this.config = newConfig;
        this.messages = new Messages(newConfig);
        rebuildFederationClient(newConfig);
    }

    private synchronized void rebuildFederationClient(SentinelConfig cfg) {
        FederationClient old = this.federationClient;
        FederationClientConfig clientCfg = FederationClientConfig.builder()
                .hubUrl(cfg.federation().hubUrl())
                .consentTier(cfg.federation().effectiveConsentTier())
                .serverKeyId(serverIdentity.keyId())
                .serverName(cfg.serverName())
                .operatorClusterId(cfg.operatorClusterId())
                .enrollmentToken(cfg.federation().enrollmentToken())
                .egressAuditEnabled(cfg.federation().egressAuditEnabled())
                .updateCheckRepo(cfg.updateChecker().repo())
                .build();
        this.federationClient = new FederationClient(clientCfg, serverIdentity, dataDir);
        if (old != null) {
            old.close();
        }

        OfficialIntelClient oldIntel = this.officialIntelClient;
        OfficialIntelConfig intelCfg = cfg.toOfficialIntelConfig();
        OfficialIntelClient nextIntel = new OfficialIntelClient(
                intelCfg,
                dataDir,
                this.federationClient.egressLogger(),
                new cn.yunqimc.sentinel.client.SthPinStore(dataDir, OfficialIntelClient.STH_PIN_FILE_NAME),
                Clock.systemUTC()
        );
        if (intelCfg.enabled()) {
            nextIntel.loadCachedFeed();
        }
        this.officialIntelClient = nextIntel;
        if (oldIntel != null) {
            oldIntel.close();
        }
    }

    // ---- Federation 1-Command Onboarding (/ys join) ----

    public JoinFederationResult joinFederation(String hubUrl, String enrollmentToken, String clusterIdOverride) {
        String effectiveCluster = (clusterIdOverride == null || clusterIdOverride.isBlank())
                ? config.operatorClusterId()
                : clusterIdOverride.trim();
        FederationClientConfig tempCfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverIdentity.keyId())
                .serverName(config.serverName())
                .operatorClusterId(effectiveCluster)
                .enrollmentToken(enrollmentToken)
                .egressAuditEnabled(config.federation().egressAuditEnabled())
                .build();

        try (FederationClient tempClient = new FederationClient(tempCfg, serverIdentity, dataDir)) {
            RegistrationResult reg = tempClient.registerServer(
                    enrollmentToken,
                    config.serverName(),
                    effectiveCluster,
                    scheduler.platformName(),
                    scheduler.platformVersion(),
                    scheduler.pluginVersion()
            );
            if (!reg.success()) {
                return new JoinFederationResult(false, reg.message(), reg, null);
            }

            String hubPubB64 = reg.hubPublicKeyBase64();
            if (hubPubB64 == null || hubPubB64.isBlank()) {
                Optional<HubHealth> health = tempClient.checkHealth();
                if (health.isPresent() && health.get().hubPublicKeyBase64() != null) {
                    hubPubB64 = health.get().hubPublicKeyBase64();
                }
            }

            SthVerificationResult sthRes = null;
            if (hubPubB64 != null && !hubPubB64.isBlank()) {
                try {
                    PublicKey hubPub = Ed25519KeyManager.decodePublicKeyBase64(hubPubB64);
                    sthRes = tempClient.fetchAuditHeadAndVerifyConsistency(hubPub);
                    lastSthCheck.set(sthRes);
                } catch (RuntimeException ignored) {
                }
            }

            String resolvedCluster = (reg.node() != null && reg.node().operatorClusterId() != null && !reg.node().operatorClusterId().isBlank())
                    ? reg.node().operatorClusterId()
                    : effectiveCluster;
            String adoptedServerName = SentinelConfig.resolveAdoptedServerName(
                    config.serverName(),
                    reg.node() != null ? reg.node().serverName() : null
            );

            // Apply updated immutable config in memory immediately (zero deadlock with RCON bounded-wait!),
            // and persist Bukkit YamlConfiguration strictly on Paper/Folia's GlobalRegionScheduler.
            SentinelConfig inMemoryUpdated = config.withFederationJoined(
                    hubUrl, hubPubB64, resolvedCluster, adoptedServerName
            );
            applyUpdatedConfig(inMemoryUpdated);

            final String finalHubPubB64 = hubPubB64;
            final String finalCluster = resolvedCluster;
            final String finalServerName = adoptedServerName;
            scheduler.runGlobal(() -> SentinelConfig.saveFederationJoin(
                    plugin, hubUrl, "", finalHubPubB64, finalCluster, finalServerName
            ));
            return new JoinFederationResult(true, reg.message(), reg, sthRes);
        }
    }

    // ---- Identity & Privilege Helpers ----

    public PlayerIdentity resolveIdentity(UUID uuid, String username) {
        String uuidStr = uuid.toString().toLowerCase(Locale.ROOT);
        String safeName = username == null ? "" : username.trim();
        // Standard Floodgate Bedrock UUID prefix (most significant 64 bits == 0)
        if (uuid.getMostSignificantBits() == 0L) {
            return new PlayerIdentity(IdentityNamespace.BEDROCK_XUID, uuidStr, safeName, "");
        }
        boolean online = plugin.getServer().getOnlineMode() || config.federation().proxyOnlineMode();
        if (online && uuid.version() == 4) {
            return PlayerIdentity.online(uuidStr, safeName);
        }
        return PlayerIdentity.offline(serverKeyId(), uuidStr, safeName);
    }

    public PlayerIdentity resolvePlayerByName(String name) {
        Optional<PlayerIdentity> explicitUuid = parseExplicitUuid(name, serverKeyId(), this::lookupKnownNameByUuid);
        if (explicitUuid.isPresent()) {
            return explicitUuid.get();
        }
        Player online = Bukkit.getPlayerExact(name);
        if (online != null) {
            return resolveIdentity(online.getUniqueId(), online.getName());
        }
        Optional<PlayerIdentity> known = localStore.findKnownIdentityByName(name);
        if (known.isPresent()) {
            return known.get();
        }
        OfflinePlayer cached = Bukkit.getOfflinePlayerIfCached(name);
        if (cached != null) {
            return resolveIdentity(cached.getUniqueId(), cached.getName() != null ? cached.getName() : name);
        }
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
        return PlayerIdentity.offline(serverKeyId(), offlineUuid.toString(), name);
    }

    /**
     * Recognizes explicit UUID strings (36-char dashed or 32-char undashed hex):
     * Mojang v4 UUIDs resolve to {@link PlayerIdentity#online(String, String)}, Floodgate XUIDs
     * (MSB == 0) resolve to {@link IdentityNamespace#BEDROCK_XUID}, and other UUID versions
     * resolve to {@link PlayerIdentity#offline(String, String, String)}.
     */
    static Optional<PlayerIdentity> parseExplicitUuid(
            String raw,
            String serverKeyId,
            Function<UUID, String> nameResolver
    ) {
        if (raw == null) {
            return Optional.empty();
        }
        String trimmed = raw.trim();
        UUID parsed = tryParseStrictUuid(trimmed);
        if (parsed == null) {
            return Optional.empty();
        }
        String uuidStr = parsed.toString().toLowerCase(Locale.ROOT);
        String resolvedName = nameResolver != null ? nameResolver.apply(parsed) : null;
        String safeName = (resolvedName == null || resolvedName.isBlank()) ? uuidStr : resolvedName.trim();
        if (parsed.getMostSignificantBits() == 0L) {
            return Optional.of(new PlayerIdentity(IdentityNamespace.BEDROCK_XUID, uuidStr, safeName, ""));
        }
        if (parsed.version() == 4) {
            return Optional.of(PlayerIdentity.online(uuidStr, safeName));
        }
        return Optional.of(PlayerIdentity.offline(serverKeyId, uuidStr, safeName));
    }

    private static UUID tryParseStrictUuid(String trimmed) {
        if (trimmed.length() == 36 && trimmed.charAt(8) == '-' && trimmed.charAt(13) == '-'
                && trimmed.charAt(18) == '-' && trimmed.charAt(23) == '-') {
            try {
                return UUID.fromString(trimmed);
            } catch (IllegalArgumentException ignored) {
                return null;
            }
        }
        if (trimmed.length() == 32) {
            for (int i = 0; i < 32; i++) {
                char c = trimmed.charAt(i);
                boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) {
                    return null;
                }
            }
            String dashed = trimmed.substring(0, 8) + "-" + trimmed.substring(8, 12) + "-"
                    + trimmed.substring(12, 16) + "-" + trimmed.substring(16, 20) + "-" + trimmed.substring(20);
            try {
                return UUID.fromString(dashed);
            } catch (IllegalArgumentException ignored) {
                return null;
            }
        }
        return null;
    }

    private String lookupKnownNameByUuid(UUID uuid) {
        Player online = Bukkit.getPlayer(uuid);
        if (online != null) {
            return online.getName();
        }
        Optional<PlayerIdentity> known = localStore.findKnownIdentityByUuid(uuid.toString());
        if (known.isPresent() && !known.get().username().isBlank()) {
            return known.get().username();
        }
        OfflinePlayer off = Bukkit.getOfflinePlayer(uuid);
        if (off.getName() != null && !off.getName().isBlank()) {
            return off.getName();
        }
        return uuid.toString().toLowerCase(Locale.ROOT);
    }

    public long tryAcquireReportCooldownSeconds(Player player) {
        if (player == null) {
            return 0L;
        }
        boolean exempt = player.hasPermission("yunqisentinel.staff");
        return reportCooldowns.tryAcquireRemainingSeconds(player.getUniqueId(), exempt);
    }

    public boolean isPrivileged(Player player) {
        if (player == null) {
            return false;
        }
        return player.isOp()
                || player.hasPermission("yunqisentinel.staff")
                || player.hasPermission("yunqisentinel.admin")
                || player.hasPermission("yunqisentinel.owner")
                || player.hasPermission("*");
    }

    public boolean isPrivilegedOffline(UUID uuid) {
        Player online = Bukkit.getPlayer(uuid);
        if (online != null) {
            return isPrivileged(online);
        }
        OfflinePlayer off = Bukkit.getOfflinePlayer(uuid);
        return off.isOp();
    }

    public boolean isQuarantined(Player player) {
        if (player == null) {
            return false;
        }
        Optional<LocalGovernanceStore.QuarantineRecord> rec = localStore.activeFor(resolveIdentity(player.getUniqueId(), player.getName()));
        if (rec.isEmpty()) {
            return false;
        }
        // Only respect bypass permission when NOT quarantined via privileged emergency brake
        if (!rec.get().privilegedActor() && player.hasPermission("yunqisentinel.bypass.quarantine")) {
            return false;
        }
        return true;
    }

    // ---- Signed Evidence Bundles & Reporting ----

    static boolean targetTelemetry(PlayerIdentity target, String actor, String cause, ForensicAction action) {
        return action != null && action != ForensicAction.PLAYER_JOIN && action != ForensicAction.PLAYER_QUIT
                && (target.canonicalKey().equals(actor) || target.canonicalKey().equals(cause));
    }

    public EvidenceBundle createSignedEvidenceBundle(
            PlayerIdentity target,
            boolean targetIsPrivileged,
            IncidentCategory category,
            Severity severity,
            String summary,
            String world,
            Integer cx,
            Integer cy,
            Integer cz,
            int radius,
            int lookbackDays
    ) {
        long nowSec = Instant.now().getEpochSecond();
        long sinceSec = Math.max(0L, nowSec - (long) Math.max(1, lookbackDays) * 86_400L);
        List<EvidenceArtifact> artifacts = new ArrayList<>();

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("serverName", config.serverName());
        meta.put("serverKeyId", serverKeyId());
        meta.put("target", target.username());
        meta.put("targetIsPrivileged", targetIsPrivileged);
        meta.put("category", category.name());
        meta.put("summary", summary);
        if (world != null && cx != null && cy != null && cz != null) {
            meta.put("location", Map.of("world", world, "x", cx, "y", cy, "z", cz, "radius", radius));
        }
        artifacts.add(EvidenceBundleCrypto.createArtifact(
                "report-metadata", "application/json", List.of("rawIp", "privateChat"),
                SentinelGson.compact().toJson(meta)
        ));

        EvidenceTier tier = EvidenceTier.E0_ASSERTION;
        ForensicEngine engine = this.forensicEngine;
        if (engine != null) {
            try {
                ForensicQuery q = new ForensicQuery(
                        world, cx, cy, cz, (world != null && cx != null && cz != null) ? radius : null,
                        target.canonicalKey(),
                        null, sinceSec, nowSec, 100, true
                );
                // Name matches and nearby bystanders alone are not evidence against this target.
                List<ForensicRecord> records = engine.query(q).stream()
                        .filter(row -> targetTelemetry(target, row.actorId(), row.causeId(), row.action())).toList();
                if (!records.isEmpty()) {
                    artifacts.add(EvidenceBundleCrypto.createArtifact(
                            "forensic-records", "application/json", List.of("rawIp", "privateChat"),
                            SentinelGson.compact().toJson(records)
                    ));
                    tier = EvidenceTier.E1_TELEMETRY;
                }
            } catch (IOException e) {
                plugin.getLogger().warning("Could not query forensics for evidence bundle: " + e.getMessage());
            }
        }

        String bundleId = "bnd_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        EvidenceBundle unsigned = new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION,
                bundleId,
                serverKeyId(),
                localStore.getPrevServerBundleSha256(),
                nowSec,
                target,
                category,
                severity,
                tier,
                sinceSec,
                nowSec,
                targetIsPrivileged,
                summary,
                artifacts,
                null,
                null
        );
        EvidenceBundle signed = EvidenceBundleCrypto.signBundle(serverIdentity.privateKey(), unsigned);
        String bundleSha = EvidenceBundleCrypto.computeBundleSha256(signed);
        localStore.updatePrevServerBundleSha256(bundleSha);
        return signed;
    }

    public ReportSubmissionResult submitReport(
            PlayerIdentity reporter,
            PlayerIdentity target,
            boolean targetIsPrivileged,
            IncidentCategory category,
            String reason,
            String world,
            Integer cx,
            Integer cy,
            Integer cz
    ) {
        IncidentCategory effectiveCat = category != null ? category : IncidentCategory.OTHER;
        Severity severity = effectiveCat.defaultSeverity();
        String safeReason = (reason == null || reason.isBlank()) ? effectiveCat.labelEn() : reason.trim();

        EvidenceBundle signedBundle = createSignedEvidenceBundle(
                target, targetIsPrivileged, effectiveCat, severity, safeReason,
                world, cx, cy, cz,
                config.forensics().playerInspectRadius(),
                Math.min(30, config.forensics().playerInspectMaxDays())
        );
        String bundleSha = EvidenceBundleCrypto.computeBundleSha256(signedBundle);
        String reportId = "rep_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        long now = Instant.now().getEpochSecond();

        ReportStatus initialStatus = targetIsPrivileged ? ReportStatus.ESCALATED_STEWARD : ReportStatus.OPEN;
        FederationReport report = new FederationReport(
                reportId,
                serverKeyId(),
                config.operatorClusterId(),
                reporter,
                target,
                targetIsPrivileged,
                effectiveCat,
                severity,
                signedBundle.evidenceTier(),
                safeReason,
                signedBundle.bundleId(),
                bundleSha,
                initialStatus,
                now,
                now,
                1
        );

        String appealToken = generateAppealToken();
        String deliveryStatus = "LOCAL_ONLY";
        SubmissionReceipt receipt = null;

        FederationClient client = this.federationClient;
        if (signedBundle.evidenceTier() != EvidenceTier.E0_ASSERTION && client != null
                && config.federation().effectiveConsentTier().allowsEvidenceUpload() && target.isFederatable()) {
            receipt = client.submitReport(report, signedBundle);
            deliveryStatus = receipt.status().name();
            if (receipt.appealToken() != null && !receipt.appealToken().isBlank()) {
                appealToken = receipt.appealToken();
            }
            if (receipt.referenceId() != null && !receipt.referenceId().isBlank() && !receipt.referenceId().equals(reportId)) {
                report = new FederationReport(
                        receipt.referenceId(), report.serverKeyId(), report.operatorClusterId(),
                        report.reporter(), report.target(), report.targetIsPrivileged(),
                        report.category(), report.severity(), report.evidenceTier(),
                        report.reason(), report.bundleId(), report.bundleSha256(),
                        report.status(), report.createdAtEpochSec(), report.updatedAtEpochSec(),
                        report.corroboratingClusters()
                );
            }
        }

        localStore.saveReport(report, appealToken, deliveryStatus);

        // Broadcast silent staff notice (if target is privileged, note Steward escalation in console!)
        Component staffAlert = messages.warn(
                "收到新举报 <aqua><id></aqua>: <white><reporter></white> 举报 <red><target></red> (<yellow><cat></yellow>) - <gray><reason></gray> [<status>]",
                "New report <aqua><id></aqua>: <white><reporter></white> reported <red><target></red> (<yellow><cat></yellow>) - <gray><reason></gray> [<status>]",
                Messages.unparsed("id", report.reportId()),
                Messages.unparsed("reporter", reporter.username()),
                Messages.unparsed("target", target.username()),
                Messages.unparsed("cat", messages.isChinese() ? effectiveCat.labelZh() : effectiveCat.labelEn()),
                Messages.unparsed("reason", safeReason),
                Messages.unparsed("status", deliveryStatus)
        );
        scheduler.broadcastStaffComponent(staffAlert);

        return new ReportSubmissionResult(report, bundleSha, appealToken, deliveryStatus, receipt);
    }

    // ---- Appeals ----

    public Optional<AppealCase> submitAppeal(String reportId, String appealToken, PlayerIdentity appellant, String statement) {
        if (reportId == null || reportId.isBlank() || appealToken == null || appealToken.isBlank() || appellant == null) {
            return Optional.empty();
        }
        String cleanReportId = reportId.trim();
        String cleanToken = appealToken.trim();
        FederationClient client = this.federationClient;
        boolean hubEnabled = client != null && config.federation().effectiveConsentTier().allowsEvidenceUpload()
                && localStore.findReport(cleanReportId).map(e -> e.report().evidenceTier() != EvidenceTier.E0_ASSERTION).orElse(true);

        return submitAppealWithDependencies(
                cleanReportId,
                cleanToken,
                appellant,
                statement,
                hubEnabled,
                () -> client.submitAppeal(cleanReportId, cleanToken, appellant, statement),
                () -> client.checkHealth().isPresent(),
                localStore,
                serverKeyId(),
                config.operatorClusterId()
        );
    }

    static Optional<AppealCase> submitAppealWithDependencies(
            String reportId,
            String appealToken,
            PlayerIdentity appellant,
            String statement,
            boolean hubUploadEnabled,
            Supplier<Optional<AppealCase>> hubSubmitCall,
            BooleanSupplier hubReachableCheck,
            LocalGovernanceStore store,
            String serverKeyId,
            String clusterId
    ) {
        if (reportId == null || reportId.isBlank() || appealToken == null || appealToken.isBlank() || appellant == null) {
            return Optional.empty();
        }
        String cleanReportId = reportId.trim();
        String cleanToken = appealToken.trim();
        long now = Instant.now().getEpochSecond();

        if (hubUploadEnabled) {
            Optional<AppealCase> hubAppeal = hubSubmitCall.get();
            if (hubAppeal.isPresent()) {
                store.saveAppeal(hubAppeal.get());
                store.updateLocalReportStatus(cleanReportId, ReportStatus.APPEALED, serverKeyId, clusterId);
                return hubAppeal;
            }
            // Hub returned empty: ONLY fall back locally when Hub is unreachable/5xx.
            // If Hub health check succeeds, Hub explicitly rejected the appeal (4xx) — never forge a local fallback!
            if (hubReachableCheck.getAsBoolean()) {
                return Optional.empty();
            }
        }

        // Standalone OR Hub unreachable/5xx fallback: strictly require an existing local report
        // with a non-blank appeal token verified in constant time!
        Optional<LocalGovernanceStore.LocalReportEntry> localRep = store.findReport(cleanReportId);
        if (localRep.isEmpty()) {
            return Optional.empty();
        }
        String expectedToken = localRep.get().appealToken();
        if (expectedToken == null || expectedToken.isBlank()
                || !CryptoUtils.constantTimeEquals(expectedToken.trim(), cleanToken)) {
            return Optional.empty();
        }

        String appealId = "app_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        AppealCase localAppeal = new AppealCase(
                appealId, cleanReportId, cleanToken, appellant,
                statement == null ? "" : statement.trim(),
                "PENDING", "", "", now, 0L
        );
        store.saveAppeal(localAppeal);
        store.updateLocalReportStatus(cleanReportId, ReportStatus.APPEALED, serverKeyId, clusterId);
        return Optional.of(localAppeal);
    }

    // ---- Risk Evaluation & Punishments ----

    static MergedRisk mergeRiskProfiles(RiskProfile localProfile, RiskProfile hubProfile) {
        if (hubProfile == null) {
            return new MergedRisk(localProfile, "LOCAL");
        }
        int hubLevel = hubProfile.wantedLevel().level();
        int localLevel = localProfile.wantedLevel().level();
        if (hubLevel > localLevel
                || (hubLevel == localLevel && hubProfile.dynamicRisk() >= localProfile.dynamicRisk())) {
            return new MergedRisk(hubProfile, "FEDERATED");
        }
        return new MergedRisk(localProfile, "HYBRID(LOCAL+HUB)");
    }

    private static boolean validProfile(PlayerIdentity id, RiskProfile profile) {
        return profile.identity() != null && id.canonicalKey().equals(profile.identity().canonicalKey())
                && profile.wantedLevel() != null && Double.isFinite(profile.dynamicRisk());
    }

    static EnforcementAction supportedAction(RiskProfile profile, EnforcementAction configured) {
        if (profile.evasionRisk() > 0 && profile.activeStrikeCount() <= 0
                && profile.localRisk() <= 0 && profile.federatedRisk() <= 0
                && (configured == EnforcementAction.DENY_JOIN || configured == EnforcementAction.TEMP_BAN
                || configured == EnforcementAction.SOFT_QUARANTINE)) return EnforcementAction.STAFF_ALERT;
        return configured;
    }

    public EvaluatedRiskResult evaluatePlayerRisk(PlayerIdentity identity) {
        long now = Instant.now().getEpochSecond();
        List<AdjudicatedIncident> localIncidents = localStore.getLocalIncidents(identity);
        List<CleanPlaytimeRecord> playtime = localStore.getCleanPlaytime(identity);
        RiskProfile localProfile = riskScoringEngine.evaluate(identity, localIncidents, playtime, 0.0, now);

        RiskProfile externalProfile = null;
        String externalSource = "FEDERATED";

        // 1. O(1) zero-egress RAM lookup from verified official signed intel feed (never blocks login!)
        OfficialIntelClient intel = this.officialIntelClient;
        if (intel != null && identity.isFederatable() && config.effectiveOfficialIntelEnabled()) {
            externalProfile = intel.lookupRiskProfile(identity).filter(profile -> validProfile(identity, profile)).orElse(null);
            if (externalProfile != null) {
                externalSource = "OFFICIAL_INTEL(SIGNED)";
            }
        }

        // 2. Live Federation Hub lookup ONLY when explicitly joined & ConsentTier >= TIER_1_READ_ONLY
        FederationClient client = this.federationClient;
        if (client != null && identity.isFederatable() && config.federation().effectiveConsentTier().allowsRead()) {
            RiskProfile hubProfile = client.lookupPlayerRisk(identity).filter(profile -> validProfile(identity, profile)).orElse(null);
            if (hubProfile != null) {
                if (externalProfile == null
                        || hubProfile.wantedLevel().level() > externalProfile.wantedLevel().level()
                        || (hubProfile.wantedLevel().level() == externalProfile.wantedLevel().level()
                        && hubProfile.dynamicRisk() >= externalProfile.dynamicRisk())) {
                    externalProfile = hubProfile;
                    externalSource = "FEDERATED";
                }
            }
        }

        MergedRisk merged = mergeRiskProfiles(localProfile, externalProfile);
        String sourceTag = "FEDERATED".equals(merged.sourceTag()) ? externalSource
                : ("HYBRID(LOCAL+HUB)".equals(merged.sourceTag()) && "OFFICIAL_INTEL(SIGNED)".equals(externalSource)
                        ? "HYBRID(LOCAL+OFFICIAL_INTEL)"
                        : merged.sourceTag());
        RiskProfile effective = merged.profile();
        boolean quarantined = localStore.activeFor(identity).isPresent();
        EnforcementAction action = supportedAction(effective, config.actionFor(effective.wantedLevel()));
        List<PunishmentSyncEvent> foreignPunishments = localStore.findActiveForeignPunishments(
                identity.canonicalKey(), serverKeyId()
        );
        return new EvaluatedRiskResult(effective, sourceTag, action, quarantined, foreignPunishments);
    }

    /**
     * Resolves the {@code bundleSha256} to link to a local/federated punishment event.
     *
     * <p>NEVER blindly attaches the server-wide hash-chain head ({@link LocalGovernanceStore#getPrevServerBundleSha256()}),
     * which may belong to an unrelated player's report or anomaly alert. Attaches the most recent local
     * report's {@code bundleSha256} ONLY if that report's target matches {@code target.canonicalKey()}
     * and the report is not already rejected/overturned; otherwise returns {@code ""}.
     */
    static String resolveLinkedBundleSha256(LocalGovernanceStore store, PlayerIdentity target) {
        if (store == null || target == null) {
            return "";
        }
        List<LocalGovernanceStore.LocalReportEntry> recent = store.listReports(1);
        if (recent.isEmpty()) {
            return "";
        }
        FederationReport latest = recent.get(0).report();
        if (latest == null || latest.target() == null || latest.evidenceTier() == null
                || latest.evidenceTier() == EvidenceTier.E0_ASSERTION) {
            return "";
        }
        if (latest.status() == ReportStatus.REJECTED || latest.status() == ReportStatus.OVERTURNED) {
            return "";
        }
        if (!target.canonicalKey().equals(latest.target().canonicalKey())) {
            return "";
        }
        String sha = latest.bundleSha256();
        return (sha == null || sha.isBlank()) ? "" : sha.trim();
    }

    public PunishmentSyncEvent publishLocalAndFederatedPunishment(
            PlayerIdentity target,
            EnforcementAction action,
            String reason,
            Long expiresAtEpochSec
    ) {
        long now = Instant.now().getEpochSecond();
        if ((action == EnforcementAction.TEMP_BAN || action == EnforcementAction.SOFT_QUARANTINE)
                && (expiresAtEpochSec == null || expiresAtEpochSec <= now)) {
            throw new IllegalArgumentException("Temporary action requires a future expiry");
        }
        String eventId = "pun_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String safeReason = reason == null ? "" : reason.trim();
        String linkedBundleSha = resolveLinkedBundleSha256(localStore, target);

        Map<String, Object> signable = new LinkedHashMap<>();
        signable.put("eventId", eventId);
        signable.put("serverKeyId", serverKeyId());
        signable.put("operatorClusterId", config.operatorClusterId());
        signable.put("target", target);
        signable.put("action", action.name());
        signable.put("reason", safeReason);
        signable.put("bundleSha256", linkedBundleSha);
        signable.put("issuedAtEpochSec", now);
        signable.put("expiresAtEpochSec", expiresAtEpochSec);

        String sig = Ed25519KeyManager.sign(
                serverIdentity.privateKey(),
                PUNISHMENT_DOMAIN,
                CanonicalJson.canonicalizeUtf8(signable)
        );
        PunishmentSyncEvent event = new PunishmentSyncEvent(
                eventId, serverKeyId(), config.operatorClusterId(),
                target, action, safeReason, linkedBundleSha,
                now, expiresAtEpochSec, false, null, sig
        );
        localStore.savePunishment(event);

        // Track locally for BanEvasionCorrelator if denying/banning
        if (action == EnforcementAction.DENY_JOIN || action == EnforcementAction.TEMP_BAN) {
            Optional<LocalGovernanceStore.KeyedIpObservation> lastObs = localStore.latestObservationFor(target.canonicalKey());
            localStore.recordBannedAccount(new LocalGovernanceStore.BannedAccountSnapshot(
                    target,
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::ipTokenHex).orElse(""),
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::normalizedPrefix).orElse(""),
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::asn).orElse(0),
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::clientBrand).orElse(""),
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::protocolVersion).orElse(0),
                    lastObs.map(LocalGovernanceStore.KeyedIpObservation::locale).orElse(""),
                    WantedLevel.L3_WATCHLIST,
                    now,
                    safeReason
            ));
        }

        FederationClient client = this.federationClient;
        if (client != null && config.federation().effectiveConsentTier().allowsEvidenceUpload() && target.isFederatable()) {
            client.publishPunishment(event);
        }
        return event;
    }

    public boolean revokePunishment(String eventId, String reason) {
        Optional<PunishmentSyncEvent> localRevoked = localStore.markPunishmentRevoked(eventId, reason);
        boolean hubSent = false;
        FederationClient client = this.federationClient;
        if (localRevoked.isPresent() && localRevoked.get().target().isFederatable() && client != null
                && config.federation().effectiveConsentTier().allowsEvidenceUpload()) {
            hubSent = client.revokePunishment(eventId, localRevoked.get().revokedReason());
        }
        return localRevoked.isPresent() || hubSent;
    }

    // ---- Ban Evasion & Pseudonymized Join Handling ----

    public void handlePlayerJoinPostLogin(Player player, InetAddress address) {
        UUID uuid = player.getUniqueId();
        long now = Instant.now().getEpochSecond();
        joinEpochSecMap.put(uuid, now);

        PlayerIdentity id = resolveIdentity(uuid, player.getName());
        String clientBrand = player.getClientBrandName() != null ? player.getClientBrandName() : "";
        int protocol = player.getProtocolVersion();
        String locale = player.locale().toString();
        boolean firstSeen = !localStore.hasSeenPlayerBefore(id.canonicalKey());

        long nowMs = System.currentTimeMillis();
        IpRiskVerdict ipVerdict = pollFreshEntry(recentPreLoginIp, uuid, nowMs);
        if (ipVerdict == null && ipIntelService != null && address != null) {
            ipVerdict = ipIntelService.lookup(address);
        }
        RiskProfile preRisk = pollFreshEntry(recentPreLoginRisk, uuid, nowMs);

        final IpRiskVerdict finalIp = ipVerdict;
        final RiskProfile finalRisk = preRisk != null && preRisk.identity() != null
                && id.canonicalKey().equals(preRisk.identity().canonicalKey()) ? preRisk : null;
        // Apply before any async telemetry. A delayed join task must never undo a staff release.
        if (finalRisk != null) {
            boolean soft = supportedAction(finalRisk, config.actionFor(finalRisk.wantedLevel())) == EnforcementAction.SOFT_QUARANTINE;
            localStore.reconcilePolicy(id, soft ? finalRisk.wantedLevel().name() : null, now);
        }

        // One-time transparent first-run notice to the first joining owner/admin when official intel is active
        if (config.effectiveOfficialIntelEnabled()
                && (player.hasPermission("yunqisentinel.owner") || player.hasPermission("yunqisentinel.admin") || player.isOp())
                && localStore.markOfficialIntelAdminNoticeShownIfFirst()) {
            Component notice = messages.formatOfficialIntelFirstNotice(config.officialIntel().hubUrl());
            scheduler.runEntity(player, () -> {
                if (player.isOnline()) {
                    player.sendMessage(notice);
                }
            });
        }

        scheduler.runAsync(() -> {
            if (shuttingDown.get()) return;
            // 1. Pseudonymize IP locally (NEVER write raw IP to disk!)
            IpPseudonymizer.PseudonymResult pseudo = address != null ? ipPseudonymizer.pseudonymizeWithEpoch(address) : null;
            int asn = finalIp != null ? finalIp.asn() : 0;

            if (pseudo != null) {
                localStore.recordKeyedIpObservation(new LocalGovernanceStore.KeyedIpObservation(
                        id.canonicalKey(), id.username(), pseudo.ipTokenHex(), pseudo.normalizedPrefix(),
                        asn, pseudo.epochId(), clientBrand, protocol, locale, now
                ));

                // 2. Run local CGNAT/accelerator-safe BanEvasionCorrelator against recently banned accounts
                int distinctOnIp = localStore.countDistinctPlayersOnIpToken30d(pseudo.ipTokenHex());
                for (LocalGovernanceStore.BannedAccountSnapshot banned : localStore.recentBannedAccounts()) {
                    if (banned.identity().uuid().equalsIgnoreCase(id.uuid())) {
                        continue;
                    }
                    boolean sameToken = !banned.ipTokenHex().isEmpty() && banned.ipTokenHex().equals(pseudo.ipTokenHex());
                    boolean sameSubnetAsn = !banned.normalizedPrefix().isEmpty()
                            && banned.normalizedPrefix().equals(pseudo.normalizedPrefix())
                            && asn > 0 && asn == banned.asn();
                    if (!sameToken && !sameSubnetAsn) {
                        continue;
                    }
                    EvasionCandidate cand = new EvasionCandidate(
                            id, banned.identity(), false,
                            sameToken, sameSubnetAsn, distinctOnIp, finalIp,
                            Math.max(0L, now - banned.bannedAtEpochSec()),
                            !clientBrand.isEmpty() && clientBrand.equalsIgnoreCase(banned.clientBrand()),
                            protocol > 0 && protocol == banned.protocolVersion(),
                            !locale.isEmpty() && locale.equalsIgnoreCase(banned.locale()),
                            0.0, firstSeen, false, false, banned.wantedLevel()
                    );
                    EvasionVerdict ev = evasionCorrelator.evaluate(cand);
                    if (ev.disposition() == EvasionDisposition.SILENT_STAFF_ALERT
                            || ev.disposition() == EvasionDisposition.HUMAN_REVIEW_QUEUE
                            || ev.disposition() == EvasionDisposition.SOFT_QUARANTINE_AND_REVIEW) {
                        scheduler.broadcastStaffComponent(messages.warn(
                                "疑似换号规避预警: <white><newp></white> 与已封禁账号 <red><oldp></red> 关联评分 <gold><score></gold> (<disp>) [禁止自动封IP，请人工核查]",
                                "Possible ban evasion alert: <white><newp></white> correlated with banned <red><oldp></red> score=<gold><score></gold> (<disp>) [human review required]",
                                Messages.unparsed("newp", id.username()),
                                Messages.unparsed("oldp", banned.identity().username()),
                                Messages.unparsed("score", String.format(Locale.ROOT, "%.1f", ev.score())),
                                Messages.unparsed("disp", ev.disposition() == EvasionDisposition.SOFT_QUARANTINE_AND_REVIEW
                                        ? EvasionDisposition.HUMAN_REVIEW_QUEUE.name() : ev.disposition().name())
                        ));
                        // IP, subnet, locale and client defaults cannot prove account ownership.
                        break;
                    }
                }

                // 3. Explicit Tier-3 Evasion Telemetry ONLY when explicitly enabled
                FederationClient client = this.federationClient;
                if (client != null && config.federation().effectiveConsentTier().allowsEvasionTelemetry() && id.isFederatable()) {
                    IpCategory primaryCat = (finalIp != null && !finalIp.categories().isEmpty())
                            ? finalIp.categories().iterator().next() : IpCategory.UNKNOWN;
                    boolean shared = finalIp != null && finalIp.sharedNetwork();
                    EvasionTelemetryEvent telemetry = EvasionTelemetryEvent.fromPseudonymizer(
                            serverKeyId(), id, address, ipPseudonymizer, asn, primaryCat, shared
                    );
                    client.sendEvasionTelemetry(telemetry);
                }
            }

            // 4. Tor/VPN silent warning (exempt trusted players if configured)
            if (finalIp != null && config.ipdb().warnTorVpn()) {
                boolean isTorOrVpn = finalIp.categories().contains(IpCategory.TOR_EXIT)
                        || finalIp.categories().contains(IpCategory.VPN)
                        || finalIp.categories().contains(IpCategory.PROXY);
                boolean exempt = config.ipdb().exemptTrustedPlayers() && localStore.hasTrustedHistory(id);
                if (isTorOrVpn && !exempt) {
                    scheduler.broadcastStaffComponent(messages.warn(
                            "代理/VPN提示: <white><player></white> 通过 <yellow><cats></yellow> (AS<asn> <org>) 加入。",
                            "Proxy/VPN advisory: <white><player></white> joined via <yellow><cats></yellow> (AS<asn> <org>).",
                            Messages.unparsed("player", id.username()),
                            Messages.unparsed("cats", finalIp.categories()),
                            Messages.unparsed("asn", finalIp.asn()),
                            Messages.unparsed("org", finalIp.asnOrg())
                    ));
                }
            }

            // 5. Risk policy enforcement for L1/L2/L3 upon join
            if (finalRisk != null && finalRisk.wantedLevel().level() >= 1) {
                EnforcementAction act = supportedAction(finalRisk, config.actionFor(finalRisk.wantedLevel()));
                if (act == EnforcementAction.STAFF_ALERT || act == EnforcementAction.ELEVATED_MONITOR || act == EnforcementAction.SOFT_QUARANTINE) {
                    scheduler.broadcastStaffComponent(messages.warn(
                            "联防风险提示: <white><player></white> 当前等级 <gold><wl></gold> (Risk=<risk>), 执行策略: <yellow><act></yellow>",
                            "Risk advisory: <white><player></white> level=<gold><wl></gold> (Risk=<risk>), policy=<yellow><act></yellow>",
                            Messages.unparsed("player", id.username()),
                            Messages.unparsed("wl", finalRisk.wantedLevel().name()),
                            Messages.unparsed("risk", String.format(Locale.ROOT, "%.1f", finalRisk.dynamicRisk())),
                            Messages.unparsed("act", messages.isChinese() ? act.labelZh() : act.labelEn())
                    ));
                }

            }

            // 6. Transparent advisory for foreign servers' synced punishments (NEVER auto-kicked!)
            List<PunishmentSyncEvent> foreignPuns = localStore.findActiveForeignPunishments(id.canonicalKey(), serverKeyId());
            if (!foreignPuns.isEmpty()) {
                String summary = foreignPuns.stream()
                        .limit(3)
                        .map(ev -> ev.serverKeyId() + ":" + ev.action().name()
                                + (ev.reason() != null && !ev.reason().isBlank() ? "(" + ev.reason() + ")" : ""))
                        .collect(Collectors.joining("; "));
                scheduler.broadcastStaffComponent(messages.warn(
                        "他服联防处罚提示 (仅提醒，尊重本服自治未自动踢出): <white><player></white> 在他服存在 <count> 条有效处罚 [<summary>] — 使用 /ys risk <player> 查看详情。",
                        "Foreign punishment advisory (local autonomy preserved, not auto-kicked): <white><player></white> has <count> active punishment(s) on other server(s) [<summary>] — run /ys risk <player>.",
                        Messages.unparsed("player", id.username()),
                        Messages.unparsed("count", foreignPuns.size()),
                        Messages.unparsed("summary", summary)
                ));
            }
        });
    }

    public void handlePlayerQuit(Player player) {
        UUID uuid = player.getUniqueId();
        PlayerIdentity id = resolveIdentity(uuid, player.getName());
        Long joinedAt = joinEpochSecMap.remove(uuid);
        recentPreLoginRisk.remove(uuid);
        recentPreLoginIp.remove(uuid);
        reportCooldowns.clear(uuid);
        AnomalyShieldService shield = this.anomalyShield;
        if (shield != null) {
            shield.clearWindow(id.canonicalKey());
        }
        if (joinedAt != null) {
            double hours = Math.max(0.0, (Instant.now().getEpochSecond() - joinedAt) / 3600.0);
            if (hours >= 0.05) {
                scheduler.runAsync(() -> localStore.recordCleanPlaytime(id, serverKeyId(), hours));
            }
        }
    }

    public void cachePreLoginVerdicts(UUID uuid, RiskProfile risk, IpRiskVerdict ip) {
        long nowMs = System.currentTimeMillis();
        if (recentPreLoginRisk.size() >= 256 || recentPreLoginIp.size() >= 256) {
            evictStalePreLoginCaches();
        }
        if (risk != null) {
            putBoundedEntry(recentPreLoginRisk, uuid, risk, nowMs);
        }
        if (ip != null) {
            putBoundedEntry(recentPreLoginIp, uuid, ip, nowMs);
        }
    }

    private void evictStalePreLoginCaches() {
        long cutoff = System.currentTimeMillis() - PRE_LOGIN_CACHE_TTL_MS;
        recentPreLoginRisk.entrySet().removeIf(e -> e.getValue().storedAtMillis() < cutoff);
        recentPreLoginIp.entrySet().removeIf(e -> e.getValue().storedAtMillis() < cutoff);
    }

    private static <T> T pollFreshEntry(ConcurrentHashMap<UUID, TimedEntry<T>> map, UUID key, long nowMs) {
        TimedEntry<T> entry = map.remove(key);
        if (entry == null || (nowMs - entry.storedAtMillis()) > PRE_LOGIN_CACHE_TTL_MS) {
            return null;
        }
        return entry.value();
    }

    private static <T> void putBoundedEntry(ConcurrentHashMap<UUID, TimedEntry<T>> map, UUID key, T value, long nowMs) {
        if (map.size() >= PRE_LOGIN_CACHE_MAX_SIZE) {
            long cutoff = nowMs - PRE_LOGIN_CACHE_TTL_MS;
            map.entrySet().removeIf(e -> e.getValue().storedAtMillis() < cutoff);
            if (map.size() >= PRE_LOGIN_CACHE_MAX_SIZE) {
                int toDrop = map.size() - PRE_LOGIN_CACHE_MAX_SIZE + 1;
                List<Map.Entry<UUID, TimedEntry<T>>> oldest = new ArrayList<>(map.entrySet());
                oldest.sort(Comparator.comparingLong(e -> e.getValue().storedAtMillis()));
                for (int i = 0; i < Math.min(toDrop, oldest.size()); i++) {
                    map.remove(oldest.get(i).getKey(), oldest.get(i).getValue());
                }
            }
        }
        map.put(key, new TimedEntry<>(value, nowMs));
    }

    // ---- Anomaly Callbacks ----

    private void handleBrakeQuarantine(PlayerIdentity actor, boolean privileged, String reason, long durationSec) {
        localStore.applyEmergencyBrake(actor, privileged, reason, durationSec);
    }

    private void handleAnomalyOutcome(AnomalyShieldService.AnomalyOutcome outcome) {
        if (!outcome.alertEmitted() || outcome.alert() == null) {
            return;
        }
        Component staffMsg = messages.formatAnomalyAlert(outcome.alert(), outcome.bundleSha256());
        scheduler.broadcastStaffComponent(staffMsg);

        // Allow AnomalyAlert notifications to reach the private Hub even on offline-mode servers
        // (OFFLINE_LOCAL stays isolated from global Mojang risk scores on the Hub).
        // Already running off-tick on AnomalyShieldService's asyncExecutor or /ys simulate async worker.
        SentinelConfig cfg = this.config;
        FederationClient client = this.federationClient;
        if (outcome.alert().actor() != null && outcome.alert().actor().username().startsWith("[SIM]")) return;
        if (cfg.anomalyMonitor().autoReportToHub()
                && client != null
                && cfg.federation().effectiveConsentTier().allowsEvidenceUpload()
                && outcome.alert().actor() != null) {
            client.submitAnomalyAlert(outcome.alert(), outcome.signedBundle());
        }
    }

    // ---- Passphrase Helper ----

    private static char[] loadOrCreateKeyPassphrase(Path passFile) {
        try {
            if (Files.isRegularFile(passFile)) {
                String existing = Files.readString(passFile, StandardCharsets.UTF_8).trim();
                if (!existing.isEmpty()) {
                    return existing.toCharArray();
                }
            }
            String generated = "ys-local-" + CryptoUtils.randomNonceBase64Url(32);
            Path parent = passFile.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(passFile, generated + "\n", StandardCharsets.UTF_8);
            try {
                Files.setPosixFilePermissions(passFile, Set.of(
                        PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE
                ));
            } catch (UnsupportedOperationException | IOException ignored) {
            }
            return generated.toCharArray();
        } catch (IOException e) {
            return ("ys-fallback-" + passFile.toAbsolutePath()).toCharArray();
        }
    }

    public static String generateAppealToken() {
        StringBuilder sb = new StringBuilder(14);
        for (int i = 0; i < 12; i++) {
            if (i > 0 && i % 4 == 0) {
                sb.append('-');
            }
            sb.append(APPEAL_TOKEN_CHARS[SECURE_RANDOM.nextInt(APPEAL_TOKEN_CHARS.length)]);
        }
        return sb.toString();
    }

    // ---- Accessors ----

    public YunqiSentinelPlugin plugin() { return plugin; }
    public Path dataDir() { return dataDir; }
    public SentinelConfig config() { return config; }
    public Messages messages() { return messages; }
    public FoliaScheduler scheduler() { return scheduler; }
    public Ed25519KeyManager.LoadedKeyPair serverIdentity() { return serverIdentity; }
    public String serverKeyId() { return serverIdentity != null ? serverIdentity.keyId() : "initializing"; }
    public ForensicEngine forensicEngine() { return forensicEngine; }
    public IpIntelService ipIntelService() { return ipIntelService; }
    public OfficialIntelClient officialIntelClient() { return officialIntelClient; }
    public FederationClient federationClient() { return federationClient; }
    public LocalGovernanceStore localStore() { return localStore; }
    public AnomalyShieldService anomalyShield() { return anomalyShield; }
    public UpdateChecker updateChecker() { return updateChecker; }
    public SentinelGuiManager guiManager() { return guiManager; }
    public IpIntelService.RefreshReport lastIpRefresh() { return lastIpRefresh.get(); }
    public SthVerificationResult lastSthCheck() { return lastSthCheck.get(); }
    public UpdateChecker.UpdateCheckResult lastUpdateCheck() { return lastUpdateCheck.get(); }
}