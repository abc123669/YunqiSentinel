package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.client.EgressTransparencyLogger;
import cn.yunqimc.sentinel.client.FederationClient;
import cn.yunqimc.sentinel.client.FederationClientConfig;
import cn.yunqimc.sentinel.client.HubHealth;
import cn.yunqimc.sentinel.client.OfficialIntelClient;
import cn.yunqimc.sentinel.client.OfficialIntelConfig;
import cn.yunqimc.sentinel.client.RegistrationResult;
import cn.yunqimc.sentinel.client.SthPinStore;
import cn.yunqimc.sentinel.client.SthVerificationResult;
import cn.yunqimc.sentinel.client.UpdateChecker;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpAddressUtil;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import cn.yunqimc.sentinel.ipdb.OpenFeedCatalog;
import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

/**
 * YunqiSentinel Velocity 3.4+ Edge Protection Plugin.
 *
 * <p>Provides:
 * <ul>
 *   <li>Sub-2 µs lock-free offline IPv4/IPv6 network intelligence at {@link PreLoginEvent}
 *       (hard Spamhaus DROP edge blocking, Tor/VPN/Datacenter staff alerts, CN Game Accelerator &amp; CGNAT respect).</li>
 *   <li>Online-mode federated Wanted Level enforcement at {@link LoginEvent} when {@code ConsentTier >= TIER_1}
 *       with transparent Adventure MiniMessage kick screens and appeal instructions.</li>
 *   <li>Zero-trust Ed25519 identity management, RFC 9162 STH verification, egress transparency logging,
 *       and non-blocking release update checking.</li>
 * </ul>
 */
@Plugin(
        id = "yunqisentinel",
        name = "YunqiSentinel",
        version = "1.1.0",
        description = "YunqiSentinel Edge Protection for Velocity",
        authors = {"YunqiSentinel Contributors"}
)
public final class YunqiSentinelVelocityPlugin {

    public static final String PLUGIN_VERSION = "1.1.0";
    private static final String KEY_FILE_NAME = "velocity-identity.key.json";
    private static final String PASSPHRASE_FILE_NAME = ".velocity-key-passphrase";
    private static final String INTEL_NOTICE_MARKER_FILE = ".official-intel-notice-shown";
    private static final String KEY_ID_PREFIX = "vel";
    private static final Duration IP_REFRESH_INITIAL_DELAY = Duration.ofSeconds(15);
    private static final Duration IP_REFRESH_PERIOD = Duration.ofHours(6);
    private static final Duration INTEL_REFRESH_INITIAL_DELAY = Duration.ofSeconds(5);
    private static final Duration INTEL_REFRESH_PERIOD = Duration.ofSeconds(30);
    private static final Duration STH_VERIFY_INITIAL_DELAY = Duration.ofSeconds(20);
    private static final Duration STH_VERIFY_PERIOD = Duration.ofMinutes(15);

    private final ProxyServer proxyServer;
    private final Logger logger;
    private final Path dataDir;

    private final Object lifecycleLock = new Object();
    private final AtomicReference<VelocityConfig> configRef = new AtomicReference<>(VelocityConfig.defaults());
    private final AtomicReference<Ed25519KeyManager.LoadedKeyPair> keyPairRef = new AtomicReference<>();
    private final AtomicReference<IpIntelService> ipIntelRef = new AtomicReference<>();
    private final AtomicReference<OfficialIntelClient> officialIntelRef = new AtomicReference<>();
    private final AtomicReference<FederationClient> federationClientRef = new AtomicReference<>();
    private final AtomicReference<UpdateChecker> updateCheckerRef = new AtomicReference<>();
    private final AtomicReference<UpdateChecker.UpdateCheckResult> latestUpdateRef = new AtomicReference<>();
    private final AtomicReference<SthVerificationResult> latestSthRef = new AtomicReference<>();
    private final AtomicReference<IpIntelService.RefreshReport> lastIpRefreshRef = new AtomicReference<>();

    private final ExecutorService asyncExecutor;
    private volatile ScheduledTask ipRefreshTask;
    private volatile ScheduledTask intelRefreshTask;
    private volatile ScheduledTask sthVerifyTask;

    @Inject
    public YunqiSentinelVelocityPlugin(
            ProxyServer proxyServer,
            Logger logger,
            @DataDirectory Path dataDir
    ) {
        this.proxyServer = Objects.requireNonNull(proxyServer, "proxyServer");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        this.asyncExecutor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("ys-velocity-async-", 0).factory()
        );
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        synchronized (lifecycleLock) {
            try {
                Files.createDirectories(dataDir);
                VelocityConfig loaded = VelocityConfig.loadOrCreate(dataDir);
                configRef.set(loaded);

                Ed25519KeyManager.LoadedKeyPair identity = loadOrGenerateKeyPair();
                keyPairRef.set(identity);
                if (identity.newlyGenerated()) {
                    logger.info("Generated new Ed25519 edge node identity: {}", identity.keyId());
                } else {
                    logger.info("Loaded Ed25519 edge node identity: {}", identity.keyId());
                }

                initIpIntelServiceLocked(loaded);
                initOfficialIntelClientLocked(loaded);
                initFederationClientLocked(loaded, identity);
                initUpdateCheckerLocked(loaded);
                scheduleBackgroundTasksLocked(loaded);
                registerCommands();

                DualStackIpIndex index = ipIntelRef.get().currentIndex();
                logger.info(
                        "YunqiSentinel Velocity Edge v{} ready | node={} | keyId={} | officialIntel={} | tier={} | federation={} | ipdbRanges={}",
                        PLUGIN_VERSION,
                        loaded.serverName(),
                        identity.keyId(),
                        loaded.effectiveOfficialIntelEnabled() ? "ON(SIGNED-PULL-ONLY)" : "OFF",
                        loaded.effectiveConsentTier(),
                        loaded.isFederationActive(),
                        index.ipv4CidrCount() + index.ipv6CidrCount() + index.ipv4AsnRangeCount() + index.ipv6AsnRangeCount()
                );
            } catch (Exception e) {
                logger.error("Failed to initialize YunqiSentinel Velocity edge plugin", e);
            }
        }
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        synchronized (lifecycleLock) {
            cancelScheduledTasksLocked();
            closeQuietly(federationClientRef.getAndSet(null));
            closeQuietly(officialIntelRef.getAndSet(null));
            closeQuietly(ipIntelRef.getAndSet(null));
            closeQuietly(updateCheckerRef.getAndSet(null));
            asyncExecutor.shutdownNow();
            logger.info("YunqiSentinel Velocity Edge shutdown cleanly.");
        }
    }

    /**
     * Ultra-fast (&lt;2 µs) offline IPv4/IPv6 edge check executed before Mojang authentication.
     */
    @Subscribe
    public void onPreLogin(PreLoginEvent event) {
        if (!event.getResult().isAllowed()) {
            return;
        }
        IpIntelService ipdb = ipIntelRef.get();
        if (ipdb == null) {
            return;
        }
        InetSocketAddress socketAddress = event.getConnection().getRemoteAddress();
        if (socketAddress == null || socketAddress.getAddress() == null) {
            return;
        }

        InetAddress address = socketAddress.getAddress();
        VelocityConfig config = configRef.get();
        IpRiskVerdict verdict = ipdb.lookup(address);
        EdgePolicyEvaluator.IpPolicyDecision decision = EdgePolicyEvaluator.evaluatePreLoginIp(verdict, config);

        switch (decision.action()) {
            case DENY_HARD -> {
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        VelocityMessages.preLoginDropKick(verdict, config)
                ));
                logger.warn(
                        "Edge DENY_HARD on PreLogin user={} ip={} prefix={} feeds={} score={}",
                        event.getUsername(),
                        address.getHostAddress(),
                        verdict.normalizedPrefix(),
                        verdict.matchedFeeds(),
                        verdict.riskScore()
                );
                notifyStaff(VelocityMessages.preLoginStaffAlert(
                        event.getUsername(), address.getHostAddress(), verdict, decision, config
                ));
            }
            case STAFF_WARN -> {
                logger.info(
                        "Edge STAFF_WARN on PreLogin user={} ip={} categories={} asn={} score={}",
                        event.getUsername(),
                        address.getHostAddress(),
                        decision.flaggedCategories(),
                        verdict.asn(),
                        verdict.riskScore()
                );
                notifyStaff(VelocityMessages.preLoginStaffAlert(
                        event.getUsername(), address.getHostAddress(), verdict, decision, config
                ));
            }
            case ALLOW -> {
                // Fast-path allow (including residential, private, trusted CDN, CN accelerators, and CGNAT).
            }
        }
    }

    /**
     * Resolves a Velocity player's canonical {@link PlayerIdentity}.
     *
     * <p>Floodgate Bedrock UUIDs ({@code uuid.getMostSignificantBits() == 0L}) are classified as
     * {@link IdentityNamespace#BEDROCK_XUID} (matching {@code sentinel-paper}), even when Floodgate
     * forces offline mode on the Mojang handshake after Xbox Live authentication.
     */
    static PlayerIdentity resolvePlayerIdentity(
            UUID uuid,
            String username,
            boolean playerOnlineMode,
            String localServerId
    ) {
        Objects.requireNonNull(uuid, "uuid");
        String uuidStr = uuid.toString().toLowerCase(Locale.ROOT);
        String safeName = (username == null) ? "" : username.trim();
        // Standard Floodgate Bedrock UUID prefix (most significant 64 bits == 0)
        if (uuid.getMostSignificantBits() == 0L) {
            return new PlayerIdentity(IdentityNamespace.BEDROCK_XUID, uuidStr, safeName, "");
        }
        if (playerOnlineMode) {
            return PlayerIdentity.online(uuidStr, safeName);
        }
        return PlayerIdentity.offline(localServerId, uuidStr, safeName);
    }

    /**
     * Non-blocking online-mode and Floodgate Bedrock federated Wanted Level gate executed after authentication.
     *
     * <p>Returns {@link EventTask#async(Runnable)} so remote Hub HTTP lookups never block Velocity login/Netty threads.
     */
    @Subscribe
    public EventTask onLogin(LoginEvent event) {
        if (!event.getResult().isAllowed()) {
            return null;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        if (uuid == null) {
            return null;
        }

        VelocityConfig config = configRef.get();
        Ed25519KeyManager.LoadedKeyPair keyPair = keyPairRef.get();
        String localServerId = (keyPair != null) ? keyPair.keyId() : config.serverName();
        PlayerIdentity identity = resolvePlayerIdentity(uuid, player.getUsername(), player.isOnlineMode(), localServerId);

        // Strict invariant: NEVER query or enforce global federation scores for offline-mode players!
        if (!identity.isFederatable()) {
            return null;
        }

        // Fast-path O(1) RAM lookup against verified official signed intel feed (ZERO network I/O on login!)
        OfficialIntelClient intel = officialIntelRef.get();
        FederationClient client = federationClientRef.get();
        if (client == null || !config.isFederationActive()) {
            RiskProfile officialProfile = officialRisk(intel, config, identity);
            if (officialProfile != null) {
                applyLoginRiskDecision(event, player, uuid, identity, officialProfile, config);
            }
            return null;
        }

        return EventTask.async(() -> {
            if (!event.getResult().isAllowed()) {
                return;
            }
            RiskProfile hubProfile = null;
            try {
                // Reconnect must see revocations and outages, not a previous login's grace cache.
                client.invalidateRiskCache(identity);
                hubProfile = client.lookupPlayerRisk(identity).orElse(null);
            } catch (RuntimeException e) {
                logger.warn("Federated risk lookup failed for {} (failing open): {}", player.getUsername(), e.getMessage());
            }

            if (!event.getResult().isAllowed() || configRef.get() != config || federationClientRef.get() != client
                    || officialIntelRef.get() != intel || !uuid.equals(player.getUniqueId())) {
                return;
            }
            // Check each source before ranking; a mismatched L5 must not mask a valid L4.
            // Signed snapshots have their own expiry and may have changed during the HTTP call.
            RiskProfile effective = selectHigherRiskProfile(officialRisk(intel, config, identity),
                    freshHubRisk(identity, hubProfile, java.time.Instant.now().getEpochSecond()));
            if (effective == null) {
                return;
            }
            applyLoginRiskDecision(event, player, uuid, identity, effective, config);
        });
    }

    private void applyLoginRiskDecision(
            LoginEvent event,
            Player player,
            UUID uuid,
            PlayerIdentity identity,
            RiskProfile profile,
            VelocityConfig config
    ) {
        EdgePolicyEvaluator.WantedPolicyDecision decision = EdgePolicyEvaluator.evaluateLoginRisk(identity, profile, config);
        switch (decision.action()) {
            case DENY_JOIN -> {
                event.setResult(ResultedEvent.ComponentResult.denied(
                        VelocityMessages.wantedLevelKick(player.getUsername(), profile, decision, config)
                ));
                logger.warn(
                        "Edge DENY_JOIN on Login user={} uuid={} namespace={} wanted={} risk={} strikes={} clusters={}",
                        player.getUsername(),
                        uuid,
                        identity.namespace(),
                        decision.wantedLevel(),
                        decision.dynamicRisk(),
                        decision.activeStrikeCount(),
                        decision.corroboratingClusters()
                );
                notifyStaff(VelocityMessages.wantedStaffAlert(player.getUsername(), decision, config));
            }
            case STAFF_WARN -> {
                logger.info(
                        "Edge STAFF_WARN on Login user={} uuid={} namespace={} wanted={} risk={}",
                        player.getUsername(),
                        uuid,
                        identity.namespace(),
                        decision.wantedLevel(),
                        decision.dynamicRisk()
                );
                notifyStaff(VelocityMessages.wantedStaffAlert(player.getUsername(), decision, config));
            }
            case ALLOW -> {
                // Clean player.
            }
        }
    }

    private static RiskProfile officialRisk(OfficialIntelClient intel, VelocityConfig config, PlayerIdentity identity) {
        return intel != null && config.effectiveOfficialIntelEnabled()
                ? intel.lookupRiskProfile(identity).orElse(null) : null;
    }

    private static RiskProfile freshHubRisk(PlayerIdentity identity, RiskProfile profile, long now) {
        if (!EdgePolicyEvaluator.matchesIdentity(identity, profile)) return null;
        long evaluated = profile.evaluatedAtEpochSec();
        return evaluated >= now - FederationClient.DEFAULT_RISK_CACHE_TTL_SEC
                && evaluated <= now + FederationClient.DEFAULT_RISK_CACHE_TTL_SEC ? profile : null;
    }

    private static RiskProfile selectHigherRiskProfile(RiskProfile a, RiskProfile b) {
        if (a == null) return b;
        if (b == null) return a;
        int la = a.wantedLevel() != null ? a.wantedLevel().level() : 0;
        int lb = b.wantedLevel() != null ? b.wantedLevel().level() : 0;
        if (lb > la || (lb == la && b.dynamicRisk() >= a.dynamicRisk())) {
            return b;
        }
        return a;
    }

    // ---- Command & Service Operations ----

    public VelocityConfig config() {
        return configRef.get();
    }

    public IpIntelService ipIntelService() {
        return ipIntelRef.get();
    }

    public OfficialIntelClient officialIntelClient() {
        return officialIntelRef.get();
    }

    public FederationClient federationClient() {
        return federationClientRef.get();
    }

    public CompletableFuture<OfficialIntelClient.SyncResult> refreshOfficialIntelAsync() {
        return CompletableFuture.supplyAsync(() -> {
            OfficialIntelClient intel = officialIntelRef.get();
            if (intel == null || !configRef.get().effectiveOfficialIntelEnabled()) {
                return new OfficialIntelClient.SyncResult(
                        OfficialIntelClient.SyncStatus.DISABLED, 0, "", 0L,
                        "Official intel is disabled", null
                );
            }
            return intel.syncNow();
        }, asyncExecutor);
    }

    public VelocityConfig setOfficialIntelEnabled(boolean enabled) throws IOException {
        synchronized (lifecycleLock) {
            VelocityConfig updated = configRef.get().withOfficialIntelEnabled(enabled);
            updated.save(dataDir);
            configRef.set(updated);
            initOfficialIntelClientLocked(updated);
            scheduleBackgroundTasksLocked(updated);
            return updated;
        }
    }

    public void resetOfficialIntelPin() throws IOException {
        OfficialIntelClient intel = officialIntelRef.get();
        if (intel != null) {
            intel.resetTrustPin();
        }
    }

    public Ed25519KeyManager.LoadedKeyPair keyPair() {
        return keyPairRef.get();
    }

    public Component buildStatusComponent() {
        VelocityConfig cfg = configRef.get();
        Ed25519KeyManager.LoadedKeyPair kp = keyPairRef.get();
        IpIntelService ipdb = ipIntelRef.get();
        DualStackIpIndex index = (ipdb != null) ? ipdb.currentIndex() : DualStackIpIndex.empty();
        FederationClient client = federationClientRef.get();
        int pendingSpool = (client != null) ? client.spoolQueue().size() : 0;
        Long pinnedTreeSize = (client != null)
                ? client.sthPinStore().getPinned().map(SignedTreeHead::treeSize).orElse(null)
                : null;
        return VelocityMessages.statusReport(
                cfg,
                PLUGIN_VERSION,
                proxyServer.getVersion().getVersion(),
                proxyServer.getConfiguration().isOnlineMode(),
                kp != null ? kp.keyId() : "",
                index,
                pendingSpool,
                pinnedTreeSize,
                latestUpdateRef.get()
        );
    }

    public CompletableFuture<IpIntelService.RefreshReport> refreshIpFeedsAsync() {
        IpIntelService ipdb = ipIntelRef.get();
        if (ipdb == null) {
            return CompletableFuture.failedFuture(new IllegalStateException("IpIntelService is not initialized"));
        }
        return ipdb.refreshFeedsAsync().whenComplete((report, err) -> {
            if (report != null) {
                lastIpRefreshRef.set(report);
            } else if (err != null) {
                logger.warn("Async IP feed refresh failed: {}", err.getMessage());
            }
        });
    }

    public CompletableFuture<RegistrationResult> joinHubAsync(String hubUrl, String enrollmentToken) {
        return CompletableFuture.supplyAsync(() -> {
            VelocityConfig current = configRef.get();
            Ed25519KeyManager.LoadedKeyPair identity = keyPairRef.get();
            if (identity == null) {
                return RegistrationResult.failure(0, "", "Ed25519 server keypair is not initialized");
            }

            ConsentTier joinTier = current.consentTier().level() >= ConsentTier.TIER_2_VERIFIED_EVIDENCE.level()
                    ? current.consentTier()
                    : ConsentTier.TIER_2_VERIFIED_EVIDENCE;

            FederationClientConfig enrollClientConfig = FederationClientConfig.builder()
                    .hubUrl(hubUrl)
                    .consentTier(joinTier)
                    .serverKeyId(identity.keyId())
                    .serverName(current.serverName())
                    .operatorClusterId(current.operatorClusterId())
                    .enrollmentToken(enrollmentToken)
                    .egressAuditEnabled(current.egressAuditEnabled())
                    .build();

            RegistrationResult result;
            try (FederationClient enrollClient = new FederationClient(enrollClientConfig, identity, dataDir)) {
                result = enrollClient.registerServer(
                        enrollmentToken,
                        current.serverName(),
                        current.operatorClusterId(),
                        "Velocity",
                        proxyServer.getVersion().getVersion(),
                        PLUGIN_VERSION
                );
            } catch (RuntimeException e) {
                return RegistrationResult.failure(0, identity.keyId(), e.getMessage());
            }

            if (result.success()) {
                synchronized (lifecycleLock) {
                    String hubClusterId = (result.node() != null) ? result.node().operatorClusterId() : null;
                    String hubServerName = (result.node() != null) ? result.node().serverName() : null;
                    VelocityConfig updated = configRef.get().withFederationJoined(
                            hubUrl,
                            joinTier,
                            result.hubPublicKeyBase64(),
                            hubClusterId,
                            hubServerName
                    );
                    try {
                        updated.save(dataDir);
                    } catch (IOException e) {
                        logger.error("Failed to save updated velocity-config.json after enrollment", e);
                        return RegistrationResult.failure(result.httpStatus(), identity.keyId(),
                                "Enrolled with Hub, but failed to persist velocity-config.json: " + e.getMessage());
                    }
                    configRef.set(updated);
                    initOfficialIntelClientLocked(updated);
                    initFederationClientLocked(updated, identity);
                    scheduleBackgroundTasksLocked(updated);
                }
                verifySthAsync();
            }
            return result;
        }, asyncExecutor);
    }

    public VelocityConfig reloadAll() throws IOException {
        synchronized (lifecycleLock) {
            VelocityConfig reloaded = VelocityConfig.loadOrCreate(dataDir);
            configRef.set(reloaded);

            Ed25519KeyManager.LoadedKeyPair identity = keyPairRef.get();
            if (identity == null) {
                identity = loadOrGenerateKeyPair();
                keyPairRef.set(identity);
            }

            initIpIntelServiceLocked(reloaded);
            initOfficialIntelClientLocked(reloaded);
            initFederationClientLocked(reloaded, identity);
            initUpdateCheckerLocked(reloaded);
            scheduleBackgroundTasksLocked(reloaded);
            logger.info(
                    "Reloaded YunqiSentinel Velocity config | tier={} | federation={} | denyWantedLevelAtOrAbove={}",
                    reloaded.effectiveConsentTier(),
                    reloaded.isFederationActive(),
                    reloaded.denyWantedLevelAtOrAbove()
            );
            return reloaded;
        }
    }

    public CompletableFuture<Component> runDoctorAsync() {
        return CompletableFuture.supplyAsync(() -> {
            VelocityConfig cfg = configRef.get();
            boolean configReadable = Files.isRegularFile(VelocityConfig.configFilePath(dataDir));

            Ed25519KeyManager.LoadedKeyPair kp = keyPairRef.get();
            boolean keyOk = false;
            if (kp != null) {
                try {
                    byte[] probe = CryptoUtils.randomBytes(32);
                    String sig = Ed25519KeyManager.sign(kp.privateKey(), "YS-VELOCITY-DOCTOR", probe);
                    keyOk = Ed25519KeyManager.verify(kp.publicKey(), "YS-VELOCITY-DOCTOR", probe, sig);
                } catch (RuntimeException ignored) {
                    keyOk = false;
                }
            }

            IpIntelService ipdb = ipIntelRef.get();
            int ipdbRanges = 0;
            long lookupMicros = 0L;
            if (ipdb != null) {
                DualStackIpIndex index = ipdb.currentIndex();
                ipdbRanges = index.ipv4CidrCount() + index.ipv6CidrCount()
                        + index.ipv4AsnRangeCount() + index.ipv6AsnRangeCount();
                InetAddress sample = IpAddressUtil.parse("1.1.1.1");
                long t0 = System.nanoTime();
                ipdb.lookup(sample);
                lookupMicros = Math.max(0L, (System.nanoTime() - t0) / 1_000L);
            }

            HubHealth hubHealth = null;
            SthVerificationResult sthResult = latestSthRef.get();
            FederationClient client = federationClientRef.get();
            if (cfg.isFederationActive() && client != null) {
                hubHealth = client.checkHealth().orElse(null);
                if (!cfg.hubPublicKeyBase64().isEmpty()) {
                    sthResult = verifySthNow(cfg, client);
                }
            }

            return VelocityMessages.doctorReport(
                    cfg,
                    configReadable,
                    keyOk,
                    kp != null ? kp.keyId() : "",
                    proxyServer.getConfiguration().isOnlineMode(),
                    ipdbRanges,
                    lookupMicros,
                    hubHealth,
                    sthResult,
                    latestUpdateRef.get()
            );
        }, asyncExecutor);
    }

    public void notifyStaff(Component message) {
        for (Player p : proxyServer.getAllPlayers()) {
            if (p.hasPermission(YsProxyCommand.ALERT_PERMISSION)
                    || p.hasPermission(YsProxyCommand.ADMIN_PERMISSION)) {
                p.sendMessage(message);
            }
        }
    }

    // ---- Internal Initialization Helpers ----

    private void registerCommands() {
        CommandManager cm = proxyServer.getCommandManager();
        CommandMeta meta = cm.metaBuilder("ysproxy")
                .aliases("ysv")
                .plugin(this)
                .build();
        cm.register(meta, new YsProxyCommand(this));
    }

    private Ed25519KeyManager.LoadedKeyPair loadOrGenerateKeyPair() throws IOException {
        Path keyFile = dataDir.resolve(KEY_FILE_NAME);
        char[] passphrase = resolveOrGeneratePassphrase();
        try {
            return Ed25519KeyManager.loadOrGenerate(keyFile, KEY_ID_PREFIX, passphrase);
        } finally {
            CryptoUtils.zeroize(passphrase);
        }
    }

    private char[] resolveOrGeneratePassphrase() throws IOException {
        String envPass = System.getenv("YS_KEY_PASSPHRASE");
        if (envPass != null && !envPass.isBlank()) {
            return envPass.trim().toCharArray();
        }
        Path passFile = dataDir.resolve(PASSPHRASE_FILE_NAME);
        if (Files.isRegularFile(passFile)) {
            String stored = Files.readString(passFile, StandardCharsets.UTF_8).trim();
            if (!stored.isBlank()) {
                return stored.toCharArray();
            }
        }
        String generated = CryptoUtils.randomNonceBase64Url(32);
        Files.writeString(passFile, generated + "\n", StandardCharsets.UTF_8);
        setOwnerOnlyPermissions(passFile);
        return generated.toCharArray();
    }

    private void initIpIntelServiceLocked(VelocityConfig config) {
        IpIntelService previous = ipIntelRef.getAndSet(null);
        closeQuietly(previous);

        OpenFeedCatalog.CatalogConfig catalogConfig = OpenFeedCatalog.CatalogConfig.withGithubMirror(config.githubMirror());
        IpIntelService service = new IpIntelService(dataDir.resolve("ipdb-cache"), catalogConfig);
        IpIntelService.RefreshReport bootReport = service.loadFromCacheAndSeed();
        lastIpRefreshRef.set(bootReport);
        ipIntelRef.set(service);
        logger.info(
                "Offline IPDB bootstrapped in {} ms (seedEntries={}, cachedFeeds={})",
                bootReport.elapsedMillis(),
                bootReport.seedEntries(),
                bootReport.feedResults().size()
        );
    }

    private void initOfficialIntelClientLocked(VelocityConfig config) {
        OfficialIntelClient previous = officialIntelRef.getAndSet(null);
        closeQuietly(previous);

        OfficialIntelConfig intelCfg = config.toOfficialIntelConfig();
        OfficialIntelClient client = new OfficialIntelClient(
                intelCfg,
                dataDir,
                new EgressTransparencyLogger(dataDir, config.egressAuditEnabled()),
                new SthPinStore(dataDir, OfficialIntelClient.STH_PIN_FILE_NAME),
                java.time.Clock.systemUTC()
        );
        if (intelCfg.enabled()) {
            client.loadCachedFeed();
            logOfficialIntelFirstNoticeIfNeeded(config);
        }
        officialIntelRef.set(client);
    }

    private void logOfficialIntelFirstNoticeIfNeeded(VelocityConfig config) {
        Path marker = dataDir.resolve(INTEL_NOTICE_MARKER_FILE);
        if (Files.isRegularFile(marker)) {
            return;
        }
        try {
            Files.writeString(marker, "shown\n", StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
        if (config.isChinese()) {
            logger.info("[云栖哨兵 Velocity 首次告知] 已开箱启用官方签名风险情报接收 (只读拉取: {}): 无需邀请码、不内置秘密、不默认上传玩家或服务器数据。出站审计: egress-audit.jsonl；如需关闭请运行 /ysproxy intel off。",
                    config.officialIntelHubUrl());
        } else {
            logger.info("[YunqiSentinel Velocity First-Run Notice] Official signed risk intel enabled (pull-only: {}): no invite code, no secrets, ZERO player or server data uploaded. Egress audit: egress-audit.jsonl; disable anytime via /ysproxy intel off.",
                    config.officialIntelHubUrl());
        }
    }

    private void initFederationClientLocked(VelocityConfig config, Ed25519KeyManager.LoadedKeyPair identity) {
        FederationClient previous = federationClientRef.getAndSet(null);
        closeQuietly(previous);

        if (!config.isFederationActive()) {
            logger.info("Federation client disabled (federationEnabled={}, effectiveTier={}).",
                    config.federationEnabled(), config.effectiveConsentTier());
            return;
        }

        FederationClientConfig clientConfig = config.toFederationClientConfig(identity.keyId());
        FederationClient client = new FederationClient(clientConfig, identity, dataDir);
        federationClientRef.set(client);
    }

    private void initUpdateCheckerLocked(VelocityConfig config) {
        UpdateChecker previous = updateCheckerRef.getAndSet(null);
        closeQuietly(previous);
        if (!config.updateCheckerEnabled()) {
            return;
        }

        UpdateChecker checker = new UpdateChecker(PLUGIN_VERSION, FederationClientConfig.DEFAULT_UPDATE_CHECK_REPO);
        updateCheckerRef.set(checker);
        checker.checkAsync().thenAccept(result -> {
            latestUpdateRef.set(result);
            if (result.updateAvailable()) {
                logger.info(
                        "A newer YunqiSentinel version is available: v{} (current v{}) -> {}",
                        result.latestVersion(),
                        result.currentVersion(),
                        result.releaseUrl()
                );
            }
        });
    }

    private void scheduleBackgroundTasksLocked(VelocityConfig config) {
        cancelScheduledTasksLocked();

        if (config.autoRefreshIpFeeds()) {
            ipRefreshTask = proxyServer.getScheduler()
                    .buildTask(this, () -> refreshIpFeedsAsync().thenAccept(report ->
                            logger.info("Periodic IPDB refresh finished in {} ms ({} feeds processed)",
                                    report.elapsedMillis(), report.feedResults().size())
                    ))
                    .delay(IP_REFRESH_INITIAL_DELAY)
                    .repeat(IP_REFRESH_PERIOD)
                    .schedule();
        }

        if (config.effectiveOfficialIntelEnabled()) {
            intelRefreshTask = proxyServer.getScheduler()
                    .buildTask(this, () -> CompletableFuture.runAsync(() -> {
                        OfficialIntelClient intel = officialIntelRef.get();
                        if (intel != null && intel.shouldAttemptSyncNow()) {
                            OfficialIntelClient.SyncResult res = intel.syncNow();
                            if (res.status() == OfficialIntelClient.SyncStatus.EQUIVOCATION_DETECTED) {
                                logger.error("CRITICAL: Official intel Hub STH equivocation detected: {}", res.message());
                            } else if (res.status() == OfficialIntelClient.SyncStatus.UPDATED) {
                                logger.info("Official signed risk intel synced: {}", res.message());
                            }
                        }
                    }, asyncExecutor))
                    .delay(INTEL_REFRESH_INITIAL_DELAY)
                    .repeat(INTEL_REFRESH_PERIOD)
                    .schedule();
        }

        if (config.isFederationActive() && !config.hubPublicKeyBase64().isEmpty()) {
            sthVerifyTask = proxyServer.getScheduler()
                    .buildTask(this, this::verifySthAsync)
                    .delay(STH_VERIFY_INITIAL_DELAY)
                    .repeat(STH_VERIFY_PERIOD)
                    .schedule();
        }
    }

    private void cancelScheduledTasksLocked() {
        ScheduledTask ipTask = this.ipRefreshTask;
        this.ipRefreshTask = null;
        if (ipTask != null) {
            ipTask.cancel();
        }
        ScheduledTask intelTask = this.intelRefreshTask;
        this.intelRefreshTask = null;
        if (intelTask != null) {
            intelTask.cancel();
        }
        ScheduledTask sthTask = this.sthVerifyTask;
        this.sthVerifyTask = null;
        if (sthTask != null) {
            sthTask.cancel();
        }
    }

    private void verifySthAsync() {
        CompletableFuture.runAsync(() -> {
            VelocityConfig cfg = configRef.get();
            FederationClient client = federationClientRef.get();
            if (client != null && cfg.isFederationActive() && !cfg.hubPublicKeyBase64().isEmpty()) {
                verifySthNow(cfg, client);
            }
        }, asyncExecutor);
    }

    private SthVerificationResult verifySthNow(VelocityConfig cfg, FederationClient client) {
        try {
            PublicKey hubPub = Ed25519KeyManager.decodePublicKeyBase64(cfg.hubPublicKeyBase64());
            SthVerificationResult res = client.fetchAuditHeadAndVerifyConsistency(hubPub);
            latestSthRef.set(res);
            if (res.isEquivocation()) {
                logger.error("CRITICAL: Hub audit log equivocation/tampering detected: {}", res.message());
            }
            return res;
        } catch (RuntimeException e) {
            logger.warn("Failed to verify Hub STH: {}", e.getMessage());
            return SthVerificationResult.offlineOrBlocked(null, e.getMessage());
        }
    }

    private static void setOwnerOnlyPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            ));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystems (Windows) ignore POSIX permissions.
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Best-effort cleanup on reload/shutdown.
            }
        }
    }
}
