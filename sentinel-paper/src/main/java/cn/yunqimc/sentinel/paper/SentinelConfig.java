package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.client.OfficialIntelConfig;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.plugin.Plugin;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Typed immutable snapshot of {@code config.yml} with safe defaults and config persistence helpers.
 *
 * <p>Safety invariants on default configuration:
 * <ul>
 *   <li>{@code emergency-brake.enabled == false} (EXPERIMENTAL, opt-in only)</li>
 *   <li>{@code federation.enabled == false} and {@code consent-tier == TIER_0_LOCAL_ONLY} (zero uploads by default)</li>
 *   <li>{@code official-intel.enabled == true} on fresh v1.1.0 installs (pull-only signed feed, zero player/server uploads),
 *       while legacy v1.0.0 configs missing {@code official-intel.enabled} strictly default to {@code false}</li>
 *   <li>Self-hosted federation hubs ({@code federation.enabled == true} with custom {@code hub-url}) NEVER phone home
 *       to the official Hub unless {@code allow-with-custom-hub == true}</li>
 *   <li>{@code anomaly-monitor.audit-privileged-actors == true}</li>
 * </ul>
 */
public record SentinelConfig(
        String language,
        String serverName,
        String operatorClusterId,
        OfficialIntelSettings officialIntel,
        FederationSettings federation,
        Map<WantedLevel, EnforcementAction> policy,
        ForensicsSettings forensics,
        IpdbSettings ipdb,
        AnomalyMonitorSettings anomalyMonitor,
        EmergencyBrakeSettings emergencyBrake,
        UpdateCheckerSettings updateChecker
) {
    public static final String DEFAULT_SERVER_NAME = "MyMinecraftServer";
    public static final String DEFAULT_OFFICIAL_HUB_URL = OfficialIntelConfig.DEFAULT_OFFICIAL_HUB_URL;

    public record OfficialIntelSettings(
            boolean enabled,
            String hubUrl,
            String pinnedHubPublicKeyBase64,
            int refreshIntervalSeconds,
            boolean verifySth,
            boolean allowWithCustomHub,
            boolean directConnection
    ) {
        /**
         * Backwards-compatible 6-argument constructor (defaults {@code directConnection = false},
         * strictly obeying JVM/system proxy settings).
         */
        public OfficialIntelSettings(
                boolean enabled,
                String hubUrl,
                String pinnedHubPublicKeyBase64,
                int refreshIntervalSeconds,
                boolean verifySth,
                boolean allowWithCustomHub
        ) {
            this(
                    enabled,
                    hubUrl,
                    pinnedHubPublicKeyBase64,
                    refreshIntervalSeconds,
                    verifySth,
                    allowWithCustomHub,
                    false
            );
        }

        public OfficialIntelSettings {
            hubUrl = OfficialIntelConfig.normalizeHubUrl(hubUrl);
            pinnedHubPublicKeyBase64 = (pinnedHubPublicKeyBase64 == null) ? "" : pinnedHubPublicKeyBase64.trim();
            refreshIntervalSeconds = Math.max(OfficialIntelConfig.MIN_REFRESH_INTERVAL_SECONDS,
                    Math.min(OfficialIntelConfig.MAX_REFRESH_INTERVAL_SECONDS,
                            refreshIntervalSeconds <= 0 ? OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS : refreshIntervalSeconds));
        }

        public static OfficialIntelSettings disabledDefaults() {
            return new OfficialIntelSettings(
                    false,
                    DEFAULT_OFFICIAL_HUB_URL,
                    "",
                    OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS,
                    true,
                    false,
                    false
            );
        }
    }

    public record FederationSettings(
            boolean enabled,
            String hubUrl,
            ConsentTier consentTier,
            String enrollmentToken,
            boolean egressAuditEnabled,
            int syncIntervalSeconds,
            String hubPublicKeyBase64,
            boolean proxyOnlineMode
    ) {
        /**
         * Effective consent tier enforced at runtime. When federation is disabled, always fails closed
         * to {@link ConsentTier#TIER_0_LOCAL_ONLY}.
         */
        public ConsentTier effectiveConsentTier() {
            return enabled ? consentTier : ConsentTier.TIER_0_LOCAL_ONLY;
        }
    }

    public record ForensicsSettings(
            boolean enabled,
            int retentionDays,
            int burstWindowSeconds,
            int playerInspectRadius,
            int playerInspectMaxDays
    ) {}

    public record IpdbSettings(
            boolean enabled,
            boolean autoRefresh,
            int refreshIntervalMinutes,
            String githubMirror,
            boolean blockSpamhausDrop,
            boolean warnTorVpn,
            boolean exemptTrustedPlayers
    ) {}

    public record AnomalyMonitorSettings(
            boolean enabled,
            boolean auditPrivilegedActors,
            int windowSeconds,
            int tntThreshold,
            int npcEntityThreshold,
            int blockBreakThreshold,
            int dangerousCommandThreshold,
            double msptLagThreshold,
            boolean autoReportToHub
    ) {}

    public record EmergencyBrakeSettings(
            boolean enabled,
            boolean cancelTntAndSpawns,
            boolean autoQuarantineActor,
            boolean quarantinePrivilegedActors
    ) {}

    public record UpdateCheckerSettings(
            boolean enabled,
            String repo
    ) {}

    public boolean isChinese() {
        return language != null && language.toLowerCase(Locale.ROOT).startsWith("zh");
    }

    /**
     * Returns {@code true} if the server is actively joined to a custom/self-hosted Federation Hub
     * whose URL differs from the official intel feed URL.
     */
    public boolean isUsingCustomSelfHostedHub() {
        if (federation == null || !federation.enabled()) {
            return false;
        }
        String fedUrl = OfficialIntelConfig.normalizeHubUrl(federation.hubUrl());
        if (fedUrl.isEmpty()) {
            return false;
        }
        String officialUrl = OfficialIntelConfig.normalizeHubUrl(
                officialIntel != null ? officialIntel.hubUrl() : DEFAULT_OFFICIAL_HUB_URL
        );
        return !OfficialIntelConfig.isSameHubOrOfficialPair(fedUrl, officialUrl);
    }

    /**
     * Effective runtime switch for official signed risk intelligence reception.
     *
     * <p>Guarantees self-hosted deployments NEVER phone home to the official Hub unless
     * {@code official-intel.allow-with-custom-hub} is explicitly enabled.
     */
    public boolean effectiveOfficialIntelEnabled() {
        if (officialIntel == null || !officialIntel.enabled() || officialIntel.hubUrl().isEmpty()) {
            return false;
        }
        if (isUsingCustomSelfHostedHub() && !officialIntel.allowWithCustomHub()) {
            return false;
        }
        return true;
    }

    /**
     * Returns {@code true} when every outbound network feature is disabled (100% strictly offline).
     */
    public boolean isStrictlyOffline() {
        return !effectiveOfficialIntelEnabled()
                && !federation.effectiveConsentTier().allowsRead()
                && (!ipdb.enabled() || !ipdb.autoRefresh())
                && !updateChecker.enabled();
    }

    public OfficialIntelConfig toOfficialIntelConfig() {
        return OfficialIntelConfig.builder()
                .enabled(effectiveOfficialIntelEnabled())
                .hubUrl(officialIntel.hubUrl())
                .pinnedHubPublicKeyBase64(officialIntel.pinnedHubPublicKeyBase64())
                .refreshIntervalSeconds(officialIntel.refreshIntervalSeconds())
                .verifySth(officialIntel.verifySth())
                .egressAuditEnabled(federation.egressAuditEnabled())
                .directConnection(officialIntel.directConnection())
                .build();
    }

    public EnforcementAction actionFor(WantedLevel level) {
        if (level == null) {
            return EnforcementAction.NONE;
        }
        return policy.getOrDefault(level, level.recommendedAction());
    }

    public static SentinelConfig load(FileConfiguration cfg) {
        Objects.requireNonNull(cfg, "cfg");
        String language = normalizeLang(cfg.getString("language", "zh_CN"));
        String serverName = nonBlankOrDefault(cfg.getString("server-name"), DEFAULT_SERVER_NAME);
        String clusterId = nonBlankOrDefault(cfg.getString("operator-cluster-id"), "default-cluster");

        // Legacy config preservation:
        // Bukkit's JavaPlugin.getConfig() merges JAR defaults into cfg.getDefaults().
        // cfg.isSet("official-intel.enabled") checks ONLY keys present in the actual file on disk
        // (NOT inherited from JAR defaults), so upgrading a v1.0.0 config.yml without the
        // official-intel section strictly preserves offline/legacy behavior (enabled = false)!
        boolean officialIntelEnabled = cfg.isSet("official-intel.enabled")
                && cfg.getBoolean("official-intel.enabled", false);
        OfficialIntelSettings officialIntel = new OfficialIntelSettings(
                officialIntelEnabled,
                nonBlankOrDefault(cfg.getString("official-intel.hub-url"), DEFAULT_OFFICIAL_HUB_URL),
                nullToEmpty(cfg.getString("official-intel.pinned-hub-public-key-base64")).trim(),
                clampInt(cfg.getInt("official-intel.refresh-interval-seconds", OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS),
                        OfficialIntelConfig.MIN_REFRESH_INTERVAL_SECONDS, OfficialIntelConfig.MAX_REFRESH_INTERVAL_SECONDS),
                cfg.getBoolean("official-intel.verify-sth", true),
                cfg.isSet("official-intel.allow-with-custom-hub")
                        && cfg.getBoolean("official-intel.allow-with-custom-hub", false),
                cfg.isSet("official-intel.direct-connection")
                        && cfg.getBoolean("official-intel.direct-connection", false)
        );

        FederationSettings fed = new FederationSettings(
                cfg.getBoolean("federation.enabled", false),
                nonBlankOrDefault(cfg.getString("federation.hub-url"), "http://127.0.0.1:18080"),
                parseConsentTier(cfg.getString("federation.consent-tier"), ConsentTier.TIER_0_LOCAL_ONLY),
                nullToEmpty(cfg.getString("federation.enrollment-token")).trim(),
                cfg.getBoolean("federation.egress-audit-enabled", true),
                clampInt(cfg.getInt("federation.sync-interval-seconds", 60), 10, 86_400),
                nullToEmpty(cfg.getString("federation.hub-public-key-base64")).trim(),
                cfg.getBoolean("federation.proxy-online-mode", false)
        );

        EnumMap<WantedLevel, EnforcementAction> policyMap = new EnumMap<>(WantedLevel.class);
        ConfigurationSection pSec = cfg.getConfigurationSection("policy");
        policyMap.put(WantedLevel.L0_CLEAN, parseAction(pSec, "L0", EnforcementAction.NONE));
        policyMap.put(WantedLevel.L1_ADVISORY, parseAction(pSec, "L1", EnforcementAction.STAFF_ALERT));
        policyMap.put(WantedLevel.L2_CAUTION, parseAction(pSec, "L2", EnforcementAction.ELEVATED_MONITOR));
        policyMap.put(WantedLevel.L3_WATCHLIST, parseAction(pSec, "L3", EnforcementAction.SOFT_QUARANTINE));
        policyMap.put(WantedLevel.L4_WANTED, parseAction(pSec, "L4", EnforcementAction.DENY_JOIN));
        policyMap.put(WantedLevel.L5_CRITICAL_THREAT, parseAction(pSec, "L5", EnforcementAction.DENY_JOIN));

        ForensicsSettings forensics = new ForensicsSettings(
                cfg.getBoolean("forensics.enabled", true),
                clampInt(cfg.getInt("forensics.retention-days", 30), 1, 365),
                clampInt(cfg.getInt("forensics.burst-window-seconds", 5), 1, 60),
                clampInt(cfg.getInt("forensics.player-inspect-radius", 16), 2, 128),
                clampInt(cfg.getInt("forensics.player-inspect-max-days", 30), 1, 365)
        );

        IpdbSettings ipdb = new IpdbSettings(
                cfg.getBoolean("ipdb.enabled", true),
                cfg.getBoolean("ipdb.auto-refresh", true),
                clampInt(cfg.getInt("ipdb.refresh-interval-minutes", 360), 15, 10_080),
                nullToEmpty(cfg.getString("ipdb.github-mirror")).trim(),
                cfg.getBoolean("ipdb.block-spamhaus-drop", true),
                cfg.getBoolean("ipdb.warn-tor-vpn", true),
                cfg.getBoolean("ipdb.exempt-trusted-players", true)
        );

        AnomalyMonitorSettings anomaly = new AnomalyMonitorSettings(
                cfg.getBoolean("anomaly-monitor.enabled", true),
                cfg.getBoolean("anomaly-monitor.audit-privileged-actors", true),
                clampInt(cfg.getInt("anomaly-monitor.window-seconds", 10), 2, 120),
                clampInt(cfg.getInt("anomaly-monitor.tnt-threshold", 12), 3, 500),
                clampInt(cfg.getInt("anomaly-monitor.npc-entity-threshold", 18), 4, 500),
                clampInt(cfg.getInt("anomaly-monitor.block-break-threshold", 180), 20, 10_000),
                clampInt(cfg.getInt("anomaly-monitor.dangerous-command-threshold", 3), 1, 100),
                Math.max(20.0, cfg.getDouble("anomaly-monitor.mspt-lag-threshold", 50.0)),
                cfg.getBoolean("anomaly-monitor.auto-report-to-hub", true)
        );

        EmergencyBrakeSettings brake = new EmergencyBrakeSettings(
                cfg.getBoolean("emergency-brake.enabled", false),
                cfg.getBoolean("emergency-brake.cancel-tnt-and-spawns", true),
                cfg.getBoolean("emergency-brake.allow-account-quarantine", false),
                cfg.getBoolean("emergency-brake.quarantine-privileged-actors", true)
        );

        UpdateCheckerSettings updates = new UpdateCheckerSettings(
                cfg.getBoolean("update-checker.enabled", true),
                nonBlankOrDefault(cfg.getString("update-checker.repo"), "abc123669/YunqiSentinel")
        );

        return new SentinelConfig(
                language,
                serverName,
                clusterId,
                officialIntel,
                fed,
                Collections.unmodifiableMap(policyMap),
                forensics,
                ipdb,
                anomaly,
                brake,
                updates
        );
    }

    /**
     * Adopts {@code hubNodeServerName} when the local config's {@code server-name} is blank or
     * still at the placeholder default {@value #DEFAULT_SERVER_NAME}.
     */
    public static String resolveAdoptedServerName(String currentServerName, String hubNodeServerName) {
        boolean isBlankOrDefault = currentServerName == null
                || currentServerName.isBlank()
                || DEFAULT_SERVER_NAME.equals(currentServerName.trim());
        if (isBlankOrDefault && hubNodeServerName != null && !hubNodeServerName.isBlank()) {
            return hubNodeServerName.trim();
        }
        return nonBlankOrDefault(currentServerName, DEFAULT_SERVER_NAME);
    }

    /**
     * Returns an immutable in-memory snapshot reflecting a successful {@code /ys join} without
     * mutating Bukkit's {@link FileConfiguration} (which must be persisted strictly on the global thread).
     */
    public SentinelConfig withFederationJoined(
            String hubUrl,
            String hubPubKeyBase64,
            String clusterId,
            String adoptedServerName
    ) {
        String nextServerName = (adoptedServerName != null && !adoptedServerName.isBlank())
                ? adoptedServerName.trim()
                : this.serverName;
        String nextCluster = (clusterId != null && !clusterId.isBlank())
                ? clusterId.trim()
                : this.operatorClusterId;
        String nextHubUrl = (hubUrl != null && !hubUrl.isBlank())
                ? hubUrl.trim()
                : this.federation.hubUrl();
        String nextHubPub = (hubPubKeyBase64 != null && !hubPubKeyBase64.isBlank())
                ? hubPubKeyBase64.trim()
                : this.federation.hubPublicKeyBase64();
        FederationSettings nextFed = new FederationSettings(
                true,
                nextHubUrl,
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "",
                this.federation.egressAuditEnabled(),
                this.federation.syncIntervalSeconds(),
                nextHubPub,
                this.federation.proxyOnlineMode()
        );
        boolean joinedCustomHub = !OfficialIntelConfig.isSameHubOrOfficialPair(
                nextHubUrl, this.officialIntel.hubUrl()
        );
        OfficialIntelSettings nextIntel = (joinedCustomHub && !this.officialIntel.allowWithCustomHub())
                ? new OfficialIntelSettings(
                        false,
                        this.officialIntel.hubUrl(),
                        this.officialIntel.pinnedHubPublicKeyBase64(),
                        this.officialIntel.refreshIntervalSeconds(),
                        this.officialIntel.verifySth(),
                        false,
                        this.officialIntel.directConnection()
                )
                : this.officialIntel;
        return new SentinelConfig(
                this.language,
                nextServerName,
                nextCluster,
                nextIntel,
                nextFed,
                this.policy,
                this.forensics,
                this.ipdb,
                this.anomalyMonitor,
                this.emergencyBrake,
                this.updateChecker
        );
    }

    /**
     * Persists federation onboarding settings after a successful {@code /ys join} registration
     * and returns the freshly reloaded immutable {@link SentinelConfig}.
     * MUST be invoked on Paper/Folia's GlobalRegionScheduler (never from an async thread).
     */
    public static SentinelConfig saveFederationJoin(
            Plugin plugin,
            String hubUrl,
            String enrollmentToken,
            String hubPubKeyBase64,
            String clusterId
    ) {
        return saveFederationJoin(plugin, hubUrl, enrollmentToken, hubPubKeyBase64, clusterId, null);
    }

    /**
     * Persists federation onboarding settings (including optional Hub-adopted {@code serverName})
     * and returns the freshly reloaded immutable {@link SentinelConfig}.
     * MUST be invoked on Paper/Folia's GlobalRegionScheduler (never from an async thread).
     */
    public static SentinelConfig saveFederationJoin(
            Plugin plugin,
            String hubUrl,
            String enrollmentToken,
            String hubPubKeyBase64,
            String clusterId,
            String serverName
    ) {
        Objects.requireNonNull(plugin, "plugin");
        FileConfiguration cfg = plugin.getConfig();
        cfg.set("federation.enabled", true);
        if (hubUrl != null && !hubUrl.isBlank()) {
            cfg.set("federation.hub-url", hubUrl.trim());
        }
        if (enrollmentToken != null) {
            // Clear consumed one-time token or persist as requested; keep token field updated cleanly
            cfg.set("federation.enrollment-token", enrollmentToken.trim());
        }
        if (hubPubKeyBase64 != null && !hubPubKeyBase64.isBlank()) {
            cfg.set("federation.hub-public-key-base64", hubPubKeyBase64.trim());
        }
        cfg.set("federation.consent-tier", ConsentTier.TIER_2_VERIFIED_EVIDENCE.name());
        if (clusterId != null && !clusterId.isBlank()) {
            cfg.set("operator-cluster-id", clusterId.trim());
        }
        if (serverName != null && !serverName.isBlank()) {
            cfg.set("server-name", serverName.trim());
        }
        // Self-hosted never phones home: joining a custom Hub automatically disables official intel
        // unless allow-with-custom-hub was explicitly opted into.
        String officialUrl = OfficialIntelConfig.normalizeHubUrl(
                nonBlankOrDefault(cfg.getString("official-intel.hub-url"), DEFAULT_OFFICIAL_HUB_URL)
        );
        boolean joinedCustomHub = hubUrl != null && !hubUrl.isBlank()
                && !OfficialIntelConfig.isSameHubOrOfficialPair(hubUrl, officialUrl);
        if (joinedCustomHub && !cfg.getBoolean("official-intel.allow-with-custom-hub", false)) {
            cfg.set("official-intel.enabled", false);
        }
        plugin.saveConfig();
        return load(cfg);
    }

    /**
     * Persists the official signed intel feed toggle into {@code config.yml}.
     */
    public static SentinelConfig setOfficialIntelEnabled(Plugin plugin, boolean enabled) {
        Objects.requireNonNull(plugin, "plugin");
        FileConfiguration cfg = plugin.getConfig();
        cfg.set("official-intel.enabled", enabled);
        if (!cfg.isSet("official-intel.hub-url")) {
            cfg.set("official-intel.hub-url", DEFAULT_OFFICIAL_HUB_URL);
        }
        plugin.saveConfig();
        return load(cfg);
    }

    /**
     * Persists the experimental emergency brake toggle into {@code config.yml}.
     */
    public static SentinelConfig setEmergencyBrakeEnabled(Plugin plugin, boolean enabled) {
        Objects.requireNonNull(plugin, "plugin");
        FileConfiguration cfg = plugin.getConfig();
        cfg.set("emergency-brake.enabled", enabled);
        plugin.saveConfig();
        return load(cfg);
    }

    /**
     * Persists a new {@link ConsentTier} selection into {@code config.yml}.
     */
    public static SentinelConfig setConsentTier(Plugin plugin, ConsentTier tier) {
        Objects.requireNonNull(plugin, "plugin");
        Objects.requireNonNull(tier, "tier");
        FileConfiguration cfg = plugin.getConfig();
        cfg.set("federation.consent-tier", tier.name());
        cfg.set("federation.enabled", tier != ConsentTier.TIER_0_LOCAL_ONLY);
        plugin.saveConfig();
        return load(cfg);
    }

    /**
     * Persists language preference ({@code zh_CN} or {@code en_US}) into {@code config.yml}.
     */
    public static SentinelConfig setLanguage(Plugin plugin, String lang) {
        Objects.requireNonNull(plugin, "plugin");
        FileConfiguration cfg = plugin.getConfig();
        cfg.set("language", normalizeLang(lang));
        plugin.saveConfig();
        return load(cfg);
    }

    public static ConsentTier parseConsentTier(String raw, ConsentTier fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        for (ConsentTier t : ConsentTier.values()) {
            if (t.name().equals(norm)) {
                return t;
            }
        }
        return switch (norm) {
            case "0", "TIER_0", "LOCAL" -> ConsentTier.TIER_0_LOCAL_ONLY;
            case "1", "TIER_1", "READ_ONLY" -> ConsentTier.TIER_1_READ_ONLY;
            case "2", "TIER_2", "EVIDENCE" -> ConsentTier.TIER_2_VERIFIED_EVIDENCE;
            case "3", "TIER_3", "EVASION" -> ConsentTier.TIER_3_EVASION_TELEMETRY;
            default -> fallback;
        };
    }

    private static EnforcementAction parseAction(ConfigurationSection sec, String key, EnforcementAction fallback) {
        if (sec == null) {
            return fallback;
        }
        String raw = sec.getString(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return EnforcementAction.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return fallback;
        }
    }

    private static String normalizeLang(String raw) {
        if (raw == null || raw.isBlank()) {
            return "zh_CN";
        }
        return raw.trim().toLowerCase(Locale.ROOT).startsWith("en") ? "en_US" : "zh_CN";
    }

    private static String nonBlankOrDefault(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static int clampInt(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
