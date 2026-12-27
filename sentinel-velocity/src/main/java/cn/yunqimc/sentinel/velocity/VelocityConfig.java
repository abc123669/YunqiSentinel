package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.client.FederationClientConfig;
import cn.yunqimc.sentinel.client.OfficialIntelConfig;
import com.google.gson.JsonSyntaxException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable configuration for the YunqiSentinel Velocity Edge Plugin ({@code <dataDir>/velocity-config.json}).
 *
 * <p>Follows strict privacy-by-design defaults:
 * <ul>
 *   <li>Fresh v1.1.0 installs enable pull-only, zero-upload {@code officialIntelEnabled = true} pointing
 *       to {@value #DEFAULT_OFFICIAL_HUB_URL} (no invite code, no secrets, zero player/server uploads).</li>
 *   <li>Legacy v1.0.0 {@code velocity-config.json} files omitting {@code officialIntelEnabled} preserve
 *       legacy behavior by defaulting {@code officialIntelEnabled = false}.</li>
 *   <li>{@code federationEnabled = false}, {@code consentTier = TIER_0_LOCAL_ONLY} (zero uploads by default).</li>
 *   <li>Self-hosted federation deployments ({@code federationEnabled = true} with a custom {@code hubUrl})
 *       NEVER phone home to the official Hub unless {@code officialIntelAllowWithCustomHub = true}.</li>
 *   <li>Turning off {@code officialIntelEnabled}, {@code federationEnabled}, {@code autoRefreshIpFeeds},
 *       and {@code updateCheckerEnabled} puts the proxy into 100% strictly offline mode.</li>
 * </ul>
 */
public record VelocityConfig(
        String serverName,
        String operatorClusterId,
        String language,
        boolean federationEnabled,
        String hubUrl,
        ConsentTier consentTier,
        String enrollmentToken,
        String hubPublicKeyBase64,
        boolean egressAuditEnabled,
        boolean blockSpamhausDrop,
        int denyWantedLevelAtOrAbove,
        boolean autoRefreshIpFeeds,
        String githubMirror,
        boolean officialIntelEnabled,
        String officialIntelHubUrl,
        String officialIntelPinnedPublicKeyBase64,
        int officialIntelRefreshSeconds,
        boolean officialIntelVerifySth,
        boolean officialIntelAllowWithCustomHub,
        boolean updateCheckerEnabled
) {
    public static final String CONFIG_FILE_NAME = "velocity-config.json";
    public static final String DEFAULT_SERVER_NAME = "velocity-edge";
    public static final String DEFAULT_OPERATOR_CLUSTER_ID = "default-cluster";
    public static final String DEFAULT_LANGUAGE = "zh_CN";
    public static final String DEFAULT_OFFICIAL_HUB_URL = OfficialIntelConfig.DEFAULT_OFFICIAL_HUB_URL;
    public static final int DEFAULT_DENY_WANTED_LEVEL = 4;
    public static final int MIN_DENY_WANTED_LEVEL = 1;
    public static final int MAX_DENY_WANTED_LEVEL = 6; // 6 disables automated deny while keeping alerts

    /**
     * Backwards-compatible v1.0.0 13-argument constructor (preserves legacy {@code officialIntelEnabled = false}).
     */
    public VelocityConfig(
            String serverName,
            String operatorClusterId,
            String language,
            boolean federationEnabled,
            String hubUrl,
            ConsentTier consentTier,
            String enrollmentToken,
            String hubPublicKeyBase64,
            boolean egressAuditEnabled,
            boolean blockSpamhausDrop,
            int denyWantedLevelAtOrAbove,
            boolean autoRefreshIpFeeds,
            String githubMirror
    ) {
        this(
                serverName,
                operatorClusterId,
                language,
                federationEnabled,
                hubUrl,
                consentTier,
                enrollmentToken,
                hubPublicKeyBase64,
                egressAuditEnabled,
                blockSpamhausDrop,
                denyWantedLevelAtOrAbove,
                autoRefreshIpFeeds,
                githubMirror,
                false,
                DEFAULT_OFFICIAL_HUB_URL,
                "",
                OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS,
                true,
                false,
                true
        );
    }

    public VelocityConfig {
        serverName = (serverName == null || serverName.isBlank()) ? DEFAULT_SERVER_NAME : serverName.trim();
        operatorClusterId = (operatorClusterId == null || operatorClusterId.isBlank())
                ? DEFAULT_OPERATOR_CLUSTER_ID
                : operatorClusterId.trim();
        language = normalizeLanguage(language);
        hubUrl = normalizeHubUrl(hubUrl);
        consentTier = (consentTier == null) ? ConsentTier.TIER_0_LOCAL_ONLY : consentTier;
        enrollmentToken = (enrollmentToken == null) ? "" : enrollmentToken.trim();
        hubPublicKeyBase64 = (hubPublicKeyBase64 == null) ? "" : hubPublicKeyBase64.trim();
        denyWantedLevelAtOrAbove = normalizeDenyLevel(denyWantedLevelAtOrAbove);
        githubMirror = (githubMirror == null) ? "" : githubMirror.trim();
        officialIntelHubUrl = normalizeHubUrl(
                (officialIntelHubUrl == null || officialIntelHubUrl.isBlank())
                        ? DEFAULT_OFFICIAL_HUB_URL
                        : officialIntelHubUrl
        );
        officialIntelPinnedPublicKeyBase64 = (officialIntelPinnedPublicKeyBase64 == null)
                ? ""
                : officialIntelPinnedPublicKeyBase64.trim();
        officialIntelRefreshSeconds = Math.max(
                OfficialIntelConfig.MIN_REFRESH_INTERVAL_SECONDS,
                Math.min(
                        OfficialIntelConfig.MAX_REFRESH_INTERVAL_SECONDS,
                        officialIntelRefreshSeconds <= 0
                                ? OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS
                                : officialIntelRefreshSeconds
                )
        );
    }

    /**
     * Returns the v1.1.0 fresh-install configuration: out-of-the-box pull-only official signed risk
     * intelligence with zero invite code, zero secrets, and zero player/server data uploaded.
     */
    public static VelocityConfig defaults() {
        return new VelocityConfig(
                DEFAULT_SERVER_NAME,
                DEFAULT_OPERATOR_CLUSTER_ID,
                DEFAULT_LANGUAGE,
                false,
                "",
                ConsentTier.TIER_0_LOCAL_ONLY,
                "",
                "",
                true,
                true,
                DEFAULT_DENY_WANTED_LEVEL,
                true,
                "",
                true,
                DEFAULT_OFFICIAL_HUB_URL,
                "",
                OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS,
                true,
                false,
                true
        );
    }

    /**
     * Returns a strictly offline configuration with every outbound network feature disabled.
     */
    public static VelocityConfig strictlyOffline() {
        return new VelocityConfig(
                DEFAULT_SERVER_NAME,
                DEFAULT_OPERATOR_CLUSTER_ID,
                DEFAULT_LANGUAGE,
                false,
                "",
                ConsentTier.TIER_0_LOCAL_ONLY,
                "",
                "",
                true,
                true,
                DEFAULT_DENY_WANTED_LEVEL,
                false,
                "",
                false,
                DEFAULT_OFFICIAL_HUB_URL,
                "",
                OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS,
                true,
                false,
                false
        );
    }

    /**
     * Loads {@code <dataDir>/velocity-config.json}, or creates it with v1.1.0 defaults on first run.
     */
    public static VelocityConfig loadOrCreate(Path dataDir) throws IOException {
        Objects.requireNonNull(dataDir, "dataDir");
        Files.createDirectories(dataDir);
        Path configFile = configFilePath(dataDir);
        if (!Files.isRegularFile(configFile)) {
            VelocityConfig defaults = defaults();
            defaults.save(dataDir);
            return defaults;
        }
        String json = Files.readString(configFile, StandardCharsets.UTF_8);
        if (json.isBlank()) {
            VelocityConfig defaults = defaults();
            defaults.save(dataDir);
            return defaults;
        }
        return fromJson(json);
    }

    /**
     * Atomically writes this configuration as pretty-printed JSON to {@code <dataDir>/velocity-config.json}.
     */
    public void save(Path dataDir) throws IOException {
        Objects.requireNonNull(dataDir, "dataDir");
        Files.createDirectories(dataDir);
        Path target = configFilePath(dataDir);
        Path tmp = Files.createTempFile(dataDir, ".velocity-config-", ".tmp");
        try {
            Files.writeString(tmp, toJson() + "\n", StandardCharsets.UTF_8);
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public static Path configFilePath(Path dataDir) {
        return Objects.requireNonNull(dataDir, "dataDir").resolve(CONFIG_FILE_NAME);
    }

    public String toJson() {
        return SentinelGson.pretty().toJson(RawConfig.from(this));
    }

    /**
     * Parses a JSON configuration string while preserving legacy v1.0.0 safety:
     * any existing config omitting {@code officialIntelEnabled} defaults it to {@code false}.
     */
    public static VelocityConfig fromJson(String json) {
        if (json == null || json.isBlank()) {
            return defaults();
        }
        try {
            RawConfig raw = SentinelGson.compact().fromJson(json, RawConfig.class);
            if (raw == null) {
                return defaults();
            }
            return raw.toConfig();
        } catch (JsonSyntaxException e) {
            throw new IllegalArgumentException("Invalid velocity-config.json syntax: " + e.getMessage(), e);
        }
    }

    public boolean isChinese() {
        return "zh_CN".equalsIgnoreCase(language);
    }

    /**
     * Returns the effective consent tier enforced at runtime for federation uploads/queries.
     * When {@code federationEnabled} is {@code false}, this is ALWAYS {@link ConsentTier#TIER_0_LOCAL_ONLY}.
     */
    public ConsentTier effectiveConsentTier() {
        return federationEnabled ? consentTier : ConsentTier.TIER_0_LOCAL_ONLY;
    }

    /**
     * Returns {@code true} only when federation is explicitly enabled, a Hub URL is configured,
     * and the effective consent tier permits at least read-only queries ({@code >= TIER_1_READ_ONLY}).
     */
    public boolean isFederationActive() {
        return federationEnabled && !hubUrl.isEmpty() && effectiveConsentTier().allowsRead();
    }

    /**
     * Returns {@code true} if the proxy is actively connected to a custom/self-hosted Federation Hub
     * whose URL differs from the official intel Hub URL.
     */
    public boolean isUsingCustomSelfHostedHub() {
        return isFederationActive()
                && !OfficialIntelConfig.isSameHubOrOfficialPair(hubUrl, officialIntelHubUrl);
    }

    /**
     * Effective runtime switch for pull-only official signed risk intelligence.
     * Self-hosted federation hubs NEVER phone home unless {@code officialIntelAllowWithCustomHub} is true.
     */
    public boolean effectiveOfficialIntelEnabled() {
        if (!officialIntelEnabled || officialIntelHubUrl.isEmpty()) {
            return false;
        }
        if (isUsingCustomSelfHostedHub() && !officialIntelAllowWithCustomHub) {
            return false;
        }
        return true;
    }

    /**
     * Returns {@code true} if either joined Federation or pull-only Official Signed Intel screening is active.
     */
    public boolean isRiskScreeningActive() {
        return isFederationActive() || effectiveOfficialIntelEnabled();
    }

    /**
     * Returns {@code true} when every outbound network feature is disabled (100% strictly offline).
     */
    public boolean isStrictlyOffline() {
        return !effectiveOfficialIntelEnabled()
                && !isFederationActive()
                && !autoRefreshIpFeeds
                && !updateCheckerEnabled;
    }

    /**
     * Returns the player-facing appeal URL if a custom Hub URL is configured, or an empty string otherwise.
     */
    public String appealUrl() {
        return hubUrl.isEmpty() ? "" : hubUrl + "/#/appeals";
    }

    /**
     * Returns the appeal URL for kick screens, falling back to the official intel Hub when active.
     */
    public String effectiveAppealUrl() {
        if (!hubUrl.isEmpty()) {
            return hubUrl + "/#/appeals";
        }
        if (effectiveOfficialIntelEnabled() && !officialIntelHubUrl.isEmpty()) {
            return officialIntelHubUrl + "/#/appeals";
        }
        return "";
    }

    public OfficialIntelConfig toOfficialIntelConfig() {
        return OfficialIntelConfig.builder()
                .enabled(effectiveOfficialIntelEnabled())
                .hubUrl(officialIntelHubUrl)
                .pinnedHubPublicKeyBase64(officialIntelPinnedPublicKeyBase64)
                .refreshIntervalSeconds(officialIntelRefreshSeconds)
                .verifySth(officialIntelVerifySth)
                .egressAuditEnabled(egressAuditEnabled)
                .build();
    }

    /**
     * Builds an immutable {@link FederationClientConfig} synchronized with this Velocity configuration.
     */
    public FederationClientConfig toFederationClientConfig(String serverKeyId) {
        return FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(effectiveConsentTier())
                .serverKeyId(serverKeyId == null ? "" : serverKeyId)
                .serverName(serverName)
                .operatorClusterId(operatorClusterId)
                .enrollmentToken(enrollmentToken)
                .egressAuditEnabled(egressAuditEnabled)
                .build();
    }

    public VelocityConfig withOfficialIntelEnabled(boolean enabled) {
        return new VelocityConfig(
                serverName,
                operatorClusterId,
                language,
                federationEnabled,
                hubUrl,
                consentTier,
                enrollmentToken,
                hubPublicKeyBase64,
                egressAuditEnabled,
                blockSpamhausDrop,
                denyWantedLevelAtOrAbove,
                autoRefreshIpFeeds,
                githubMirror,
                enabled,
                officialIntelHubUrl,
                officialIntelPinnedPublicKeyBase64,
                officialIntelRefreshSeconds,
                officialIntelVerifySth,
                officialIntelAllowWithCustomHub,
                updateCheckerEnabled
        );
    }

    public VelocityConfig withFederationJoined(
            String newHubUrl,
            ConsentTier newTier,
            String newHubPublicKeyBase64
    ) {
        return withFederationJoined(newHubUrl, newTier, newHubPublicKeyBase64, null, null);
    }

    public VelocityConfig withFederationJoined(
            String newHubUrl,
            ConsentTier newTier,
            String newHubPublicKeyBase64,
            String newOperatorClusterId,
            String newServerName
    ) {
        ConsentTier effectiveNewTier = (newTier == null || newTier == ConsentTier.TIER_0_LOCAL_ONLY)
                ? ConsentTier.TIER_2_VERIFIED_EVIDENCE
                : newTier;
        String effectiveHubPub = (newHubPublicKeyBase64 == null || newHubPublicKeyBase64.isBlank())
                ? this.hubPublicKeyBase64
                : newHubPublicKeyBase64.trim();
        String effectiveClusterId = (newOperatorClusterId == null || newOperatorClusterId.isBlank())
                ? this.operatorClusterId
                : newOperatorClusterId.trim();
        String effectiveServerName = (DEFAULT_SERVER_NAME.equals(this.serverName)
                && newServerName != null
                && !newServerName.isBlank())
                ? newServerName.trim()
                : this.serverName;
        String normalizedNewHub = normalizeHubUrl(newHubUrl);
        boolean joinedCustom = !normalizedNewHub.isEmpty()
                && !OfficialIntelConfig.isSameHubOrOfficialPair(normalizedNewHub, officialIntelHubUrl);
        boolean nextOfficialIntelEnabled = (joinedCustom && !officialIntelAllowWithCustomHub)
                ? false
                : officialIntelEnabled;
        return new VelocityConfig(
                effectiveServerName,
                effectiveClusterId,
                language,
                true,
                normalizedNewHub,
                effectiveNewTier,
                "",
                effectiveHubPub,
                egressAuditEnabled,
                blockSpamhausDrop,
                denyWantedLevelAtOrAbove,
                autoRefreshIpFeeds,
                githubMirror,
                nextOfficialIntelEnabled,
                officialIntelHubUrl,
                officialIntelPinnedPublicKeyBase64,
                officialIntelRefreshSeconds,
                officialIntelVerifySth,
                officialIntelAllowWithCustomHub,
                updateCheckerEnabled
        );
    }

    @Override
    public String toString() {
        return "VelocityConfig["
                + "serverName=" + serverName
                + ", operatorClusterId=" + operatorClusterId
                + ", language=" + language
                + ", officialIntelEnabled=" + officialIntelEnabled
                + ", officialIntelHubUrl=" + officialIntelHubUrl
                + ", federationEnabled=" + federationEnabled
                + ", hubUrl=" + hubUrl
                + ", consentTier=" + consentTier
                + ", enrollmentToken=" + (enrollmentToken.isEmpty() ? "<empty>" : "[REDACTED]")
                + ", hubPublicKeyBase64=" + (hubPublicKeyBase64.isEmpty() ? "<empty>" : "<pinned>")
                + ", egressAuditEnabled=" + egressAuditEnabled
                + ", blockSpamhausDrop=" + blockSpamhausDrop
                + ", denyWantedLevelAtOrAbove=" + denyWantedLevelAtOrAbove
                + ", autoRefreshIpFeeds=" + autoRefreshIpFeeds
                + ", updateCheckerEnabled=" + updateCheckerEnabled
                + ", githubMirror=" + githubMirror
                + ']';
    }

    private static String normalizeLanguage(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LANGUAGE;
        }
        String trimmed = raw.trim();
        if (trimmed.toLowerCase(Locale.ROOT).startsWith("en")) {
            return "en_US";
        }
        return "zh_CN";
    }

    private static String normalizeHubUrl(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private static int normalizeDenyLevel(int level) {
        if (level <= 0) {
            return DEFAULT_DENY_WANTED_LEVEL;
        }
        return Math.min(MAX_DENY_WANTED_LEVEL, Math.max(MIN_DENY_WANTED_LEVEL, level));
    }

    private static ConsentTier parseConsentTier(String raw) {
        if (raw == null || raw.isBlank()) {
            return ConsentTier.TIER_0_LOCAL_ONLY;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (ConsentTier tier : ConsentTier.values()) {
            if (tier.name().equals(normalized)) {
                return tier;
            }
        }
        return ConsentTier.TIER_0_LOCAL_ONLY;
    }

    /**
     * Boxed Gson DTO ensuring missing JSON fields preserve legacy v1.0.0 safety
     * ({@code officialIntelEnabled} defaults to {@code false} when omitted from an existing config file).
     */
    private static final class RawConfig {
        String serverName;
        String operatorClusterId;
        String language;
        Boolean officialIntelEnabled;
        String officialIntelHubUrl;
        String officialIntelPinnedPublicKeyBase64;
        Integer officialIntelRefreshSeconds;
        Boolean officialIntelVerifySth;
        Boolean officialIntelAllowWithCustomHub;
        Boolean federationEnabled;
        String hubUrl;
        String consentTier;
        String enrollmentToken;
        String hubPublicKeyBase64;
        Boolean egressAuditEnabled;
        Boolean blockSpamhausDrop;
        Integer denyWantedLevelAtOrAbove;
        Boolean autoRefreshIpFeeds;
        Boolean updateCheckerEnabled;
        String githubMirror;

        static RawConfig from(VelocityConfig cfg) {
            RawConfig raw = new RawConfig();
            raw.serverName = cfg.serverName();
            raw.operatorClusterId = cfg.operatorClusterId();
            raw.language = cfg.language();
            raw.officialIntelEnabled = cfg.officialIntelEnabled();
            raw.officialIntelHubUrl = cfg.officialIntelHubUrl();
            raw.officialIntelPinnedPublicKeyBase64 = cfg.officialIntelPinnedPublicKeyBase64();
            raw.officialIntelRefreshSeconds = cfg.officialIntelRefreshSeconds();
            raw.officialIntelVerifySth = cfg.officialIntelVerifySth();
            raw.officialIntelAllowWithCustomHub = cfg.officialIntelAllowWithCustomHub();
            raw.federationEnabled = cfg.federationEnabled();
            raw.hubUrl = cfg.hubUrl();
            raw.consentTier = cfg.consentTier().name();
            raw.enrollmentToken = cfg.enrollmentToken();
            raw.hubPublicKeyBase64 = cfg.hubPublicKeyBase64();
            raw.egressAuditEnabled = cfg.egressAuditEnabled();
            raw.blockSpamhausDrop = cfg.blockSpamhausDrop();
            raw.denyWantedLevelAtOrAbove = cfg.denyWantedLevelAtOrAbove();
            raw.autoRefreshIpFeeds = cfg.autoRefreshIpFeeds();
            raw.updateCheckerEnabled = cfg.updateCheckerEnabled();
            raw.githubMirror = cfg.githubMirror();
            return raw;
        }

        VelocityConfig toConfig() {
            return new VelocityConfig(
                    serverName != null ? serverName : DEFAULT_SERVER_NAME,
                    operatorClusterId != null ? operatorClusterId : DEFAULT_OPERATOR_CLUSTER_ID,
                    language != null ? language : DEFAULT_LANGUAGE,
                    federationEnabled != null ? federationEnabled : false,
                    hubUrl != null ? hubUrl : "",
                    parseConsentTier(consentTier),
                    enrollmentToken != null ? enrollmentToken : "",
                    hubPublicKeyBase64 != null ? hubPublicKeyBase64 : "",
                    egressAuditEnabled != null ? egressAuditEnabled : true,
                    blockSpamhausDrop != null ? blockSpamhausDrop : true,
                    denyWantedLevelAtOrAbove != null ? denyWantedLevelAtOrAbove : DEFAULT_DENY_WANTED_LEVEL,
                    autoRefreshIpFeeds != null ? autoRefreshIpFeeds : true,
                    githubMirror != null ? githubMirror : "",
                    officialIntelEnabled != null ? officialIntelEnabled : false,
                    officialIntelHubUrl != null ? officialIntelHubUrl : DEFAULT_OFFICIAL_HUB_URL,
                    officialIntelPinnedPublicKeyBase64 != null ? officialIntelPinnedPublicKeyBase64 : "",
                    officialIntelRefreshSeconds != null ? officialIntelRefreshSeconds : OfficialIntelConfig.DEFAULT_REFRESH_INTERVAL_SECONDS,
                    officialIntelVerifySth != null ? officialIntelVerifySth : true,
                    officialIntelAllowWithCustomHub != null ? officialIntelAllowWithCustomHub : false,
                    updateCheckerEnabled != null ? updateCheckerEnabled : true
            );
        }
    }
}
