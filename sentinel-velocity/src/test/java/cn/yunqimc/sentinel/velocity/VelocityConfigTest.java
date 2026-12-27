package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VelocityConfigTest {

    @Test
    void defaultsMatchPrivacyFirstSecurityContract(@TempDir Path tempDir) throws Exception {
        VelocityConfig cfg = VelocityConfig.loadOrCreate(tempDir);

        Path configFile = tempDir.resolve(VelocityConfig.CONFIG_FILE_NAME);
        assertTrue(Files.isRegularFile(configFile), "velocity-config.json should be auto-created on first run");

        assertEquals("velocity-edge", cfg.serverName());
        assertEquals("default-cluster", cfg.operatorClusterId());
        assertEquals("zh_CN", cfg.language());
        assertTrue(cfg.isChinese());
        assertFalse(cfg.federationEnabled(), "federationEnabled must default to false");
        assertEquals("", cfg.hubUrl());
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.consentTier());
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.effectiveConsentTier());
        assertFalse(cfg.isFederationActive());
        assertTrue(cfg.officialIntelEnabled(), "Fresh v1.1.0 defaults must enable pull-only official intel");
        assertTrue(cfg.effectiveOfficialIntelEnabled());
        assertEquals("https://sentinel.yunqimc.cn", VelocityConfig.DEFAULT_OFFICIAL_HUB_URL);
        assertEquals("https://sentinel.yunqimc.cn", cfg.officialIntelHubUrl());
        assertTrue(cfg.updateCheckerEnabled());
        assertEquals("", cfg.enrollmentToken());
        assertEquals("", cfg.hubPublicKeyBase64());
        assertTrue(cfg.egressAuditEnabled(), "egressAuditEnabled must default to true");
        assertTrue(cfg.blockSpamhausDrop(), "blockSpamhausDrop must default to true");
        assertEquals(4, cfg.denyWantedLevelAtOrAbove(), "denyWantedLevelAtOrAbove must default to 4");
        assertTrue(cfg.autoRefreshIpFeeds(), "autoRefreshIpFeeds must default to true");
        assertEquals("", cfg.githubMirror());

        // Reloading the auto-created file yields identical config.
        VelocityConfig reloaded = VelocityConfig.loadOrCreate(tempDir);
        assertEquals(cfg, reloaded);
    }

    @Test
    void fullRoundTripSerializationPreservesAllFields(@TempDir Path tempDir) throws Exception {
        VelocityConfig custom = new VelocityConfig(
                "edge-hk-01",
                "yunqi-cluster",
                "en_US",
                true,
                "https://hub.yunqimc.cn///",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "ys_join_secret_token_123",
                "MCowBQYDK2VwAyEAbW9jay1odWItcHVibGljLWtleQ",
                false,
                false,
                5,
                false,
                "https://ghfast.top/"
        );

        custom.save(tempDir);
        VelocityConfig loaded = VelocityConfig.loadOrCreate(tempDir);

        assertEquals("edge-hk-01", loaded.serverName());
        assertEquals("yunqi-cluster", loaded.operatorClusterId());
        assertEquals("en_US", loaded.language());
        assertFalse(loaded.isChinese());
        assertTrue(loaded.federationEnabled());
        assertEquals("https://hub.yunqimc.cn", loaded.hubUrl());
        assertEquals("https://hub.yunqimc.cn/#/appeals", loaded.appealUrl());
        assertEquals(ConsentTier.TIER_2_VERIFIED_EVIDENCE, loaded.consentTier());
        assertEquals(ConsentTier.TIER_2_VERIFIED_EVIDENCE, loaded.effectiveConsentTier());
        assertTrue(loaded.isFederationActive());
        assertEquals("ys_join_secret_token_123", loaded.enrollmentToken());
        assertEquals("MCowBQYDK2VwAyEAbW9jay1odWItcHVibGljLWtleQ", loaded.hubPublicKeyBase64());
        assertFalse(loaded.egressAuditEnabled());
        assertFalse(loaded.blockSpamhausDrop());
        assertEquals(5, loaded.denyWantedLevelAtOrAbove());
        assertFalse(loaded.autoRefreshIpFeeds());
        assertEquals("https://ghfast.top/", loaded.githubMirror());

        // Secret redaction in toString()
        String repr = loaded.toString();
        assertFalse(repr.contains("ys_join_secret_token_123"));
        assertTrue(repr.contains("[REDACTED]"));
    }

    @Test
    void partialLegacyJsonPreservesSafeDefaultsWithoutAutoEnablingOfficialIntel(@TempDir Path tempDir) throws Exception {
        Files.writeString(
                tempDir.resolve(VelocityConfig.CONFIG_FILE_NAME),
                "{\"serverName\":\"minimal-proxy\",\"consentTier\":\"INVALID_TIER_NAME\"}\n",
                StandardCharsets.UTF_8
        );

        VelocityConfig cfg = VelocityConfig.loadOrCreate(tempDir);
        assertEquals("minimal-proxy", cfg.serverName());
        assertFalse(cfg.federationEnabled());
        assertFalse(cfg.officialIntelEnabled(), "Legacy velocity-config.json without officialIntelEnabled MUST preserve false");
        assertFalse(cfg.effectiveOfficialIntelEnabled());
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.consentTier());
        assertTrue(cfg.egressAuditEnabled());
        assertTrue(cfg.blockSpamhausDrop());
        assertEquals(4, cfg.denyWantedLevelAtOrAbove());
        assertTrue(cfg.autoRefreshIpFeeds());
        assertEquals("", cfg.githubMirror());
    }

    @Test
    void selfHostedHubSuppressesOfficialIntelAndStrictlyOfflineDisablesAllNetwork() {
        VelocityConfig selfHosted = VelocityConfig.defaults().withFederationJoined(
                "https://selfhosted.example.org",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "PUBKEY"
        );
        assertTrue(selfHosted.isUsingCustomSelfHostedHub());
        assertFalse(selfHosted.officialIntelEnabled());
        assertFalse(selfHosted.effectiveOfficialIntelEnabled(), "Self-hosted Velocity must NEVER phone home");

        // Joining canonical root or legacy /sentinel official Hub keeps official intel enabled
        VelocityConfig officialRoot = VelocityConfig.defaults().withFederationJoined(
                "https://sentinel.yunqimc.cn",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "PUBKEY"
        );
        assertFalse(officialRoot.isUsingCustomSelfHostedHub());
        assertTrue(officialRoot.effectiveOfficialIntelEnabled());

        VelocityConfig officialLegacy = VelocityConfig.defaults().withFederationJoined(
                "https://yunqimc.cn/sentinel",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "PUBKEY"
        );
        assertFalse(officialLegacy.isUsingCustomSelfHostedHub());
        assertTrue(officialLegacy.effectiveOfficialIntelEnabled());

        VelocityConfig offline = VelocityConfig.strictlyOffline();
        assertTrue(offline.isStrictlyOffline());
        assertFalse(offline.effectiveOfficialIntelEnabled());
        assertFalse(offline.isFederationActive());
        assertFalse(offline.autoRefreshIpFeeds());
        assertFalse(offline.updateCheckerEnabled());
    }

    @Test
    void disabledFederationForcesTier0EvenWhenConfigHasHigherTier() {
        VelocityConfig cfg = new VelocityConfig(
                "edge-01",
                "cluster-a",
                "zh_CN",
                false,
                "https://hub.example.org",
                ConsentTier.TIER_3_EVASION_TELEMETRY,
                "tok",
                "hubpub",
                true,
                true,
                4,
                true,
                ""
        );

        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.effectiveConsentTier());
        assertFalse(cfg.isFederationActive());
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.toFederationClientConfig("vel_1234").consentTier());
    }

    @Test
    void withFederationJoinedClearsOneTimeTokenAndEnablesFederation() {
        VelocityConfig joined = VelocityConfig.defaults().withFederationJoined(
                "https://hub.example.org/",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "PUBKEY_BASE64"
        );

        assertTrue(joined.federationEnabled());
        assertEquals("https://hub.example.org", joined.hubUrl());
        assertEquals("https://hub.example.org/#/appeals", joined.appealUrl());
        assertEquals(ConsentTier.TIER_2_VERIFIED_EVIDENCE, joined.consentTier());
        assertEquals("", joined.enrollmentToken());
        assertEquals("PUBKEY_BASE64", joined.hubPublicKeyBase64());
        assertTrue(joined.isFederationActive());
    }

    @Test
    void withFederationJoinedPersistsOperatorClusterIdAndUpdatesDefaultServerNameOnly() {
        // Default serverName ("velocity-edge") should adopt Hub-provided serverName & operatorClusterId
        VelocityConfig defaultCfg = VelocityConfig.defaults();
        VelocityConfig joinedFromDefault = defaultCfg.withFederationJoined(
                "https://hub.yunqimc.cn///",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "HUB_PUB",
                "yunqi-alliance-cluster",
                "edge-shanghai-01"
        );
        assertEquals("yunqi-alliance-cluster", joinedFromDefault.operatorClusterId());
        assertEquals("edge-shanghai-01", joinedFromDefault.serverName());
        assertEquals("https://hub.yunqimc.cn/#/appeals", joinedFromDefault.appealUrl());

        // Custom serverName must be preserved while operatorClusterId is still persisted from Hub
        VelocityConfig customCfg = new VelocityConfig(
                "my-custom-edge",
                "default-cluster",
                "zh_CN",
                false,
                "",
                ConsentTier.TIER_0_LOCAL_ONLY,
                "one-time-token",
                "",
                true,
                true,
                4,
                true,
                ""
        );
        VelocityConfig joinedFromCustom = customCfg.withFederationJoined(
                "https://hub.yunqimc.cn",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "HUB_PUB",
                "hub-assigned-cluster",
                "hub-suggested-name"
        );
        assertEquals("hub-assigned-cluster", joinedFromCustom.operatorClusterId());
        assertEquals("my-custom-edge", joinedFromCustom.serverName());
        assertEquals("", joinedFromCustom.enrollmentToken());

        // Blank Hub node metadata preserves existing values
        VelocityConfig joinedWithBlanks = customCfg.withFederationJoined(
                "https://hub.yunqimc.cn",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "HUB_PUB",
                "   ",
                ""
        );
        assertEquals("default-cluster", joinedWithBlanks.operatorClusterId());
        assertEquals("my-custom-edge", joinedWithBlanks.serverName());
    }

    @Test
    void appealUrlUsesHashRoutingAndReturnsEmptyWhenHubUnconfigured() {
        assertEquals("", VelocityConfig.defaults().appealUrl());
        VelocityConfig cfg = VelocityConfig.defaults().withFederationJoined(
                "https://sentinel.yunqimc.cn/",
                ConsentTier.TIER_1_READ_ONLY,
                ""
        );
        assertEquals("https://sentinel.yunqimc.cn/#/appeals", cfg.appealUrl());
    }

    @Test
    void invalidJsonThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> VelocityConfig.fromJson("{not-valid-json"));
    }
}
