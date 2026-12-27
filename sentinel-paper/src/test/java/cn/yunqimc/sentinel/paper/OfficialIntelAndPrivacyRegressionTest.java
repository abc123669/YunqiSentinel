package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.client.OfficialIntelConfig;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * v1.1.0 privacy, legacy-compatibility, self-hosted isolation, and first-run notice regression tests.
 */
final class OfficialIntelAndPrivacyRegressionTest {
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    @Test
    void freshV110ConfigEnablesPullOnlyOfficialIntelWithZeroUploadsAndZeroSecrets() {
        YamlConfiguration freshYaml = loadBundledDefaultConfig();
        SentinelConfig cfg = SentinelConfig.load(freshYaml);

        // Fresh v1.1.0 server receives official signed intel out of the box from root domain
        assertTrue(cfg.officialIntel().enabled(), "Fresh v1.1.0 config.yml must enable official-intel");
        assertTrue(cfg.effectiveOfficialIntelEnabled());
        assertEquals("https://sentinel.yunqimc.cn", OfficialIntelConfig.DEFAULT_OFFICIAL_HUB_URL);
        assertEquals("https://sentinel.yunqimc.cn", cfg.officialIntel().hubUrl());
        assertTrue(cfg.officialIntel().verifySth());
        assertFalse(cfg.officialIntel().allowWithCustomHub());
        assertFalse(cfg.officialIntel().directConnection(),
                "official-intel.direct-connection MUST default to false (obey system proxy)");
        assertFalse(cfg.toOfficialIntelConfig().directConnection());

        // Zero secrets, zero invite code, zero default evidence uploads
        assertFalse(cfg.federation().enabled(), "federation.enabled MUST remain false by default");
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.federation().consentTier());
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.federation().effectiveConsentTier());
        assertEquals("", cfg.federation().enrollmentToken(), "No embedded invite token/secret");
        assertEquals("", cfg.officialIntel().pinnedHubPublicKeyBase64());
        assertFalse(cfg.emergencyBrake().enabled());
    }

    @Test
    void legacyV100ConfigWithoutOfficialIntelSectionPreservesDisabledBehaviorEvenWithBukkitJarDefaults() {
        YamlConfiguration jarDefaults = loadBundledDefaultConfig();

        String legacyV100YamlText = """
                language: zh_CN
                server-name: "LegacySurvival"
                operator-cluster-id: "legacy-cluster"
                federation:
                  enabled: false
                  hub-url: "http://127.0.0.1:18080"
                  consent-tier: "TIER_0_LOCAL_ONLY"
                ipdb:
                  enabled: true
                  auto-refresh: false
                update-checker:
                  enabled: false
                """;
        YamlConfiguration legacyCfg = YamlConfiguration.loadConfiguration(new StringReader(legacyV100YamlText));
        // Simulate exact Bukkit JavaPlugin.getConfig() behavior: attaches JAR config.yml as fallback defaults!
        legacyCfg.setDefaults(jarDefaults);

        SentinelConfig loaded = SentinelConfig.load(legacyCfg);
        assertEquals("LegacySurvival", loaded.serverName());
        assertFalse(loaded.officialIntel().enabled(),
                "Legacy v1.0.0 config without official-intel section MUST NOT auto-enable official intel!");
        assertFalse(loaded.officialIntel().directConnection(),
                "Legacy config without direct-connection MUST default to false");
        assertFalse(loaded.effectiveOfficialIntelEnabled());
        assertTrue(loaded.isStrictlyOffline(), "Legacy offline config must remain 100% strictly offline");
    }

    @Test
    void officialIntelDirectConnectionIsExplicitOptInAndPreservesBackwardCompatibilityAndIsolation() {
        // 1. Existing v1.1.0 config omitting official-intel.direct-connection still defaults to false
        YamlConfiguration jarDefaults = loadBundledDefaultConfig();
        String existingV110Yaml = """
                language: zh_CN
                official-intel:
                  enabled: true
                  hub-url: "https://sentinel.yunqimc.cn"
                """;
        YamlConfiguration existingV110 = YamlConfiguration.loadConfiguration(new StringReader(existingV110Yaml));
        existingV110.setDefaults(jarDefaults);
        SentinelConfig withoutDirect = SentinelConfig.load(existingV110);
        assertTrue(withoutDirect.officialIntel().enabled());
        assertFalse(withoutDirect.officialIntel().directConnection());
        assertFalse(withoutDirect.toOfficialIntelConfig().directConnection());

        // 2. Explicit administrator opt-in propagates to OfficialIntelConfig
        YamlConfiguration optInYaml = loadBundledDefaultConfig();
        optInYaml.set("official-intel.direct-connection", true);
        SentinelConfig optInCfg = SentinelConfig.load(optInYaml);
        assertTrue(optInCfg.officialIntel().directConnection());
        assertTrue(optInCfg.toOfficialIntelConfig().directConnection());

        // 3. Self-hosted Hub isolation still suppresses official intel even if direct-connection=true
        optInYaml.set("federation.enabled", true);
        optInYaml.set("federation.hub-url", "https://hub.my-selfhosted-network.org");
        optInYaml.set("federation.consent-tier", "TIER_2_VERIFIED_EVIDENCE");
        SentinelConfig selfHostedWithDirect = SentinelConfig.load(optInYaml);
        assertFalse(selfHostedWithDirect.effectiveOfficialIntelEnabled());
        assertFalse(selfHostedWithDirect.toOfficialIntelConfig().enabled());
        assertTrue(selfHostedWithDirect.toOfficialIntelConfig().directConnection());

        // 4. withFederationJoined() preserves explicit directConnection setting
        SentinelConfig joinedCustom = optInCfg.withFederationJoined(
                "https://custom-hub.internal:18080", "HUBPUB", "my-cluster", "MyServer"
        );
        assertFalse(joinedCustom.officialIntel().enabled());
        assertTrue(joinedCustom.officialIntel().directConnection());

        // 5. Backwards-compatible 6-argument OfficialIntelSettings constructor defaults directConnection=false
        SentinelConfig.OfficialIntelSettings legacy6Arg = new SentinelConfig.OfficialIntelSettings(
                true,
                "https://sentinel.yunqimc.cn",
                "",
                300,
                true,
                false
        );
        assertFalse(legacy6Arg.directConnection());
    }

    @Test
    void selfHostedFederationHubNeverPhonesHomeToOfficialHub() {
        YamlConfiguration yaml = loadBundledDefaultConfig();
        yaml.set("federation.enabled", true);
        yaml.set("federation.hub-url", "https://hub.my-selfhosted-network.org");
        yaml.set("federation.consent-tier", "TIER_2_VERIFIED_EVIDENCE");
        // Even if official-intel.enabled was left true, self-hosted federation MUST suppress official intel!
        yaml.set("official-intel.enabled", true);
        yaml.set("official-intel.allow-with-custom-hub", false);

        SentinelConfig cfg = SentinelConfig.load(yaml);
        assertTrue(cfg.isUsingCustomSelfHostedHub());
        assertFalse(cfg.effectiveOfficialIntelEnabled(),
                "Self-hosted Hub must NEVER phone home to official Hub unless allow-with-custom-hub=true");
        assertFalse(cfg.toOfficialIntelConfig().enabled());

        // Joining a custom Hub via withFederationJoined() also flips official-intel.enabled to false
        SentinelConfig fresh = SentinelConfig.load(loadBundledDefaultConfig());
        assertTrue(fresh.effectiveOfficialIntelEnabled());
        SentinelConfig joinedCustom = fresh.withFederationJoined(
                "https://custom-hub.internal:18080", "HUBPUB", "my-cluster", "MyServer"
        );
        assertFalse(joinedCustom.officialIntel().enabled());
        assertFalse(joinedCustom.effectiveOfficialIntelEnabled());
        assertTrue(joinedCustom.isUsingCustomSelfHostedHub());

        // Joining the official Hub (either canonical root or legacy /sentinel path) preserves official intel reception
        SentinelConfig joinedOfficialRoot = fresh.withFederationJoined(
                "https://sentinel.yunqimc.cn", "HUBPUB", "my-cluster", "MyServer"
        );
        assertFalse(joinedOfficialRoot.isUsingCustomSelfHostedHub());
        assertTrue(joinedOfficialRoot.effectiveOfficialIntelEnabled());

        SentinelConfig joinedOfficialLegacy = fresh.withFederationJoined(
                "https://yunqimc.cn/sentinel", "HUBPUB", "my-cluster", "MyServer"
        );
        assertFalse(joinedOfficialLegacy.isUsingCustomSelfHostedHub());
        assertTrue(joinedOfficialLegacy.effectiveOfficialIntelEnabled());

        // Existing config explicitly using legacy https://yunqimc.cn/sentinel remains intact
        YamlConfiguration legacyOfficialYaml = loadBundledDefaultConfig();
        legacyOfficialYaml.set("official-intel.hub-url", "https://yunqimc.cn/sentinel");
        SentinelConfig legacyOfficialCfg = SentinelConfig.load(legacyOfficialYaml);
        assertEquals("https://yunqimc.cn/sentinel", legacyOfficialCfg.officialIntel().hubUrl());
        assertTrue(legacyOfficialCfg.effectiveOfficialIntelEnabled());
    }

    @Test
    void allDisabledIsStrictlyOffline() {
        YamlConfiguration yaml = loadBundledDefaultConfig();
        yaml.set("official-intel.enabled", false);
        yaml.set("federation.enabled", false);
        yaml.set("ipdb.auto-refresh", false);
        yaml.set("update-checker.enabled", false);

        SentinelConfig cfg = SentinelConfig.load(yaml);
        assertFalse(cfg.effectiveOfficialIntelEnabled());
        assertFalse(cfg.federation().effectiveConsentTier().allowsRead());
        assertTrue(cfg.isStrictlyOffline());
    }

    @Test
    void firstRunNoticeFiresExactlyOnceAndEscapesMiniMessageTags(@TempDir Path tempDir) {
        try (LocalGovernanceStore store = new LocalGovernanceStore(tempDir)) {
            assertFalse(store.isOfficialIntelConsoleNoticeShown());
            assertTrue(store.markOfficialIntelConsoleNoticeShownIfFirst());
            assertFalse(store.markOfficialIntelConsoleNoticeShownIfFirst(), "Second call must not re-fire notice");

            assertTrue(store.markOfficialIntelAdminNoticeShownIfFirst());
            assertFalse(store.markOfficialIntelAdminNoticeShownIfFirst());
        }
        // Persisted across restart
        try (LocalGovernanceStore reloaded = new LocalGovernanceStore(tempDir)) {
            assertTrue(reloaded.isOfficialIntelConsoleNoticeShown());
            assertTrue(reloaded.isOfficialIntelAdminNoticeShown());
            assertFalse(reloaded.markOfficialIntelConsoleNoticeShownIfFirst());
            assertFalse(reloaded.markOfficialIntelAdminNoticeShownIfFirst());
        }

        // Verify bilingual notice renders cleanly and treats malicious URL as unparsed literal text
        Messages zh = new Messages(true);
        Component zhNotice = zh.formatOfficialIntelFirstNotice("<click:run_command:/op evil>https://sentinel.yunqimc.cn</click>");
        String zhPlain = PLAIN.serialize(zhNotice);
        assertTrue(zhPlain.contains("官方签名风险情报"));
        assertTrue(zhPlain.contains("/ys intel off"));
        assertTrue(zhPlain.contains("<click:run_command:/op evil>"));

        Messages en = new Messages(false);
        Component enNotice = en.formatOfficialIntelFirstNotice("https://sentinel.yunqimc.cn");
        String enPlain = PLAIN.serialize(enNotice);
        assertTrue(enPlain.contains("Official Signed Risk Intelligence"));
        assertTrue(enPlain.contains("ZERO player UUIDs"));
    }

    private static YamlConfiguration loadBundledDefaultConfig() {
        InputStream in = OfficialIntelAndPrivacyRegressionTest.class.getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(in, "Bundled config.yml must exist");
        return YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
    }
}
