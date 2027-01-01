package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EdgePolicyEvaluatorTest {

    @Test
    void spamhausDropIsHardBlockedWhenEnabledAndWarnOnlyWhenDisabled() {
        IpRiskVerdict dropVerdict = new IpRiskVerdict(
                "198.51.100.0/24",
                false,
                64512,
                "Bulletproof Host",
                "XX",
                Set.of(IpCategory.MALICIOUS_DROP, IpCategory.DATACENTER),
                95,
                false,
                0.20,
                List.of("spamhaus_drop_v4")
        );

        VelocityConfig blockingCfg = VelocityConfig.defaults();
        EdgePolicyEvaluator.IpPolicyDecision deny = EdgePolicyEvaluator.evaluatePreLoginIp(dropVerdict, blockingCfg);
        assertEquals(EdgePolicyEvaluator.IpAction.DENY_HARD, deny.action());
        assertEquals("SPAMHAUS_DROP", deny.reasonCode());
        assertTrue(deny.flaggedCategories().contains(IpCategory.MALICIOUS_DROP));

        VelocityConfig monitorOnlyCfg = new VelocityConfig(
                "edge", "cluster", "zh_CN", false, "", ConsentTier.TIER_0_LOCAL_ONLY,
                "", "", true, false, 4, true, ""
        );
        EdgePolicyEvaluator.IpPolicyDecision warn = EdgePolicyEvaluator.evaluatePreLoginIp(dropVerdict, monitorOnlyCfg);
        assertEquals(EdgePolicyEvaluator.IpAction.STAFF_WARN, warn.action());
        assertEquals("SPAMHAUS_DROP_MONITOR", warn.reasonCode());
    }

    @Test
    void torVpnProxyAndPureDatacenterTriggerStaffWarnOnlyNeverHardDeny() {
        VelocityConfig cfg = VelocityConfig.defaults();

        for (IpCategory cat : List.of(IpCategory.TOR_EXIT, IpCategory.VPN, IpCategory.PROXY, IpCategory.DATACENTER)) {
            IpRiskVerdict verdict = new IpRiskVerdict(
                    "203.0.113.0/24",
                    false,
                    12345,
                    "Sample Provider",
                    "DE",
                    Set.of(cat),
                    cat.baseRisk(),
                    true,
                    cat.evasionMultiplier(),
                    List.of("test_feed")
            );
            EdgePolicyEvaluator.IpPolicyDecision decision = EdgePolicyEvaluator.evaluatePreLoginIp(verdict, cfg);
            assertEquals(EdgePolicyEvaluator.IpAction.STAFF_WARN, decision.action(), "Expected STAFF_WARN for " + cat);
            assertTrue(decision.flaggedCategories().contains(cat));
        }
    }

    @Test
    void cnGameAcceleratorsCloudRelaysAndCgnatAreRespectedEvenWithOverlappingDatacenter() {
        VelocityConfig cfg = VelocityConfig.defaults();

        for (IpCategory protectedCat : List.of(
                IpCategory.GAME_ACCELERATOR,
                IpCategory.CN_CLOUD_RELAY,
                IpCategory.MOBILE_CGNAT
        )) {
            IpRiskVerdict verdict = new IpRiskVerdict(
                    "45.113.192.0/24",
                    false,
                    45090,
                    "Tencent / CN Accelerator",
                    "CN",
                    Set.of(protectedCat, IpCategory.DATACENTER),
                    protectedCat.baseRisk(),
                    true,
                    protectedCat.evasionMultiplier(),
                    List.of("builtin_asn_registry", "x4bnet_dc_v4")
            );
            EdgePolicyEvaluator.IpPolicyDecision decision = EdgePolicyEvaluator.evaluatePreLoginIp(verdict, cfg);
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW, decision.action(),
                    "Protected shared network must not trigger false-positive warn/block: " + protectedCat);
            assertTrue(decision.protectedSharedNetwork());
            assertTrue(decision.flaggedCategories().isEmpty());
        }
    }

    @Test
    void realOfflineIpIntelServiceHandlesTrustedCdnCgnatPrivateAndCustomDrop(@TempDir Path tempDir) {
        VelocityConfig cfg = VelocityConfig.defaults();
        try (IpIntelService ipdb = new IpIntelService(tempDir.resolve("ipdb-cache"))) {
            ipdb.loadFromCacheAndSeed();
            ipdb.addCustomOverride("203.0.114.0/24", IpCategory.MALICIOUS_DROP, "test_drop");
            ipdb.addCustomOverride("2001:db9::/32", IpCategory.TOR_EXIT, "test_tor_v6");

            // RFC 6598 CGNAT -> ALLOW + protected shared network
            IpRiskVerdict cgnat = ipdb.lookup("100.64.12.34");
            EdgePolicyEvaluator.IpPolicyDecision cgnatDec = EdgePolicyEvaluator.evaluatePreLoginIp(cgnat, cfg);
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW, cgnatDec.action());
            assertTrue(cgnatDec.protectedSharedNetwork());

            // Private/loopback IPv4 & IPv6 -> ALLOW
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW,
                    EdgePolicyEvaluator.evaluatePreLoginIp(ipdb.lookup("127.0.0.1"), cfg).action());
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW,
                    EdgePolicyEvaluator.evaluatePreLoginIp(ipdb.lookup("::1"), cfg).action());

            // Cloudflare IPv4 & IPv6 -> TRUSTED_CDN -> ALLOW
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW,
                    EdgePolicyEvaluator.evaluatePreLoginIp(ipdb.lookup("1.1.1.1"), cfg).action());
            assertEquals(EdgePolicyEvaluator.IpAction.ALLOW,
                    EdgePolicyEvaluator.evaluatePreLoginIp(ipdb.lookup("2606:4700:4700::1111"), cfg).action());

            // Custom DROP IPv4 -> DENY_HARD
            assertEquals(EdgePolicyEvaluator.IpAction.DENY_HARD,
                    EdgePolicyEvaluator.evaluatePreLoginIp(ipdb.lookup("203.0.114.42"), cfg).action());

            // Custom Tor IPv6 -> STAFF_WARN
            EdgePolicyEvaluator.IpPolicyDecision torV6 = EdgePolicyEvaluator.evaluatePreLoginIp(
                    ipdb.lookup("2001:db9::1234"), cfg);
            assertEquals(EdgePolicyEvaluator.IpAction.STAFF_WARN, torV6.action());
            assertTrue(torV6.flaggedCategories().contains(IpCategory.TOR_EXIT));
        }
    }

    @Test
    void loginWantedLevelPolicyEnforcesOnlineModeConsentTierAndThresholds() {
        PlayerIdentity onlinePlayer = PlayerIdentity.online(UUID.randomUUID().toString(), "Griefer99");
        PlayerIdentity offlinePlayer = PlayerIdentity.offline("edge-1", UUID.randomUUID().toString(), "CrackedUser");

        VelocityConfig localOnlyCfg = VelocityConfig.strictlyOffline();
        VelocityConfig officialIntelOnlyCfg = VelocityConfig.defaults();
        VelocityConfig fedTier1Cfg = new VelocityConfig(
                "edge-1", "cluster-a", "zh_CN", true, "https://hub.yunqimc.cn",
                ConsentTier.TIER_1_READ_ONLY, "", "", true, true, 4, true, ""
        );
        VelocityConfig strictL5Cfg = new VelocityConfig(
                "edge-1", "cluster-a", "en_US", true, "https://hub.yunqimc.cn",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE, "", "", true, true, 5, true, ""
        );

        RiskProfile l5Profile = sampleProfile(onlinePlayer, WantedLevel.L5_CRITICAL_THREAT, 92.5, 12.0, 4, 3);
        RiskProfile l4Profile = sampleProfile(onlinePlayer, WantedLevel.L4_WANTED, 78.0, 25.0, 3, 2);
        RiskProfile l3Profile = sampleProfile(onlinePlayer, WantedLevel.L3_WATCHLIST, 61.0, 48.0, 2, 2);
        RiskProfile l0Profile = sampleProfile(onlinePlayer, WantedLevel.L0_CLEAN, 0.0, 95.0, 0, 0);

        var renamed = PlayerIdentity.online(onlinePlayer.uuid(), "Renamed");
        var bedrock = new PlayerIdentity(
                IdentityNamespace.BEDROCK_XUID, onlinePlayer.uuid(), "Griefer99", "");
        assertEquals(EdgePolicyEvaluator.WantedAction.DENY_JOIN,
                EdgePolicyEvaluator.evaluateLoginRisk(renamed, l5Profile, fedTier1Cfg).action());
        for (var other : List.of(bedrock, PlayerIdentity.online(UUID.randomUUID().toString(), "Griefer99"))) {
            assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                    EdgePolicyEvaluator.evaluateLoginRisk(other, l5Profile, fedTier1Cfg).action());
        }
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW, EdgePolicyEvaluator.evaluateLoginRisk(
                onlinePlayer, sampleProfile(null, WantedLevel.L5_CRITICAL_THREAT, 95, 10, 5, 3), fedTier1Cfg).action());

        // Strictly local-only (both official intel and federation disabled) -> NEVER denies even L5
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l5Profile, localOnlyCfg).action());

        // Fresh v1.1.0 out-of-the-box official intel enabled -> screens L4/L5 online players while ignoring offline players
        assertEquals(EdgePolicyEvaluator.WantedAction.DENY_JOIN,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l4Profile, officialIntelOnlyCfg).action());
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                EdgePolicyEvaluator.evaluateLoginRisk(offlinePlayer, l5Profile, officialIntelOnlyCfg).action());

        // Offline-mode player -> NEVER denied globally
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                EdgePolicyEvaluator.evaluateLoginRisk(offlinePlayer, l5Profile, fedTier1Cfg).action());

        // Hub offline / unknown profile -> fail-open ALLOW
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, null, fedTier1Cfg).action());

        // Active federation (threshold = 4)
        assertEquals(EdgePolicyEvaluator.WantedAction.ALLOW,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l0Profile, fedTier1Cfg).action());
        assertEquals(EdgePolicyEvaluator.WantedAction.STAFF_WARN,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l3Profile, fedTier1Cfg).action());

        EdgePolicyEvaluator.WantedPolicyDecision l4Dec = EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l4Profile, fedTier1Cfg);
        assertEquals(EdgePolicyEvaluator.WantedAction.DENY_JOIN, l4Dec.action());
        assertEquals(WantedLevel.L4_WANTED, l4Dec.wantedLevel());
        assertEquals(2, l4Dec.corroboratingClusters());

        EdgePolicyEvaluator.WantedPolicyDecision l5Dec = EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l5Profile, fedTier1Cfg);
        assertEquals(EdgePolicyEvaluator.WantedAction.DENY_JOIN, l5Dec.action());
        assertEquals(WantedLevel.L5_CRITICAL_THREAT, l5Dec.wantedLevel());

        // Custom threshold = 5: L4 warns instead of denying; L5 denies
        assertEquals(EdgePolicyEvaluator.WantedAction.STAFF_WARN,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l4Profile, strictL5Cfg).action());
        assertEquals(EdgePolicyEvaluator.WantedAction.DENY_JOIN,
                EdgePolicyEvaluator.evaluateLoginRisk(onlinePlayer, l5Profile, strictL5Cfg).action());
        assertFalse(strictL5Cfg.isChinese());
    }

    private static RiskProfile sampleProfile(
            PlayerIdentity identity,
            WantedLevel level,
            double dynamicRisk,
            double trustScore,
            int strikes,
            int clusters
    ) {
        return new RiskProfile(
                identity,
                trustScore,
                dynamicRisk,
                dynamicRisk,
                0.0,
                0.0,
                0.0,
                level,
                strikes,
                clusters,
                1_750_000_000L,
                List.of("Verified multi-cluster griefing with cryptographic forensics")
        );
    }
}
