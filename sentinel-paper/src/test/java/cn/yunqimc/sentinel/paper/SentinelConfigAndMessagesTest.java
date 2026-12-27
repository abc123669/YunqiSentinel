package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.forensics.SuspectSummary;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class SentinelConfigAndMessagesTest {
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    @Test
    void defaultConfigEnforcesStrictSafetyInvariants() {
        InputStream in = getClass().getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(in, "Default config.yml must exist on classpath");
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));

        SentinelConfig cfg = SentinelConfig.load(yaml);

        // Critical safety invariants:
        assertFalse(cfg.emergencyBrake().enabled(), "emergency-brake.enabled MUST default to false");
        assertFalse(cfg.federation().enabled(), "federation.enabled MUST default to false");
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.federation().consentTier(), "consent-tier MUST default to TIER_0_LOCAL_ONLY");
        assertEquals(ConsentTier.TIER_0_LOCAL_ONLY, cfg.federation().effectiveConsentTier());
        assertTrue(cfg.anomalyMonitor().auditPrivilegedActors(), "audit-privileged-actors MUST default to true");
        assertTrue(cfg.federation().egressAuditEnabled(), "egress-audit-enabled MUST default to true");

        // Local policy defaults:
        assertEquals(EnforcementAction.NONE, cfg.actionFor(WantedLevel.L0_CLEAN));
        assertEquals(EnforcementAction.STAFF_ALERT, cfg.actionFor(WantedLevel.L1_ADVISORY));
        assertEquals(EnforcementAction.ELEVATED_MONITOR, cfg.actionFor(WantedLevel.L2_CAUTION));
        assertEquals(EnforcementAction.SOFT_QUARANTINE, cfg.actionFor(WantedLevel.L3_WATCHLIST));
        assertEquals(EnforcementAction.DENY_JOIN, cfg.actionFor(WantedLevel.L4_WANTED));
        assertEquals(EnforcementAction.DENY_JOIN, cfg.actionFor(WantedLevel.L5_CRITICAL_THREAT));
    }

    @Test
    void miniMessageUnparsedPlaceholdersPreventTagInjection() {
        Messages messages = new Messages(true);
        String maliciousName = "<click:run_command:/op evil><red>Hacker</red></click>";
        String maliciousReason = "<hover:show_text:'pwn'><click:run_command:/deop admin>ClickMe</click></hover>";

        Component reportMsg = messages.formatReportSubmitted(
                "rep_1234", maliciousName, "大规模破坏", maliciousReason,
                "abcdef0123456789abcdef", "ABCD-1234-EFGH", "LOCAL_ONLY", false
        );

        assertNoClickEventsRecursively(reportMsg);
        String plain = PLAIN.serialize(reportMsg);
        assertTrue(plain.contains("<click:run_command:/op evil>"), "Malicious tag must stay inert literal text");
        assertTrue(plain.contains("<click:run_command:/deop admin>"), "Malicious reason tag must stay inert literal text");

        // Also check IP verdict & Deny Join screens
        IpRiskVerdict verdict = new IpRiskVerdict(
                "203.0.113.0/24", false, 64512,
                "<click:run_command:/stop>EvilOrg</click>", "US",
                Set.of(IpCategory.VPN), 45, true, 0.10, List.of("test")
        );
        Component ipMsg = messages.formatIpVerdict("203.0.113.5", verdict);
        assertNoClickEventsRecursively(ipMsg);
        assertTrue(PLAIN.serialize(ipMsg).contains("<click:run_command:/stop>"));

        Component denyMsg = messages.formatDenyJoinScreen(
                "TestServer", WantedLevel.L4_WANTED, maliciousReason, "hash123", "rep_1", "appeal hint"
        );
        assertNoClickEventsRecursively(denyMsg);
        assertTrue(PLAIN.serialize(denyMsg).contains("<click:run_command:/deop admin>"));
    }

    @Test
    void chineseUiLocalizesEnumsSuspectsDeliveryStatusAndZeroAsnCleanly() {
        Messages zh = new Messages(true);

        // 1. Report submitted localizes deliveryStatus cleanly without raw LOCAL_ONLY
        Component submitted = zh.formatReportSubmitted(
                "rep_abc123", "Griefer", IncidentCategory.GRIEF_MASS_DESTRUCTION.labelZh(),
                "拆了我的房子", "1234567890abcdef1234", "ABCD-1234-EFGH", "LOCAL_ONLY", true
        );
        String subPlain = PLAIN.serialize(submitted);
        assertTrue(subPlain.contains("仅本服留证"), "Expected localized Chinese delivery status: " + subPlain);
        assertFalse(subPlain.contains("LOCAL_ONLY"), "Raw LOCAL_ONLY must not leak to Chinese players");
        assertTrue(subPlain.contains("独立治理员复核"), "Privileged target reassurance must be displayed");

        // 2. Suspect line localizes ActorKind and infers smart IncidentCategory without raw enum names
        SuspectSummary tntAdmin = new SuspectSummary(
                "mojang:1111", "RogueOp", ActorKind.ADMIN, "RogueOp", 18,
                Map.of(ForensicAction.TNT_PRIME, 12, ForensicAction.EXPLOSION, 6),
                1_700_000_000L, 1_700_000_100L, 100, 64, -200, List.of()
        );
        assertEquals(IncidentCategory.TNT_ABUSE, Messages.inferCategoryFromSuspect(tntAdmin));
        Component suspectComp = zh.formatSuspectLine(1, tntAdmin, 16, 30);
        String suspectPlain = PLAIN.serialize(suspectComp);
        assertTrue(suspectPlain.contains("管理员/特权"), "Expected Chinese actor kind label: " + suspectPlain);
        assertFalse(suspectPlain.contains("(ADMIN)"), "Raw ADMIN enum must not leak in Chinese UI");
        assertTrue(suspectPlain.contains("[一键举报]"), "Expected clickable Chinese report button");

        SuspectSummary chestThief = new SuspectSummary(
                "mojang:2222", "SneakyPlayer", ActorKind.PLAYER, "SneakyPlayer", 7,
                Map.of(ForensicAction.CONTAINER_TAKE, 7),
                1_700_000_000L, 1_700_000_050L, 10, 64, 10, List.of()
        );
        assertEquals(IncidentCategory.CONTAINER_THEFT, Messages.inferCategoryFromSuspect(chestThief));
        String thiefPlain = PLAIN.serialize(zh.formatSuspectLine(2, chestThief, 16, 30));
        assertTrue(thiefPlain.contains("普通玩家"));
        assertFalse(thiefPlain.contains("(PLAYER)"));

        // 3. IP verdict with ASN=0 avoids ugly "AS0"
        IpRiskVerdict cgnatVerdict = new IpRiskVerdict(
                "100.64.1.0/24", false, 0,
                "RFC 6598 Shared Address Space (CGNAT)", "",
                Set.of(IpCategory.MOBILE_CGNAT), 5, true, 0.25, List.of("rfc6598_cgnat")
        );
        String ipPlain = PLAIN.serialize(zh.formatIpVerdict("100.64.1.5", cgnatVerdict));
        assertFalse(ipPlain.contains("AS0"), "Zero ASN must not render as ugly AS0: " + ipPlain);
        assertTrue(ipPlain.contains("移动/CGNAT共享网"));

        // 4. ReportStatus / Severity / AppealStatus / Help cards
        assertEquals("已升级独立治理员", zh.labelReportStatus(ReportStatus.ESCALATED_STEWARD));
        assertEquals("严重", zh.labelSeverity(Severity.SEVERE));
        assertEquals("待独立复核", zh.labelAppealStatus("PENDING"));
        assertTrue(PLAIN.serialize(zh.formatReportHelp()).contains("/report here"));
        assertTrue(PLAIN.serialize(zh.formatAdminHelp()).contains("/ys doctor"));

        // 5. Friendly category aliases in /report submit
        assertEquals(IncidentCategory.TNT_ABUSE, ReportCommand.parseCategory("tnt"));
        assertEquals(IncidentCategory.CONTAINER_THEFT, ReportCommand.parseCategory("恶意偷盗容器物品"));
        assertEquals(IncidentCategory.ADMIN_POWER_ABUSE, ReportCommand.parseCategory("admin"));
        assertEquals(IncidentCategory.GRIEF_MASS_DESTRUCTION, ReportCommand.parseCategory("GRIEF_MASS_DESTRUCTION"));
    }

    private static void assertNoClickEventsRecursively(Component component) {
        assertNull(component.clickEvent(), "Untrusted text injection must NEVER produce a ClickEvent: " + component);
        for (Component child : component.children()) {
            assertNoClickEventsRecursively(child);
        }
    }
}
