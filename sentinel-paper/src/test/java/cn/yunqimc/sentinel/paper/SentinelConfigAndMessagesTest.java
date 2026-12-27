package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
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

    private static void assertNoClickEventsRecursively(Component component) {
        assertNull(component.clickEvent(), "Untrusted text injection must NEVER produce a ClickEvent: " + component);
        for (Component child : component.children()) {
            assertNoClickEventsRecursively(child);
        }
    }
}
