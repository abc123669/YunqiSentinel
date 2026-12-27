package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VelocityMessagesAndCommandTest {

    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    @Test
    void wantedLevelKickIncludesLevelAppealAndEscapesUntrustedMiniMessageTags() {
        VelocityConfig cfg = new VelocityConfig(
                "edge-1", "cluster-a", "en_US", true, "https://hub.yunqimc.cn",
                ConsentTier.TIER_1_READ_ONLY, "", "", true, true, 4, true, ""
        );
        PlayerIdentity id = PlayerIdentity.online(UUID.randomUUID().toString(), "Evil<red>User");
        String maliciousReason = "<click:run_command:'/op evil'><hover:show_text:'boom'>Corroborated grief</hover></click>";
        RiskProfile profile = new RiskProfile(
                id, 18.0, 84.2, 84.2, 0.0, 0.0, 0.0,
                WantedLevel.L4_WANTED, 3, 2, 1_750_000_000L,
                List.of(maliciousReason)
        );
        EdgePolicyEvaluator.WantedPolicyDecision decision = EdgePolicyEvaluator.evaluateLoginRisk(id, profile, cfg);

        Component kick = VelocityMessages.wantedLevelKick(id.username(), profile, decision, cfg);
        String plain = PLAIN.serialize(kick);

        assertTrue(plain.contains("L4 (High-Severity Wanted)"), "Kick screen must display Wanted Level: " + plain);
        assertTrue(plain.contains("https://hub.yunqimc.cn/#/appeals"), "Kick screen must include hash-routed appeal URL: " + plain);
        assertTrue(plain.contains("Evil<red>User"), "Untrusted tags in username must remain literal: " + plain);
        assertTrue(plain.contains("<click:run_command:"), "Untrusted click tag must NOT be parsed as MiniMessage: " + plain);
        assertNoClickEventRecursive(kick);
    }

    @Test
    void preLoginDropKickRendersInBothChineseAndEnglish() {
        IpRiskVerdict verdict = new IpRiskVerdict(
                "198.51.100.0/24", false, 64512, "DropNet", "XX",
                Set.of(IpCategory.MALICIOUS_DROP), 95, false, 0.20, List.of("spamhaus_drop_v4")
        );

        String zhPlain = PLAIN.serialize(VelocityMessages.preLoginDropKick(verdict, VelocityConfig.defaults()));
        assertTrue(zhPlain.contains("Spamhaus DROP"));
        assertTrue(zhPlain.contains("198.51.100.0/24"));

        VelocityConfig enCfg = new VelocityConfig(
                "edge-1", "cluster-a", "en_US", true, "https://hub.yunqimc.cn/", ConsentTier.TIER_1_READ_ONLY,
                "", "", true, true, 4, true, ""
        );
        String enPlain = PLAIN.serialize(VelocityMessages.preLoginDropKick(verdict, enCfg));
        assertTrue(enPlain.contains("Connection Denied"));
        assertTrue(enPlain.contains("spamhaus_drop_v4"));
        assertTrue(enPlain.contains("https://hub.yunqimc.cn/#/appeals"), "DROP kick must include hash-routed appeal URL: " + enPlain);
    }

    @Test
    void commandTabSuggestionsCoverAllSubcommands() {
        List<String> root = YsProxyCommand.suggestForArgs(new String[]{});
        assertEquals(List.of("status", "intel", "doctor", "ip", "join", "reload", "help"), root);

        assertEquals(List.of("doctor"), YsProxyCommand.suggestForArgs(new String[]{"do"}));
        assertEquals(List.of("refresh"), YsProxyCommand.suggestForArgs(new String[]{"ip", "ref"}));
        assertEquals(List.of("status", "refresh", "on", "off", "reset-pin"),
                YsProxyCommand.suggestForArgs(new String[]{"intel", ""}));
        assertEquals(List.of(), YsProxyCommand.suggestForArgs(new String[]{"status", "extra"}));
    }

    private static void assertNoClickEventRecursive(Component component) {
        assertNull(component.clickEvent(), "Rendered kick screen must not contain injected click events");
        for (Component child : component.children()) {
            assertNoClickEventRecursive(child);
        }
    }
}
