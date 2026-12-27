package cn.yunqimc.sentinel.paper;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class CommandSanitizerTest {

    @Test
    void normalizesLeadingSlashAndNamespacePrefixes() {
        assertEquals("op", CommandSanitizer.normalizeRoot("/minecraft:op Steve"));
        assertEquals("pl", CommandSanitizer.normalizeRoot("/bukkit:pl"));
        assertEquals("/set", CommandSanitizer.normalizeRoot("/worldedit:/set tnt"));
        assertEquals("/set", CommandSanitizer.normalizeRoot("//set tnt"));
        assertEquals("lp", CommandSanitizer.normalizeRoot("/luckperms:lp user Steve permission set *"));
        assertEquals("npc", CommandSanitizer.normalizeRoot("/citizens:npc create LagBot"));
        assertEquals("op", CommandSanitizer.normalizeRoot("minecraft:op Steve"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/msg Alice secret chat",
            "/tell Bob hi there",
            "/w Charlie hello",
            "/r thanks",
            "/reply Dave sure thing",
            "/whisper Dave private note",
            "/pm Alice private message",
            "/dm Bob direct message",
            "/emsg Alice essentials msg",
            "/epm Bob essentials pm",
            "/edm Charlie essentials dm",
            "/mail send Alice private mail",
            "/email add alice@example.com",
            "/party secret party coords",
            "/p lets meet at base",
            "/pc party chat message",
            "/guild guild treasury coords",
            "/g guild chat secret",
            "/gc guild chat alias",
            "/clan clan chat secret",
            "/minecraft:msg Alice hi",
            "/minecraft:tell Bob secret",
            "/essentials:whisper Eve hi",
            "/essentials:epm Eve secret",
            "/parties:p secret party msg",
            "/login SuperSecretPass123",
            "/l MyPassword!",
            "/register Pass123 Pass123",
            "/reg Pass123 Pass123",
            "/changepassword OldPass NewPass",
            "/cp OldPass NewPass",
            "/changepass OldPass NewPass",
            "/unreg MySecretPass",
            "/authme changepassword Old New",
            "/authme:login MySecretPassword",
            "/authme:register P1 P1",
            "/authme:cp OldPass NewPass"
    })
    void strictlyIgnoresPrivateChatAndAuthCommands(String rawCommand) {
        assertTrue(CommandSanitizer.isPrivateCommand(rawCommand), "Expected private command to be ignored: " + rawCommand);
        CommandSanitizer.ParsedCommand parsed = CommandSanitizer.parse(rawCommand);
        assertTrue(parsed.isPrivate());
        assertEquals(CommandSanitizer.CommandClass.PRIVATE_IGNORED, parsed.commandClass());
        assertEquals("", parsed.normalizedCommandLine(), "Private command arguments must NEVER leak into normalizedCommandLine");
    }

    @Test
    void distinguishesDangerousCommandsFromNormalStaffModeration() {
        CommandSanitizer.ParsedCommand op = CommandSanitizer.parse("/minecraft:op Griefer");
        assertEquals(CommandSanitizer.CommandClass.DANGEROUS, op.commandClass());
        assertTrue(op.isPermissionCommand());
        assertEquals("op Griefer", op.normalizedCommandLine());

        CommandSanitizer.ParsedCommand weSet = CommandSanitizer.parse("/worldedit:/set minecraft:tnt");
        assertEquals(CommandSanitizer.CommandClass.DANGEROUS, weSet.commandClass());
        assertEquals("/set", weSet.normalizedRoot());

        CommandSanitizer.ParsedCommand npc = CommandSanitizer.parse("/npc create Bot");
        assertEquals(CommandSanitizer.CommandClass.DANGEROUS, npc.commandClass());

        for (String modCmd : new String[]{"/ban Griefer griefing", "/kick Troll spam", "/mute Spammer 10m", "/tp Alice Bob"}) {
            CommandSanitizer.ParsedCommand parsed = CommandSanitizer.parse(modCmd);
            assertEquals(CommandSanitizer.CommandClass.NORMAL_MODERATION, parsed.commandClass(), "Expected normal moderation: " + modCmd);
            assertFalse(parsed.isPrivate());
        }
    }

    @Test
    void redactsEnrollmentTokensFromYsJoinCommandsBeforeForensics() {
        CommandSanitizer.ParsedCommand ysJoin = CommandSanitizer.parse(
                "/ys join http://127.0.0.1:18080 ys_enr_SUPERSECRET123 cluster-prod"
        );
        assertFalse(ysJoin.isPrivate());
        assertEquals("ys", ysJoin.normalizedRoot());
        assertEquals("ys join http://127.0.0.1:18080 [REDACTED] cluster-prod", ysJoin.normalizedCommandLine());
        assertFalse(ysJoin.normalizedCommandLine().contains("ys_enr_SUPERSECRET123"));

        CommandSanitizer.ParsedCommand fullAlias = CommandSanitizer.parse(
                "/yunqisentinel join https://hub.yunqimc.cn enr_secret_456"
        );
        assertEquals("yunqisentinel join https://hub.yunqimc.cn [REDACTED]", fullAlias.normalizedCommandLine());
        assertFalse(fullAlias.normalizedCommandLine().contains("enr_secret_456"));

        CommandSanitizer.ParsedCommand sentinelAlias = CommandSanitizer.parse(
                "/sentinel   join   http://hub:18080   enr_789_secret   my-cluster"
        );
        assertEquals("sentinel join http://hub:18080 [REDACTED] my-cluster", sentinelAlias.normalizedCommandLine());
        assertFalse(sentinelAlias.normalizedCommandLine().contains("enr_789_secret"));

        CommandSanitizer.ParsedCommand namespaced = CommandSanitizer.parse(
                "/yunqisentinel:ys join http://127.0.0.1:18080 enr_NAMESPACED_SECRET"
        );
        assertEquals("ys join http://127.0.0.1:18080 [REDACTED]", namespaced.normalizedCommandLine());
        assertFalse(namespaced.normalizedCommandLine().contains("enr_NAMESPACED_SECRET"));

        CommandSanitizer.ParsedCommand bareToken = CommandSanitizer.parse("/ys join ACCIDENTAL_BARE_TOKEN");
        assertEquals("ys join [REDACTED]", bareToken.normalizedCommandLine());
        assertFalse(bareToken.normalizedCommandLine().contains("ACCIDENTAL_BARE_TOKEN"));
    }

    @Test
    void redactsAppealTokensFromReportAppealCommandsBeforeForensics() {
        CommandSanitizer.ParsedCommand reportAppeal = CommandSanitizer.parse(
                "/report appeal rep_12345678 ABCD-EFGH-2345 I was wrongly accused by a troll"
        );
        assertFalse(reportAppeal.isPrivate());
        assertEquals("report", reportAppeal.normalizedRoot());
        assertEquals(
                "report appeal rep_12345678 [REDACTED] I was wrongly accused by a troll",
                reportAppeal.normalizedCommandLine()
        );
        assertFalse(reportAppeal.normalizedCommandLine().contains("ABCD-EFGH-2345"));

        CommandSanitizer.ParsedCommand aliasAppeal = CommandSanitizer.parse(
                "/ysreport appeal rep_99999999 WXYZ-9876-QRST please review forensic logs"
        );
        assertEquals(
                "ysreport appeal rep_99999999 [REDACTED] please review forensic logs",
                aliasAppeal.normalizedCommandLine()
        );
        assertFalse(aliasAppeal.normalizedCommandLine().contains("WXYZ-9876-QRST"));

        CommandSanitizer.ParsedCommand namespacedAppeal = CommandSanitizer.parse(
                "/yunqisentinel:report appeal rep_42 SECRET-APPEAL-TOKEN " + "x".repeat(300)
        );
        assertTrue(namespacedAppeal.normalizedCommandLine().startsWith("report appeal rep_42 [REDACTED] "));
        assertFalse(namespacedAppeal.normalizedCommandLine().contains("SECRET-APPEAL-TOKEN"));
    }
}
