package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.forensics.ForensicConfig;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.forensics.SuspectSummary;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies Paper 1.21.x + Folia plugin descriptor declarations, vanilla /fill & /clone
 * remote AABB bulk-edit parsing + forensic attribution, and mod/plugin command coverage.
 */
final class ModCompatibilityAndBulkEditTest {

    @Test
    void pluginYmlDeclaresFoliaSupportAndAllExpectedSoftDepends() {
        InputStream in = getClass().getClassLoader().getResourceAsStream("plugin.yml");
        assertNotNull(in, "plugin.yml must be present on classpath");
        YamlConfiguration yml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));

        assertTrue(yml.getBoolean("folia-supported"), "plugin.yml must declare folia-supported: true");
        List<String> softdepend = yml.getStringList("softdepend");
        assertTrue(softdepend.containsAll(List.of(
                "LuckPerms", "WorldEdit", "FastAsyncWorldEdit", "Citizens", "Floodgate", "Geyser-Spigot"
        )), "Expected all ecosystem softdepends in plugin.yml, got: " + softdepend);
    }

    @Test
    void parsesVanillaFillAndCloneCommandsIntoExactAabbAndSurfacesRemoteAdminInReportHere(@TempDir Path tmp) throws Exception {
        // 1. Absolute /fill with blockstate brackets
        SecurityEventListener.BulkEditBounds fillAbs = SecurityEventListener
                .parseVanillaBulkEditCommand("fill 200 60 200 230 80 230 minecraft:air[keep]", 0, 100, 0)
                .orElseThrow();
        assertEquals(200, fillAbs.minX());
        assertEquals(60, fillAbs.minY());
        assertEquals(200, fillAbs.minZ());
        assertEquals(230, fillAbs.maxX());
        assertEquals(80, fillAbs.maxY());
        assertEquals(230, fillAbs.maxZ());
        assertEquals(31 * 21 * 31, fillAbs.volume());
        assertEquals("minecraft:air", fillAbs.subject());

        // 2. Relative ~ coordinates on /fill
        SecurityEventListener.BulkEditBounds fillRel = SecurityEventListener
                .parseVanillaBulkEditCommand("fill ~-5 ~ ~-5 ~5 ~10 ~5 minecraft:tnt", 100, 64, -50)
                .orElseThrow();
        assertEquals(95, fillRel.minX());
        assertEquals(105, fillRel.maxX());
        assertEquals(64, fillRel.minY());
        assertEquals(74, fillRel.maxY());
        assertEquals(-55, fillRel.minZ());
        assertEquals(-45, fillRel.maxZ());
        assertEquals(11 * 11 * 11, fillRel.volume());
        assertEquals("minecraft:tnt", fillRel.subject());

        // 3. /clone destination AABB
        SecurityEventListener.BulkEditBounds cloneBounds = SecurityEventListener
                .parseVanillaBulkEditCommand("clone 10 60 10 20 70 20 100 60 100 replace", 0, 64, 0)
                .orElseThrow();
        assertEquals(100, cloneBounds.minX());
        assertEquals(110, cloneBounds.maxX());
        assertEquals(60, cloneBounds.minY());
        assertEquals(70, cloneBounds.maxY());
        assertEquals(100, cloneBounds.minZ());
        assertEquals(110, cloneBounds.maxZ());
        assertEquals(11 * 11 * 11, cloneBounds.volume());
        assertEquals("minecraft:clone", cloneBounds.subject());

        // 4. Local caret ^ coords and malformed inputs safely return empty (never throw!)
        assertEquals(Optional.empty(), SecurityEventListener.parseVanillaBulkEditCommand("fill ^ ^ ^ ^5 ^5 ^5 stone", 0, 64, 0));
        assertEquals(Optional.empty(), SecurityEventListener.parseVanillaBulkEditCommand("fill bad args", 0, 64, 0));
        assertEquals(Optional.empty(), SecurityEventListener.parseVanillaBulkEditCommand("op Steve", 0, 64, 0));

        // 5. End-to-end: Admin stands at (0, 100, 0) and runs /fill erasing victim's house at (200..230, 60..80, 200..230).
        //    Victim runs /report here at (215, 64, 215) 15 days later -> finds RemoteFillAdmin!
        long t0 = Instant.parse("2026-12-10T12:00:00Z").getEpochSecond();
        long now = t0 + 14L * 86_400L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC));
        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            engine.recordAdminCommand(t0, "world", 0, 100, 0,
                    "mojang:remote-admin", "RemoteFillAdmin", ActorKind.ADMIN,
                    "fill 200 60 200 230 80 230 minecraft:air");
            engine.recordBulkEdit(t0, "world",
                    fillAbs.minX(), fillAbs.minY(), fillAbs.minZ(),
                    fillAbs.maxX(), fillAbs.maxY(), fillAbs.maxZ(),
                    "mojang:remote-admin", "RemoteFillAdmin", ActorKind.ADMIN,
                    fillAbs.subject(), fillAbs.volume(), "fill 200 60 200 230 80 230 minecraft:air");
            engine.flushNow();

            List<SuspectSummary> suspects = engine.findNearbySuspects("world", 215, 64, 215, 16, 15, 5);
            assertEquals(1, suspects.size());
            assertEquals("RemoteFillAdmin", suspects.get(0).actorName());
            assertEquals(ActorKind.ADMIN, suspects.get(0).actorKind());
            assertEquals(fillAbs.volume(), suspects.get(0).actionBreakdown().get(ForensicAction.BULK_EDIT));
        }
    }

    @Test
    void commandSanitizerCoversWorldEditFaweLuckPermsCitizensAndMannequin() {
        for (String cmd : new String[]{
                "//set minecraft:tnt",
                "/worldedit:/replace stone air",
                "/fastasyncworldedit:/paste",
                "/lp user Griefer parent add admin",
                "/luckperms:lp group default permission set *",
                "/npc create SpamBot",
                "/citizens:npc spawn 1",
                "/mannequin create Fake",
                "/summon minecraft:mannequin ~ ~ ~"
        }) {
            CommandSanitizer.ParsedCommand parsed = CommandSanitizer.parse(cmd);
            assertEquals(CommandSanitizer.CommandClass.DANGEROUS, parsed.commandClass(),
                    "Expected DANGEROUS classification for: " + cmd);
        }
    }
}
