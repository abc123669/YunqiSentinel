package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.risk.AdminAbuseDetector;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class AnomalyShieldDecisionTest {

    private static SentinelConfig config(boolean brakeEnabled, boolean auto) {
        InputStream in = AnomalyShieldDecisionTest.class.getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(in);
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
        yaml.set("emergency-brake.enabled", brakeEnabled);
        yaml.set("emergency-brake.auto-quarantine-actor", true);
        if (auto) yaml.set("emergency-brake.allow-account-quarantine", true);
        else yaml.set("emergency-brake.allow-account-quarantine", null);
        return SentinelConfig.load(yaml);
    }

    private static final PlayerIdentity ACTOR = PlayerIdentity.online("44444444-4444-4444-8444-444444444444", "Actor");
    private static final long SEED = 20270101L;
    private final AtomicLong now = new AtomicLong(1_700_000_000_000L);
    private final AtomicInteger quarantines = new AtomicInteger();
    private double mspt;

    private AnomalyShieldService service(Path dir, SentinelConfig config) {
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneId.of("UTC"); }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return Instant.ofEpochMilli(now.get()); }
        };
        return new AnomalyShieldService(() -> config, new AdminAbuseDetector(), null,
                Ed25519KeyManager.loadOrGenerate(dir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()),
                () -> mspt, null, null, (a,p,r,d) -> quarantines.incrementAndGet(), null, clock,
                ignored -> {}); // tick decisions only; signing is covered by AnomalyShieldServiceTest
    }

    @Test void labeledWindows(@TempDir Path dir) {
        var random = new java.util.Random(SEED);
        var shield = service(dir, config(true, true));
        int negatives = 0, positives = 0, fp = 0, fn = 0, probes = 0, leaks = 0, duplicate = 0;
        var destructive = CommandSanitizer.parse("/minecraft:fill ~ ~ ~ ~8 ~8 ~8 minecraft:tnt");
        for (int i = 0; i < 12000; i++) {
            shield.clearWindow(ACTOR.canonicalKey());
            quarantines.set(0);
            mspt = random.nextBoolean() ? 8 + random.nextDouble() * 25 : 55 + random.nextDouble() * 100;
            boolean staff = random.nextBoolean();
            int label = i % 6;
            IncidentCategory expected = switch (label) {
                case 3 -> IncidentCategory.TNT_ABUSE;
                case 4 -> IncidentCategory.NPC_ENTITY_STORM;
                case 5 -> IncidentCategory.ADMIN_POWER_ABUSE;
                default -> IncidentCategory.OTHER;
            };
            int n = switch (label) {
                case 0 -> 12; // ordinary priming + six takes
                case 1 -> 20 + random.nextInt(45); // sorting + haste mining
                case 2 -> 10 + random.nextInt(25); // staff raid response
                case 3 -> 24 + random.nextInt(32);
                case 4 -> 30 + random.nextInt(60);
                default -> 4 + random.nextInt(8);
            };
            boolean flagged = false, stopped = false;
            for (int j = 0; j < n; j++) {
                now.addAndGet(random.nextInt(9500 / n));
                var out = switch (label) {
                    case 0, 3 -> shield.recordTntActivity(ACTOR, staff, "w", j, 64, 0, 1);
                    case 1 -> shield.recordContainerTake(ACTOR, staff, "w", j % 6, 64, 0);
                    case 2 -> shield.recordNormalModerationCommand(ACTOR, true, "w", j, 64, 0);
                    case 4 -> shield.recordNpcOrEntitySpawn(ACTOR, staff, "w", j, 64, 0, 1);
                    default -> SecurityEventListener.destructiveCommand(destructive, j, 64, 0)
                            ? shield.recordDangerousCommand(ACTOR, true, "w", j, 64, 0)
                            : shield.recordNormalModerationCommand(ACTOR, true, "w", j, 64, 0);
                };
                flagged |= acted(out);
                stopped |= out.alertEmitted() && out.brakeTriggered() && out.actorQuarantined()
                        && out.alert().category() == expected && out.alert().eventCount() == j + 1;
                if (label == 0 && j < 6) flagged |= acted(shield.recordContainerTake(ACTOR, staff, "w", j, 64, 0));
            }
            if (label == 1) flagged |= acted(shield.recordBlockBreak(ACTOR, staff, "w", 0, 64, 0, 100 + random.nextInt(111)));
            if (expected == IncidentCategory.OTHER) {
                negatives++;
                if (flagged || quarantines.get() != 0 || shield.isBrakeActiveFor(ACTOR.canonicalKey())) fp++;
            } else {
                positives++;
                if (!stopped || quarantines.get() == 0) fn++;
                int before = quarantines.get();
                for (var probe : List.of(shield.recordNormalModerationCommand(ACTOR, true, "w", 0, 64, 0),
                        shield.recordBlockBreak(ACTOR, staff, "w", 0, 64, 0, 1),
                        shield.recordContainerTake(ACTOR, staff, "w", 0, 64, 0),
                        label == 3 ? shield.recordNpcOrEntitySpawn(ACTOR, staff, "w", 0, 64, 0, 1)
                                : shield.recordTntActivity(ACTOR, staff, "w", 0, 64, 0, 1))) {
                    probes++;
                    if (acted(probe)) leaks++;
                }
                if (before > 1 || quarantines.get() != before) duplicate++;
            }
        }
        System.out.printf("seed=%d FP=%d/%d negative windows FN=%d/%d positive windows cross=%d/%d probes%n",
                SEED, fp, negatives, fn, positives, leaks, probes);
        assertEquals(6000, negatives);
        assertEquals(6000, positives);
        assertEquals(24000, probes);
        assertEquals(0, fp);
        assertEquals(0, fn);
        assertEquals(0, leaks);
        assertEquals(0, duplicate, "no repeated quarantine for one burst");
    }

    private static boolean acted(AnomalyShieldService.AnomalyOutcome out) {
        return out.anomalous() || out.alertEmitted() || out.brakeTriggered() || out.actorQuarantined();
    }

    @Test void boundaryAndIndependentCooldowns(@TempDir Path dir) {
        var shield = service(dir, config(true, false));
        assertFalse(acted(shield.recordTntActivity(ACTOR, false, "w", 0, 64, 0, 19)));
        now.addAndGet(10001);
        assertFalse(acted(shield.recordTntActivity(ACTOR, false, "w", 0, 64, 0, 1)));
        assertTrue(shield.recordTntActivity(ACTOR, false, "w", 0, 64, 0, 19).brakeTriggered());
        assertFalse(acted(shield.recordDangerousCommand(ACTOR, true, "w", 0, 64, 0)));
        var npc = shield.recordNpcOrEntitySpawn(ACTOR, false, "w", 0, 64, 0, 30);
        assertTrue(npc.alertEmitted() && npc.brakeTriggered());
        assertEquals(IncidentCategory.NPC_ENTITY_STORM, npc.alert().category());
        assertEquals(0, quarantines.get());
        now.addAndGet(300000);
        assertFalse(shield.isBrakeActiveFor(ACTOR.canonicalKey()));
    }

    @Test void disabledBrakeAndWeakCountsNeverQuarantine(@TempDir Path dir) {
        mspt = 180;
        var monitor = service(dir, config(false, true));
        var out = monitor.recordNpcOrEntitySpawn(ACTOR, true, "w", 0, 64, 0, 100);
        assertTrue(out.alertEmitted());
        assertFalse(out.brakeTriggered());
        assertFalse(monitor.isBrakeActiveFor(ACTOR.canonicalKey()));
        var enabled = service(dir, config(true, true));
        assertFalse(acted(enabled.recordNpcOrEntitySpawn(ACTOR, true, "w", 0, 64, 0, 18)));
        assertFalse(acted(enabled.recordTntActivity(ACTOR, true, "w", 0, 64, 0, 12)));
        var review = enabled.recordBlockBreak(ACTOR, true, "w", 0, 64, 0, 500);
        assertFalse(review.brakeTriggered());
        assertFalse(enabled.isBrakeActiveFor(ACTOR.canonicalKey()));
        assertEquals(0, quarantines.get());
    }

    @Test void listenerEvidenceGates() {
        for (var cause : org.bukkit.event.block.TNTPrimeEvent.PrimeCause.values()) {
            assertEquals(Set.of("PLAYER", "PROJECTILE").contains(cause.name()), SecurityEventListener.directPrime(cause));
        }
        for (String command : List.of("/tp A B", "/lp user A info", "/give A stone", "/whitelist list",
                "/kill @e[type=item]", "/fill ~ ~ ~ ~1 ~1 ~1 stone", "/npc list", "/deop A")) {
            assertFalse(SecurityEventListener.destructiveCommand(CommandSanitizer.parse(command), 0, 64, 0), command);
        }
        for (String command : List.of("/minecraft:kill @a", "/fill ~ ~ ~ ~8 ~8 ~8 tnt", "/summon minecraft:tnt")) {
            assertTrue(SecurityEventListener.destructiveCommand(CommandSanitizer.parse(command), 0, 64, 0), command);
        }
    }
}
