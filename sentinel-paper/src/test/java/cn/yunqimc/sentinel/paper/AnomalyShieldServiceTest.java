package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class AnomalyShieldServiceTest {

    private static SentinelConfig loadConfigWithBrake(boolean brakeEnabled) {
        InputStream in = AnomalyShieldServiceTest.class.getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(in);
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
        yaml.set("emergency-brake.enabled", brakeEnabled);
        yaml.set("emergency-brake.allow-account-quarantine", true);
        return SentinelConfig.load(yaml);
    }

    @Test
    void tntStormByPrivilegedAdminAlertsAndSignsBundleWithoutBrakeWhenDefaultOff(@TempDir Path tempDir) throws Exception {
        Ed25519KeyManager.LoadedKeyPair keyPair = Ed25519KeyManager.loadOrGenerate(
                tempDir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()
        );
        AtomicReference<SentinelConfig> cfgRef = new AtomicReference<>(loadConfigWithBrake(false));
        AtomicInteger quarantineCalls = new AtomicInteger();
        AtomicInteger alertCalls = new AtomicInteger();
        AtomicReference<String> prevSha = new AtomicReference<>(CryptoUtils.EMPTY_SHA256_HEX);

        try (ForensicEngine engine = new ForensicEngine(tempDir.resolve("forensics"))) {
            AnomalyShieldService shield = new AnomalyShieldService(
                    cfgRef::get,
                    new AdminAbuseDetector(),
                    () -> engine,
                    keyPair,
                    () -> 24.0,
                    prevSha::get,
                    prevSha::set,
                    (actor, priv, reason, dur) -> quarantineCalls.incrementAndGet(),
                    out -> alertCalls.incrementAndGet(),
                    Clock.systemUTC()
            );

            PlayerIdentity rogueAdmin = PlayerIdentity.online("11111111-1111-4111-8111-111111111111", "RogueAdmin");
            AnomalyShieldService.AnomalyOutcome out = shield.simulateSyntheticAnomaly(
                    AnomalyShieldService.SimulationType.TNT, rogueAdmin, 24, true, "world", 10, 64, 20
            );

            assertTrue(out.anomalous());
            assertTrue(out.alertEmitted());
            assertEquals(1, alertCalls.get());
            assertFalse(out.brakeTriggered(), "Brake MUST NOT trigger when emergency-brake.enabled == false");
            assertFalse(out.actorQuarantined(), "Quarantine MUST NOT trigger when emergency-brake.enabled == false");
            assertEquals(0, quarantineCalls.get());
            assertEquals(IncidentCategory.TNT_ABUSE, out.alert().category());
            assertTrue(out.alert().actorIsPrivileged());

            assertNotNull(out.signedBundle());
            assertTrue(out.signedBundle().targetIsPrivileged());
            assertEquals(EvidenceTier.E1_TELEMETRY, out.signedBundle().evidenceTier());
            EvidenceBundleCrypto.VerificationResult verify = EvidenceBundleCrypto.verifyBundle(
                    out.signedBundle(), keyPair.publicKey()
            );
            assertTrue(verify.valid(), "Signed EvidenceBundle must verify cleanly: " + verify.reason());
        }
    }

    @Test
    void npcStormByPrivilegedAdminTriggersEmergencyBrakeAndQuarantineWhenOptedIn(@TempDir Path tempDir) throws Exception {
        Ed25519KeyManager.LoadedKeyPair keyPair = Ed25519KeyManager.loadOrGenerate(
                tempDir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()
        );
        AtomicReference<SentinelConfig> cfgRef = new AtomicReference<>(loadConfigWithBrake(true));
        AtomicInteger quarantineCalls = new AtomicInteger();
        AtomicReference<String> prevSha = new AtomicReference<>(CryptoUtils.EMPTY_SHA256_HEX);

        try (ForensicEngine engine = new ForensicEngine(tempDir.resolve("forensics"))) {
            AnomalyShieldService shield = new AnomalyShieldService(
                    cfgRef::get,
                    new AdminAbuseDetector(),
                    () -> engine,
                    keyPair,
                    () -> 62.0, // High MSPT lag during NPC storm
                    prevSha::get,
                    prevSha::set,
                    (actor, priv, reason, dur) -> quarantineCalls.incrementAndGet(),
                    out -> {},
                    Clock.systemUTC()
            );

            PlayerIdentity rogueOp = PlayerIdentity.online("22222222-2222-4222-8222-222222222222", "LagOp");
            AnomalyShieldService.AnomalyOutcome out = shield.simulateSyntheticAnomaly(
                    AnomalyShieldService.SimulationType.NPC, rogueOp, 30, true, "world", 100, 70, 100
            );

            assertTrue(out.anomalous());
            assertTrue(out.alertEmitted());
            assertEquals(IncidentCategory.NPC_ENTITY_STORM, out.alert().category());
            assertTrue(out.brakeTriggered(), "Brake MUST trigger when opted in and storm score exceeds threshold");
            assertTrue(out.actorQuarantined(), "Privileged actor MUST be quarantined when quarantine-privileged-actors == true");
            assertEquals(1, quarantineCalls.get());
            assertTrue(shield.isBrakeActiveFor(rogueOp.canonicalKey()));

            // Verify EMERGENCY_BRAKE event was logged to ForensicEngine
            engine.flushNow();
            List<ForensicRecord> brakeRecords = engine.query(new ForensicQuery(
                    "world", 100, 70, 100, 16, null, Set.of(ForensicAction.EMERGENCY_BRAKE),
                    0L, Long.MAX_VALUE, 10, true
            ));
            assertFalse(brakeRecords.isEmpty(), "EMERGENCY_BRAKE forensic record must be persisted");

            EvidenceBundleCrypto.VerificationResult verify = EvidenceBundleCrypto.verifyBundle(
                    out.signedBundle(), keyPair.publicKey()
            );
            assertTrue(verify.valid());
        }
    }

    @Test
    void benignStaffModerationDoesNotTriggerAnomalyOrBrake(@TempDir Path tempDir) {
        Ed25519KeyManager.LoadedKeyPair keyPair = Ed25519KeyManager.loadOrGenerate(
                tempDir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()
        );
        AtomicReference<SentinelConfig> cfgRef = new AtomicReference<>(loadConfigWithBrake(true));
        AtomicInteger alertCalls = new AtomicInteger();

        AnomalyShieldService shield = new AnomalyShieldService(
                cfgRef::get,
                new AdminAbuseDetector(),
                () -> null,
                keyPair,
                () -> 18.0,
                () -> CryptoUtils.EMPTY_SHA256_HEX,
                ignored -> {},
                (a, p, r, d) -> {},
                out -> alertCalls.incrementAndGet(),
                Clock.systemUTC()
        );

        PlayerIdentity goodMod = PlayerIdentity.online("33333333-3333-4333-8333-333333333333", "GoodModerator");
        AnomalyShieldService.AnomalyOutcome out = shield.recordNormalModerationCommand(goodMod, true, "world", 0, 64, 0);
        assertFalse(out.anomalous());
        assertTrue(out.assessment().looksLikeNormalModeration());
        assertFalse(out.brakeTriggered());
        assertEquals(0, alertCalls.get());
    }

    @Test
    void offloadsBundleSigningAndAlertDeliveryToAsyncExecutorWithoutBlockingTickThread(@TempDir Path tempDir) throws Exception {
        Ed25519KeyManager.LoadedKeyPair keyPair = Ed25519KeyManager.loadOrGenerate(
                tempDir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()
        );
        AtomicReference<SentinelConfig> cfgRef = new AtomicReference<>(loadConfigWithBrake(true));
        List<Runnable> queuedAsyncTasks = new ArrayList<>();
        AtomicReference<AnomalyShieldService.AnomalyOutcome> asyncDelivered = new AtomicReference<>();
        AtomicInteger quarantineCalls = new AtomicInteger();

        try (ForensicEngine engine = new ForensicEngine(tempDir.resolve("forensics"))) {
            AnomalyShieldService shield = new AnomalyShieldService(
                    cfgRef::get,
                    new AdminAbuseDetector(),
                    () -> engine,
                    keyPair,
                    () -> 55.0,
                    () -> CryptoUtils.EMPTY_SHA256_HEX,
                    ignored -> {},
                    (actor, priv, reason, dur) -> quarantineCalls.incrementAndGet(),
                    asyncDelivered::set,
                    Clock.systemUTC(),
                    queuedAsyncTasks::add
            );

            PlayerIdentity attacker = PlayerIdentity.online("44444444-4444-4444-8444-444444444444", "TntBomber");
            AnomalyShieldService.AnomalyOutcome tickOutcome = shield.recordTntActivity(
                    attacker, true, "world", 5, 64, 5, 24
            );

            // Fast in-memory tick-thread decision happened immediately; heavy Zstd/Ed25519/forensics deferred!
            assertTrue(tickOutcome.anomalous());
            assertTrue(tickOutcome.alertEmitted());
            assertTrue(tickOutcome.brakeTriggered());
            assertTrue(tickOutcome.actorQuarantined());
            assertEquals(1, quarantineCalls.get());
            assertNull(tickOutcome.signedBundle(), "Heavy bundle signing must NOT execute synchronously on tick thread");
            assertNull(asyncDelivered.get(), "Alert listener must run on async executor");
            assertEquals(1, queuedAsyncTasks.size(), "Exactly one async finalization task should be scheduled");

            // Now run the async task and verify signed bundle + forensic brake record + alert delivery
            queuedAsyncTasks.get(0).run();
            AnomalyShieldService.AnomalyOutcome delivered = asyncDelivered.get();
            assertNotNull(delivered);
            assertNotNull(delivered.signedBundle());
            assertFalse(delivered.bundleSha256().isBlank());
            assertTrue(EvidenceBundleCrypto.verifyBundle(delivered.signedBundle(), keyPair.publicKey()).valid());

            engine.flushNow();
            List<ForensicRecord> brakeRecords = engine.query(new ForensicQuery(
                    "world", 5, 64, 5, 16, null, Set.of(ForensicAction.EMERGENCY_BRAKE),
                    0L, Long.MAX_VALUE, 10, true
            ));
            assertFalse(brakeRecords.isEmpty());
        }
    }

    @Test
    void clearWindowAndEvictStaleWindowsBoundInMemoryActorState(@TempDir Path tempDir) {
        Ed25519KeyManager.LoadedKeyPair keyPair = Ed25519KeyManager.loadOrGenerate(
                tempDir.resolve("identity.yskey"), "srv", "test-pass".toCharArray()
        );
        AtomicReference<SentinelConfig> cfgRef = new AtomicReference<>(loadConfigWithBrake(false));
        AtomicLong nowMillis = new AtomicLong(1_700_000_000_000L);
        Clock fakeClock = new Clock() {
            @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(nowMillis.get()); }
        };

        AnomalyShieldService shield = new AnomalyShieldService(
                cfgRef::get, new AdminAbuseDetector(), () -> null, keyPair, () -> 15.0,
                () -> CryptoUtils.EMPTY_SHA256_HEX, ignored -> {}, (a, p, r, d) -> {}, ignored -> {}, fakeClock
        );

        PlayerIdentity p1 = PlayerIdentity.online("55555555-5555-4555-8555-555555555555", "PlayerOne");
        PlayerIdentity p2 = PlayerIdentity.online("66666666-6666-4666-8666-666666666666", "PlayerTwo");
        shield.recordBlockBreak(p1, false, "world", 0, 64, 0, 1);
        shield.recordBlockBreak(p2, false, "world", 1, 64, 1, 1);
        assertEquals(2, shield.windowCount());

        shield.clearWindow(p1.canonicalKey());
        assertEquals(1, shield.windowCount());

        // Advance clock past idle TTL (5 minutes + 1s)
        nowMillis.addAndGet(301_000L);
        shield.evictStaleWindows();
        assertEquals(0, shield.windowCount());
    }
}
