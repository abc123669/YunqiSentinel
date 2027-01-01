package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.Severity;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AdminAbuseDetectorTest {
    private final AdminAbuseDetector detector = new AdminAbuseDetector();

    @Test
    void normalStaffModerationAndRaidResponseIsNeverFlagged() {
        // Staff executes 20 /ban, /kick, /mute, /tp commands, fixes 25 griefed blocks, checks 1 chest
        ActorTelemetrySnapshot normalMod = new ActorTelemetrySnapshot(
                true,
                0,
                2, // e.g., 2 shop NPCs
                0,
                20, // /ban, /kick, /mute, /tp during raid
                25,
                1,
                19.5,
                30.0
        );

        AbuseAssessment res = detector.evaluate(normalMod);
        assertFalse(res.anomalous(), "Normal staff moderation must NEVER be flagged as anomalous");
        assertTrue(res.looksLikeNormalModeration());
        assertFalse(res.recommendEmergencyBrake());
        assertEquals(0.0, res.abuseScore(), 0.01);
    }

    @Test
    void maliciousAdminTntStormIsFlaggedAndRecommendsEmergencyBrake() {
        ActorTelemetrySnapshot tntStorm = new ActorTelemetrySnapshot(
                true,
                45, // 45 TNT placed/primed in 10s
                0,
                0,
                0,
                0,
                0,
                82.0, // server lagging heavily (>50mspt)
                10.0
        );

        AbuseAssessment res = detector.evaluate(tntStorm);
        assertTrue(res.anomalous());
        assertFalse(res.looksLikeNormalModeration());
        assertEquals(IncidentCategory.TNT_ABUSE, res.category());
        assertEquals(Severity.CRITICAL, res.severity());
        assertTrue(res.recommendEmergencyBrake());
        assertTrue(res.abuseScore() >= 85.0);
    }

    @Test
    void maliciousAdminNpcAndMannequinStormCausingMsptSpikeIsFlagged() {
        ActorTelemetrySnapshot npcStorm = new ActorTelemetrySnapshot(
                true,
                0,
                120, // 120 ArmorStands / Mannequins / NPCs spawned in 10s
                0,
                0,
                0,
                0,
                115.0,
                10.0
        );

        AbuseAssessment res = detector.evaluate(npcStorm);
        assertTrue(res.anomalous());
        assertFalse(res.looksLikeNormalModeration());
        assertEquals(IncidentCategory.NPC_ENTITY_STORM, res.category());
        assertEquals(Severity.CRITICAL, res.severity());
        assertTrue(res.recommendEmergencyBrake());
    }

    @Test
    void dangerousCommandEscalationBurstIsClassifiedAsAdminPowerAbuse() {
        ActorTelemetrySnapshot cmdBurst = new ActorTelemetrySnapshot(
                true,
                0,
                0,
                4, // /op bursts, /fill ... tnt, /kill @e
                0,
                0,
                0,
                30.0,
                10.0
        );

        AbuseAssessment res = detector.evaluate(cmdBurst);
        assertTrue(res.anomalous());
        assertFalse(res.looksLikeNormalModeration());
        assertEquals(IncidentCategory.ADMIN_POWER_ABUSE, res.category());
        assertEquals(Severity.CRITICAL, res.severity());
        assertTrue(res.recommendEmergencyBrake());
    }

    @Test
    void camouflageAttemptMixingNormalModerationWithTntAndNpcStormStillTriggers() {
        ActorTelemetrySnapshot camouflaged = new ActorTelemetrySnapshot(
                true,
                60,
                80,
                3,
                25, // tries to hide behind 25 /tp or /kick commands
                0,
                0,
                95.0,
                10.0
        );

        AbuseAssessment res = detector.evaluate(camouflaged);
        assertTrue(res.anomalous(), "Normal moderation commands must never mask destructive abuse");
        assertFalse(res.looksLikeNormalModeration());
        assertEquals(Severity.CRITICAL, res.severity());
        assertTrue(res.recommendEmergencyBrake());
    }

    @Test
    void massBlockDestructionAndContainerLootingAreAccuratelyClassified() {
        ActorTelemetrySnapshot massGrief = new ActorTelemetrySnapshot(
                false, 0, 0, 0, 0, 400, 0, 42.0, 15.0
        );
        AbuseAssessment griefRes = detector.evaluate(massGrief);
        assertTrue(griefRes.anomalous());
        assertEquals(IncidentCategory.GRIEF_MASS_DESTRUCTION, griefRes.category());

        ActorTelemetrySnapshot massLoot = new ActorTelemetrySnapshot(
                false, 0, 0, 0, 0, 0, 12, 18.0, 20.0
        );
        AbuseAssessment lootRes = detector.evaluate(massLoot);
        assertTrue(lootRes.anomalous());
        assertEquals(IncidentCategory.CONTAINER_THEFT, lootRes.category());
    }

    @Test
    void fastSurvivalMiningByNormalPlayerIsNotFalseFlagged() {
        // Efficiency V + Haste II miner breaks 90 blocks in 30s (3.0 blocks/s)
        ActorTelemetrySnapshot fastMiner = new ActorTelemetrySnapshot(
                false, 0, 0, 0, 0, 90, 0, 18.0, 30.0
        );
        AbuseAssessment res = detector.evaluate(fastMiner);
        assertFalse(res.anomalous());
        assertFalse(res.looksLikeNormalModeration());
        assertFalse(res.recommendEmergencyBrake());
    }
    @Test void weakCountsDoNotAccumulatePrivilegeOrLagBonuses() {
        for (boolean staff : new boolean[]{false, true}) {
            for (double mspt : new double[]{12, 55, 150}) {
                var result = detector.evaluate(new ActorTelemetrySnapshot(staff, 12, 10, 1, 30, 200, 6, mspt, 10));
                assertFalse(result.anomalous());
                assertFalse(result.recommendEmergencyBrake());
                assertFalse(detector.evaluate(new ActorTelemetrySnapshot(staff, 0, 0, 0, 0, 500, 15, mspt, 10))
                        .recommendEmergencyBrake());
            }
        }
    }
}
