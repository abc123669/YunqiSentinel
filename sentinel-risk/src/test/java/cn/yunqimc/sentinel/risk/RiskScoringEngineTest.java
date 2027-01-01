package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RiskScoringEngineTest {
    private static final long NOW = 1_800_000_000L;
    private static final long DAY = 86_400L;

    private final RiskScoringEngine engine = new RiskScoringEngine();

    @Test
    void governanceParametersDefaultsMatchSpecification() {
        GovernanceParameters p = GovernanceParameters.defaults();
        assertEquals(26.0, p.clusterCap());
        assertEquals(45.0, p.fedTau());
        assertEquals(75.0, p.trustBaseline());
        assertEquals(25.0, p.recoveryMax());
        assertEquals(40.0, p.recoveryHalfSatHours());
        assertEquals(14, p.cleanGateDays());
        assertEquals(0.55, p.wFed());
        assertEquals(0.25, p.wLocal());
        assertEquals(0.15, p.wEvasion());
        assertEquals(0.05, p.wVel());
        assertEquals(0.25, p.recidivismStep());
        assertEquals(4, p.recidivismMaxCount());
        assertEquals(2.0, p.recidivismCap());
        assertEquals(0.20, p.overturnRateThreshold());
        assertEquals(10, p.minAdjudicatedForBreaker());
        assertEquals(0.20, p.eigenTrustDamping());
        assertEquals(30.0, p.maturityRampDays());
    }

    @Test
    void cleanNewPlayerStartsAtBaselineTrustAndZeroRisk() {
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "CleanPlayer");
        RiskProfile profile = engine.evaluate(player, List.of(), List.of(), 0.0, NOW);

        assertEquals(75.0, profile.trustScore(), 0.01);
        assertEquals(0.0, profile.dynamicRisk(), 0.01);
        assertEquals(0.0, profile.federatedRisk(), 0.01);
        assertEquals(0.0, profile.localRisk(), 0.01);
        assertEquals(0.0, profile.velocityRisk(), 0.01);
        assertEquals(WantedLevel.L0_CLEAN, profile.wantedLevel());
        assertEquals(0, profile.activeStrikeCount());
        assertEquals(0, profile.corroboratingClusters());
        assertFalse(profile.explanations().isEmpty());
    }

    @Test
    void singleRogueServerSpamming100CriticalStrikesIsCappedAtL2AndFedRiskUnder43Point9() {
        PlayerIdentity victim = PlayerIdentity.online("11111111-1111-1111-1111-111111111111", "InnocentTarget");
        List<AdjudicatedIncident> spam = new ArrayList<>();
        // 100 CRITICAL E3 EXPLOIT_CRASH strikes across 10 Sybil server keys inside ONE operator cluster, unreviewed
        for (int i = 0; i < 100; i++) {
            spam.add(new AdjudicatedIncident(
                    "rogue-" + i,
                    "rogue-srv-" + (i % 10),
                    "cluster-rogue-owner",
                    IncidentCategory.EXPLOIT_CRASH,
                    Severity.CRITICAL,
                    EvidenceTier.E3_CORROBORATED,
                    1.0,
                    NOW - i * 60L,
                    false,
                    false,
                    0,
                    false
            ));
        }

        RiskProfile peerView = engine.evaluate(victim, spam, List.of(), 0.0, NOW);
        double maxSingleClusterFed = 100.0 * (1.0 - Math.exp(-26.0 / 45.0)); // 43.8855...
        assertEquals(maxSingleClusterFed, peerView.federatedRisk(), 0.02);
        assertTrue(peerView.federatedRisk() <= 43.9, "Single cluster R_fed must never exceed 43.9");
        assertEquals(0.0, peerView.velocityRisk(), 0.01, "Single cluster cannot generate cross-cluster velocity");
        assertEquals(1, peerView.corroboratingClusters());
        assertEquals(WantedLevel.L2_CAUTION, peerView.wantedLevel(),
                "Single unreviewed cluster must be capped at L2");

        // Even if rogue server also injects localRisk + evasionRisk = 100 pushing R -> 100,
        // structural hard gates STILL prevent unreviewed single cluster from reaching L3+!
        List<AdjudicatedIncident> spamPlusLocal = new ArrayList<>(spam);
        spamPlusLocal.add(new AdjudicatedIncident(
                "local-max", "rogue-srv-0", "cluster-rogue-owner",
                IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED,
                1.0, NOW, true, false, 0, false
        ));
        RiskProfile extremeSingleCluster = engine.evaluate(victim, spamPlusLocal, List.of(), 100.0, NOW);
        assertTrue(extremeSingleCluster.dynamicRisk() >= 60.0);
        assertFalse(extremeSingleCluster.wantedLevel().isAtLeast(WantedLevel.L3_WATCHLIST),
                "Unreviewed single server must NEVER push player above L2 even at high dynamicRisk");
        assertEquals(WantedLevel.L2_CAUTION, extremeSingleCluster.wantedLevel());
    }

    @Test
    void offlineIdentityNamespaceNeverFederatesAndOnlyUsesLocalScoring() {
        PlayerIdentity offline = PlayerIdentity.offline("srv-cracked-1", "22222222-2222-2222-2222-222222222222", "OfflineUser");
        assertFalse(offline.isFederatable());

        List<AdjudicatedIncident> federatedOnly = List.of(
                fedIncident("f1", "srv-a", "cluster-a", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 1.0, NOW, 3, true),
                fedIncident("f2", "srv-b", "cluster-b", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 1.0, NOW, 3, true),
                fedIncident("f3", "srv-c", "cluster-c", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 1.0, NOW, 3, true)
        );
        RiskProfile offlineFedAttempt = engine.evaluate(offline, federatedOnly, List.of(), 0.0, NOW);
        assertEquals(0.0, offlineFedAttempt.federatedRisk(), 0.001);
        assertEquals(0.0, offlineFedAttempt.velocityRisk(), 0.001);
        assertEquals(0.0, offlineFedAttempt.dynamicRisk(), 0.001);
        assertEquals(0, offlineFedAttempt.corroboratingClusters());
        assertEquals(WantedLevel.L0_CLEAN, offlineFedAttempt.wantedLevel());

        // Local-only incidents DO apply for offline players, capped at <= L2
        List<AdjudicatedIncident> mixed = new ArrayList<>(federatedOnly);
        mixed.add(new AdjudicatedIncident(
                "loc-1", "srv-cracked-1", "cluster-local",
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED,
                0.95, NOW, true, false, 3, true
        ));
        RiskProfile offlineLocal = engine.evaluate(offline, mixed, List.of(), 0.0, NOW);
        assertEquals(0.0, offlineLocal.federatedRisk(), 0.001);
        assertTrue(offlineLocal.localRisk() > 50.0);
        assertTrue(offlineLocal.dynamicRisk() > 50.0);
        assertEquals(WantedLevel.L2_CAUTION, offlineLocal.wantedLevel());
        assertEquals(0, offlineLocal.corroboratingClusters());
    }

    @Test
    void bedrockXuidIdentityIsFederatable() {
        PlayerIdentity bedrock = new PlayerIdentity(IdentityNamespace.BEDROCK_XUID, "00000000-0000-0000-0009-01f4a3c2b100", ".BedrockUser", "");
        assertTrue(bedrock.isFederatable());
        RiskProfile profile = engine.evaluate(bedrock, List.of(
                fedIncident("b1", "srv-a", "cluster-a", IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW, 0, false)
        ), List.of(), 0.0, NOW);
        assertTrue(profile.federatedRisk() > 35.0);
        assertEquals(1, profile.corroboratingClusters());
    }

    @Test
    void overturnedAppealZeroesStrikeAndRestoresPlaytimeTrustRecovery() {
        PlayerIdentity player = PlayerIdentity.online("33333333-3333-3333-3333-333333333333", "AppealedUser");
        List<CleanPlaytimeRecord> playtime = buildPlaytimeDays("srv-good", NOW, 30, 2.0, 1.0); // 60h effective

        AdjudicatedIncident active = fedIncident(
                "inc-1", "srv-a", "cluster-a", IncidentCategory.TNT_ABUSE,
                Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW - 2 * DAY, 0, false);
        RiskProfile whileActive = engine.evaluate(player, List.of(active), playtime, 0.0, NOW);
        assertTrue(whileActive.federatedRisk() > 40.0);
        assertTrue(whileActive.trustScore() < 40.0, "14d clean gate should block recovery while active");

        AdjudicatedIncident overturned = new AdjudicatedIncident(
                active.incidentId(), active.serverKeyId(), active.operatorClusterId(),
                active.category(), active.severity(), active.evidenceTier(),
                active.serverCredibilityAtTime(), active.occurredAtEpochSec(),
                active.localOnly(), true, active.verifiedReviewerCount(), active.emergencyCouncilApproved()
        );
        RiskProfile afterOverturn = engine.evaluate(player, List.of(overturned), playtime, 0.0, NOW);
        assertEquals(0.0, afterOverturn.federatedRisk(), 0.001);
        assertEquals(0.0, afterOverturn.dynamicRisk(), 0.001);
        assertEquals(WantedLevel.L0_CLEAN, afterOverturn.wantedLevel());
        assertEquals(0, afterOverturn.activeStrikeCount());
        // 60h effective -> B = 25 * 60 / (60 + 40) = 15.0 -> Trust = 75 + 15 = 90.0
        assertEquals(90.0, afterOverturn.trustScore(), 0.05);
    }

    @Test
    void federatedE0AssertionContributesZeroRisk() {
        PlayerIdentity player = PlayerIdentity.online("44444444-4444-4444-4444-444444444444", "RumorTarget");
        List<AdjudicatedIncident> e0Only = List.of(
                fedIncident("e0-1", "srv-a", "cluster-a", IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.CRITICAL, EvidenceTier.E0_ASSERTION, 1.0, NOW, 0, false),
                fedIncident("e0-2", "srv-b", "cluster-b", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E0_ASSERTION, 1.0, NOW, 0, false)
        );
        RiskProfile profile = engine.evaluate(player, e0Only, List.of(), 0.0, NOW);
        assertEquals(0.0, profile.federatedRisk(), 0.001);
        assertEquals(0.0, profile.dynamicRisk(), 0.001);
        assertEquals(WantedLevel.L0_CLEAN, profile.wantedLevel());
        assertEquals(0, profile.corroboratingClusters());
    }

    @Test
    void localAssertionsCannotScoreOrBlockCleanRecovery() {
        PlayerIdentity id = PlayerIdentity.offline("srv", "id", "player");
        AdjudicatedIncident claim = new AdjudicatedIncident("claim", "srv", "cluster",
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E0_ASSERTION,
                1.0, NOW, true, false, 2, true);
        var playtime = buildPlaytimeDays("srv", NOW, 20, 2.0, 1.0);
        RiskProfile clean = engine.evaluate(id, List.of(), playtime, 0, NOW);
        RiskProfile actual = engine.evaluate(id, List.of(claim), playtime, 0, NOW);
        assertEquals(0.0, engine.computeDecayedImpact(claim, 1.0, NOW, true));
        assertEquals(0.0, actual.dynamicRisk());
        assertEquals(0, actual.activeStrikeCount());
        assertEquals(clean.trustScore(), actual.trustScore());
        assertEquals(WantedLevel.L0_CLEAN, actual.wantedLevel());
    }

    @Test
    void exponentialHalfLifeDecayMatchesSeverityHalfLivesExactly() {
        for (Severity sev : Severity.values()) {
            AdjudicatedIncident inc = fedIncident(
                    "decay-" + sev, "srv-a", "cluster-a", IncidentCategory.OTHER,
                    sev, EvidenceTier.E3_CORROBORATED, 1.0, NOW, 0, false
            );
            double atZero = engine.computeDecayedImpact(inc, 1.0, NOW, false);
            double atOneHalfLife = engine.computeDecayedImpact(inc, 1.0, NOW + sev.halfLifeDays() * DAY, false);
            double atTwoHalfLives = engine.computeDecayedImpact(inc, 1.0, NOW + 2L * sev.halfLifeDays() * DAY, false);

            assertEquals(sev.baseWeight(), atZero, 1e-6);
            assertEquals(sev.baseWeight() * 0.5, atOneHalfLife, 1e-6);
            assertEquals(sev.baseWeight() * 0.25, atTwoHalfLives, 1e-6);
        }
    }

    @Test
    void recidivismMultiplierStepsAndCapsAt2x() {
        assertEquals(1.00, engine.computeRecidivismMultiplier(0), 1e-9);
        assertEquals(1.25, engine.computeRecidivismMultiplier(1), 1e-9);
        assertEquals(1.50, engine.computeRecidivismMultiplier(2), 1e-9);
        assertEquals(1.75, engine.computeRecidivismMultiplier(3), 1e-9);
        assertEquals(2.00, engine.computeRecidivismMultiplier(4), 1e-9);
        assertEquals(2.00, engine.computeRecidivismMultiplier(20), 1e-9);
    }

    @Test
    void playtimeRecoveryEnforcesDailyCapCredibilityWeightingAnd14DayCleanGate() {
        PlayerIdentity player = PlayerIdentity.online("55555555-5555-5555-5555-555555555555", "ReformedPlayer");

        // Same day multi-server farming: 5h on low-cred (0.2) + 1.5h on high-cred (1.0) -> capped at 2.0h/day:
        // 1.5 * 1.0 + 0.5 * 0.2 = 1.6h effective (not 2.5h!)
        long day = Math.floorDiv(NOW, DAY) - 1;
        List<CleanPlaytimeRecord> sameDayFarm = List.of(
                new CleanPlaytimeRecord("srv-low", day, 5.0, 0.2),
                new CleanPlaytimeRecord("srv-high", day, 1.5, 1.0)
        );
        assertEquals(1.6, engine.computeEffectivePlaytimeHours(sameDayFarm, NOW), 1e-6);

        // 20 clean days * 2h/day @ cred=1.0 -> H_eff = 40h -> B = 25 * 40 / (40 + 40) = 12.5
        List<CleanPlaytimeRecord> fortyHours = buildPlaytimeDays("srv-good", NOW, 20, 4.0, 1.0);
        assertEquals(40.0, engine.computeEffectivePlaytimeHours(fortyHours, NOW), 1e-6);

        // Unresolved MODERATE incident 10 days ago blocks recovery strictly
        AdjudicatedIncident day10 = fedIncident(
                "m-10", "srv-a", "cluster-a", IncidentCategory.CONTAINER_THEFT,
                Severity.MODERATE, EvidenceTier.E1_TELEMETRY, 0.8, NOW - 10 * DAY, 0, false);
        RiskProfile blocked = engine.evaluate(player, List.of(day10), fortyHours, 0.0, NOW);
        assertTrue(blocked.trustScore() <= 75.0, "Clean gate must block recovery within 14d");

        // Same incident 15 days ago (> 14d clean gate) unlocks +12.5 recovery!
        AdjudicatedIncident day15 = fedIncident(
                "m-15", "srv-a", "cluster-a", IncidentCategory.CONTAINER_THEFT,
                Severity.MODERATE, EvidenceTier.E1_TELEMETRY, 0.8, NOW - 15 * DAY, 0, false);
        RiskProfile unlocked = engine.evaluate(player, List.of(day15), fortyHours, 0.0, NOW);
        assertTrue(unlocked.trustScore() > blocked.trustScore() + 10.0,
                "Recovery must unlock after 14 clean days");
    }

    @Test
    void velocityRiskTriggersOnMultiCluster24hBurstAndDecaysWith48hHalfLife() {
        PlayerIdentity raider = PlayerIdentity.online("66666666-6666-6666-6666-666666666666", "RaidHopper");
        List<AdjudicatedIncident> burst = List.of(
                fedIncident("v1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW - 3600, 1, false),
                fedIncident("v2", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW - 1800, 1, false),
                fedIncident("v3", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW, 1, false)
        );
        RiskProfile atNow = engine.evaluate(raider, burst, List.of(), 0.0, NOW);
        RiskProfile after48h = engine.evaluate(raider, burst, List.of(), 0.0, NOW + 48 * 3600L);

        assertEquals(70.0, atNow.velocityRisk(), 0.01);
        assertEquals(35.0, after48h.velocityRisk(), 0.05);
    }

    @Test
    void wantedLevelHardGatesProgressAccuratelyFromL1ThroughL5() {
        PlayerIdentity subject = PlayerIdentity.online("77777777-7777-7777-7777-777777777777", "SerialGriefer");

        // L1: Single E1 minor incident (low R < 20, but >= 1 E1+ bundle)
        RiskProfile l1 = engine.evaluate(subject, List.of(
                fedIncident("l1", "s1", "c1", IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY, 0.8, NOW, 0, false)
        ), List.of(), 0.0, NOW);
        assertEquals(WantedLevel.L1_ADVISORY, l1.wantedLevel());

        // L2: R >= 40 AND >= 1 E1+ bundle with c_s >= 0.45
        RiskProfile l2 = engine.evaluate(subject, List.of(
                fedIncident("l2", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.8, NOW, 0, false)
        ), List.of(), 0.0, NOW);
        assertEquals(WantedLevel.L2_CAUTION, l2.wantedLevel());

        // L3 (multi-cluster branch): R >= 60 AND >= 2 clusters with c_k >= 0.50, sum >= 1.1, E1+
        RiskProfile l3 = engine.evaluate(subject, List.of(
                fedIncident("l3a", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, 0.60, NOW, 0, false),
                fedIncident("l3b", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, 0.60, NOW, 0, false),
                fedIncident("l3a2", "s1", "c1", IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY, 0.60, NOW - 2 * DAY, 0, false),
                fedIncident("l3b2", "s2", "c2", IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY, 0.60, NOW - 2 * DAY, 0, false)
        ), List.of(), 0.0, NOW);
        assertTrue(l3.dynamicRisk() >= 60.0);
        assertEquals(WantedLevel.L3_WATCHLIST, l3.wantedLevel());

        // L4 denied if < 3 independent reviewers even with R >= 75 and 3 clusters
        RiskProfile l4BlockedByReviewers = engine.evaluate(subject, List.of(
                fedIncident("l4a", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("l4b", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("l4c", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 0, false)
        ), List.of(), 0.0, NOW);
        assertTrue(l4BlockedByReviewers.dynamicRisk() >= 75.0);
        assertEquals(WantedLevel.L3_WATCHLIST, l4BlockedByReviewers.wantedLevel(),
                "L4 requires >= 3 independent reviewers");

        // L4 granted with R >= 75, >= 2 E2+ clusters (sum >= 1.4), and >= 3 distinct independent reviewers
        RiskProfile l4 = engine.evaluate(subject, List.of(
                fedIncident("l4a", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 3, false),
                fedIncident("l4b", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("l4c", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false)
        ), List.of(), 0.0, NOW);
        assertTrue(l4.dynamicRisk() >= 75.0 && l4.dynamicRisk() < 90.0);
        assertEquals(WantedLevel.L4_WANTED, l4.wantedLevel());

        // L5 via R >= 90 and >= 3 distinct E2+ clusters
        RiskProfile l5ByRisk = engine.evaluate(subject, List.of(
                fedIncident("l5a", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, 2, false),
                fedIncident("l5b", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, 2, false),
                fedIncident("l5c", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, 2, false),
                fedIncident("l5d", "s4", "c4", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, 2, false)
        ), List.of(), 0.0, NOW);
        assertTrue(l5ByRisk.dynamicRisk() >= 90.0);
        assertEquals(WantedLevel.L5_CRITICAL_THREAT, l5ByRisk.wantedLevel());

        // L5 via CRITICAL EXPLOIT_CRASH E3 + emergencyCouncilApproved
        RiskProfile l5ByEmergency = engine.evaluate(subject, List.of(
                fedIncident("l5e", "s1", "c1", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.95, NOW, 3, true)
        ), List.of(), 0.0, NOW);
        assertEquals(WantedLevel.L5_CRITICAL_THREAT, l5ByEmergency.wantedLevel());
    }

    @Test
    void compositeRiskIsMonotonicWhenAddingLocalOrEvasionSignals() {
        PlayerIdentity player = PlayerIdentity.online("88888888-8888-8888-8888-888888888888", "MonotonicTest");
        List<AdjudicatedIncident> base = List.of(
                fedIncident("m1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW, 2, false),
                fedIncident("m2", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW, 2, false)
        );
        RiskProfile fedOnly = engine.evaluate(player, base, List.of(), 0.0, NOW);

        List<AdjudicatedIncident> plusTinyLocal = new ArrayList<>(base);
        plusTinyLocal.add(new AdjudicatedIncident(
                "loc-minor", "s9", "c9", IncidentCategory.OTHER, Severity.MINOR,
                EvidenceTier.E1_TELEMETRY, 0.8, NOW, true, false, 0, false
        ));
        RiskProfile fedPlusLocal = engine.evaluate(player, plusTinyLocal, List.of(), 0.0, NOW);
        RiskProfile fedPlusLocalAndEvasion = engine.evaluate(player, plusTinyLocal, List.of(), 50.0, NOW);

        assertTrue(fedPlusLocal.dynamicRisk() >= fedOnly.dynamicRisk(),
                "Adding a local incident must NEVER reduce dynamicRisk");
        assertTrue(fedPlusLocalAndEvasion.dynamicRisk() >= fedPlusLocal.dynamicRisk(),
                "Adding evasion risk must NEVER reduce dynamicRisk");
    }

    @Test
    void hardGateBoundariesEnforceCredibilityReviewerAndClusterMinimums() {
        PlayerIdentity subject = PlayerIdentity.online("99999999-9999-9999-9999-999999999999", "BoundaryTest");

        // Low-credibility server (c_s = 0.40 < 0.45) cannot trigger L2 even if R >= 40
        RiskProfile lowCred = engine.evaluate(subject, List.of(
                fedIncident("lc-1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.40, NOW, 0, false),
                new AdjudicatedIncident("lc-loc", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, 0.40, NOW, true, false, 0, false)
        ), List.of(), 80.0, NOW);
        assertTrue(lowCred.dynamicRisk() >= 40.0);
        assertEquals(WantedLevel.L1_ADVISORY, lowCred.wantedLevel(),
                "L2 strictly requires c_s >= 0.45");

        // L3 peer-reviewed E2 branch: 1 E2 bundle verified by >= 2 independent reviewers + R >= 60
        RiskProfile l3Reviewed = engine.evaluate(subject, List.of(
                fedIncident("pr-1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, 2, false),
                new AdjudicatedIncident("pr-loc", "s9", "c9", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, true, false, 0, false)
        ), List.of(), 50.0, NOW);
        assertTrue(l3Reviewed.dynamicRisk() >= 60.0);
        assertEquals(WantedLevel.L3_WATCHLIST, l3Reviewed.wantedLevel(),
                "L3 peer-reviewed E2 branch (>=2 reviewers) should succeed");

        // L4 denied if sum(c_k) < 1.4 (e.g. 0.65 + 0.65 = 1.30) even with >=3 distinct reviewers and R >= 75
        RiskProfile l4LowCredSum = engine.evaluate(subject, List.of(
                fedIncident("l4s1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.65, NOW, 3, false),
                fedIncident("l4s2", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.65, NOW, 2, false),
                new AdjudicatedIncident("l4loc", "s9", "c9", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.90, NOW, true, false, 0, false)
        ), List.of(), 80.0, NOW);
        assertTrue(l4LowCredSum.dynamicRisk() >= 75.0);
        assertEquals(WantedLevel.L3_WATCHLIST, l4LowCredSum.wantedLevel(),
                "L4 strictly requires sum(c_k) >= 1.4 across E2+ clusters");

        // L5 via CRITICAL HARASSMENT_RAID E3 corroborated by 3 distinct E2+ clusters (even if R < 90)
        RiskProfile l5RaidE3 = engine.evaluate(subject, List.of(
                fedIncident("r1", "s1", "c1", IncidentCategory.HARASSMENT_RAID, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.85, NOW, 2, false),
                fedIncident("r2", "s2", "c2", IncidentCategory.HARASSMENT_RAID, Severity.MODERATE, EvidenceTier.E2_PEER_VERIFIED, 0.80, NOW, 1, false),
                fedIncident("r3", "s3", "c3", IncidentCategory.HARASSMENT_RAID, Severity.MODERATE, EvidenceTier.E2_PEER_VERIFIED, 0.80, NOW, 1, false)
        ), List.of(), 0.0, NOW);
        assertTrue(l5RaidE3.dynamicRisk() < 90.0);
        assertEquals(WantedLevel.L5_CRITICAL_THREAT, l5RaidE3.wantedLevel());

        // Revoked servers (c_s == 0.0) never count as corroborating clusters
        RiskProfile revokedOnly = engine.evaluate(subject, List.of(
                fedIncident("rev1", "s1", "c1", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.0, NOW, 5, true),
                fedIncident("rev2", "s2", "c2", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.0, NOW, 5, true),
                fedIncident("rev3", "s3", "c3", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.0, NOW, 5, true)
        ), List.of(), 0.0, NOW);
        assertEquals(0.0, revokedOnly.federatedRisk(), 1e-6);
        assertEquals(0, revokedOnly.corroboratingClusters());
        assertEquals(WantedLevel.L0_CLEAN, revokedOnly.wantedLevel());
    }

    @Test
    void operatorClusterIdIsNormalizedCaseInsensitivelyEverywhere() {
        PlayerIdentity subject = PlayerIdentity.online("aaaaaaaa-1111-2222-3333-444444444444", "ClusterCaseTarget");
        List<AdjudicatedIncident> sameClusterMixedCase = List.of(
                fedIncident("cc-1", "s1", "Cluster-A", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.95, NOW - 120, 0, false),
                fedIncident("cc-2", "s2", "cluster-a", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.95, NOW - 60, 0, false),
                fedIncident("cc-3", "s3", "  CLUSTER-A  ", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.95, NOW, 0, false)
        );
        RiskProfile profile = engine.evaluate(subject, sameClusterMixedCase, List.of(), 0.0, NOW);
        assertEquals(1, profile.corroboratingClusters(),
                "Case variants of the same operatorClusterId must collapse into 1 cluster");
        assertTrue(profile.federatedRisk() <= 43.9,
                "Collapsed single cluster must obey M_cap=26.0 (<= 43.9), got " + profile.federatedRisk());
        assertEquals(0.0, profile.velocityRisk(), 0.001,
                "Case variants of the same cluster must NOT generate cross-cluster velocity");
        assertEquals(WantedLevel.L2_CAUTION, profile.wantedLevel(),
                "Case variants of a single unreviewed cluster must stay capped at L2");

        // Same-day recidivism also collapses case-insensitively (2 strikes on same day in "Cluster-A" & "cluster-a" -> rho = 1.0)
        List<AdjudicatedIncident> minorSameDay = List.of(
                fedIncident("rc-1", "s1", "Cluster-A", IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY, 1.0, NOW - 60, 0, false),
                fedIncident("rc-2", "s2", "cluster-a", IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY, 1.0, NOW, 0, false)
        );
        RiskProfile minorProfile = engine.evaluate(subject, minorSameDay, List.of(), 0.0, NOW);
        // Without recidivism inflation (rho=1.0): total mass = 2 * (8.0 * 0.45) = 7.2 -> R_fed = 100*(1-exp(-7.2/45)) = 14.79
        double expectedNoRecidivism = 100.0 * (1.0 - Math.exp(-7.2 / 45.0));
        assertEquals(expectedNoRecidivism, minorProfile.federatedRisk(), 0.05);
    }

    @Test
    void unreviewedE2AndE3IncidentsCannotSatisfyE2PlusWantedLevelGates() {
        PlayerIdentity subject = PlayerIdentity.online("bbbbbbbb-1111-2222-3333-444444444444", "UnreviewedE2Target");

        // 4 clusters with E3_CORROBORATED CRITICAL reports, but verifiedReviewerCount == 0 -> cannot count as E2+!
        RiskProfile unreviewedHighRisk = engine.evaluate(subject, List.of(
                fedIncident("u1", "s1", "c1", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.90, NOW, 0, false),
                fedIncident("u2", "s2", "c2", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.90, NOW, 0, false),
                fedIncident("u3", "s3", "c3", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.90, NOW, 0, false),
                fedIncident("u4", "s4", "c4", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.90, NOW, 0, false)
        ), List.of(), 0.0, NOW);
        assertTrue(unreviewedHighRisk.dynamicRisk() >= 90.0);
        assertEquals(WantedLevel.L3_WATCHLIST, unreviewedHighRisk.wantedLevel(),
                "Unreviewed E2/E3 reports (verifiedReviewerCount == 0) must not satisfy L4/L5 E2+ gates");

        // Single CRITICAL EXPLOIT_CRASH E3 with emergencyCouncilApproved=true but verifiedReviewerCount == 0 and R < 90
        // cannot trigger hasCriticalExploitOrRaidE3 -> must not reach L5
        RiskProfile unreviewedE3Emergency = engine.evaluate(subject, List.of(
                fedIncident("ue-1", "s1", "c1", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.95, NOW, 0, true)
        ), List.of(), 0.0, NOW);
        assertTrue(unreviewedE3Emergency.dynamicRisk() < 90.0);
        assertNotEquals(WantedLevel.L5_CRITICAL_THREAT, unreviewedE3Emergency.wantedLevel());
    }

    @Test
    void reviewerCountsAreNotDoubleCountedAcrossClustersForL4Gate() {
        PlayerIdentity subject = PlayerIdentity.online("cccccccc-1111-2222-3333-444444444444", "DoubleCountTarget");

        // Three clusters each reviewed by 1 reviewer (could be the exact same person!) -> max=1 < 3 -> denied L4!
        RiskProfile oneEach = engine.evaluate(subject, List.of(
                fedIncident("dc1", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("dc2", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("dc3", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false)
        ), List.of(), 0.0, NOW);
        assertTrue(oneEach.dynamicRisk() >= 75.0 && oneEach.dynamicRisk() < 90.0);
        assertEquals(WantedLevel.L3_WATCHLIST, oneEach.wantedLevel(),
                "1+1+1 reviewers across 3 clusters must NOT be summed to bypass L4 >= 3 distinct reviewers gate");

        // (2, 1, 1) could still be only 2 unique reviewers -> max=2 < 3 -> denied L4!
        RiskProfile twoOneOne = engine.evaluate(subject, List.of(
                fedIncident("dc4", "s1", "c1", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 2, false),
                fedIncident("dc5", "s2", "c2", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false),
                fedIncident("dc6", "s3", "c3", IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E2_PEER_VERIFIED, 0.85, NOW, 1, false)
        ), List.of(), 0.0, NOW);
        assertTrue(twoOneOne.dynamicRisk() >= 75.0 && twoOneOne.dynamicRisk() < 90.0);
        assertEquals(WantedLevel.L3_WATCHLIST, twoOneOne.wantedLevel(),
                "2+1+1 reviewers across clusters must NOT be double-counted to satisfy L4 >= 3 gate");
    }

    @Test
    void ancientDecayedIncidentsBelowHalfImpactExpireBackToClean() {
        PlayerIdentity reformed = PlayerIdentity.online("dddddddd-1111-2222-3333-444444444444", "ReformedAncient");

        // 3-year-old minor E1 incident (half-life 30d -> ~36.5 half-lives -> impact ~3e-11 < 0.5)
        AdjudicatedIncident threeYearOldMinor = fedIncident(
                "old-minor", "s1", "c1", IncidentCategory.OTHER,
                Severity.MINOR, EvidenceTier.E1_TELEMETRY, 0.8, NOW - 3L * 365L * DAY, 0, false
        );
        assertTrue(engine.computeDecayedImpact(threeYearOldMinor, 1.0, NOW, false) < 0.5);
        RiskProfile minorExpired = engine.evaluate(reformed, List.of(threeYearOldMinor), List.of(), 0.0, NOW);
        assertEquals(WantedLevel.L0_CLEAN, minorExpired.wantedLevel(),
                "3-year-old decayed minor incident must expire back to L0_CLEAN");
        assertEquals(0, minorExpired.activeStrikeCount());
        assertEquals(0, minorExpired.corroboratingClusters());
        assertEquals(0.0, minorExpired.dynamicRisk(), 0.01);

        // 10-year-old CRITICAL E3 incidents across 3 clusters (half-life 365d -> 10 half-lives -> impact ~0.05 < 0.5)
        long tenYearsAgo = NOW - 10L * 365L * DAY;
        RiskProfile criticalExpired = engine.evaluate(reformed, List.of(
                fedIncident("old-c1", "s1", "c1", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.9, tenYearsAgo, 3, true),
                fedIncident("old-c2", "s2", "c2", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.9, tenYearsAgo, 3, false),
                fedIncident("old-c3", "s3", "c3", IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 0.9, tenYearsAgo, 3, false)
        ), List.of(), 0.0, NOW);
        assertEquals(WantedLevel.L0_CLEAN, criticalExpired.wantedLevel(),
                "Ancient decayed CRITICAL incidents (< 0.5 impact) must expire back to L0_CLEAN");
        assertEquals(0, criticalExpired.activeStrikeCount());
        assertEquals(0, criticalExpired.corroboratingClusters());
    }

    @Test
    void futureDatedIncidentsAreIgnoredWhileSmallClockSkewClampsToZero() {
        PlayerIdentity player = PlayerIdentity.online("eeeeeeee-1111-2222-3333-444444444444", "FutureClockTarget");
        List<CleanPlaytimeRecord> playtime = buildPlaytimeDays("srv-good", NOW, 20, 2.0, 1.0); // 40h -> +12.5 trust

        // Bogus far-future incidents (> now + 300s) must be ignored completely
        AdjudicatedIncident justPastSkew = fedIncident(
                "fut-301", "s1", "c1", IncidentCategory.EXPLOIT_CRASH,
                Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 1.0, NOW + 301L, 3, true
        );
        AdjudicatedIncident farFuture = fedIncident(
                "fut-yr", "s2", "c2", IncidentCategory.TNT_ABUSE,
                Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, 1.0, NOW + 365L * DAY, 3, true
        );
        assertEquals(0.0, engine.computeDecayedImpact(justPastSkew, 1.0, NOW, false), 1e-9);
        assertEquals(0.0, engine.computeDecayedImpact(farFuture, 1.0, NOW, false), 1e-9);

        RiskProfile ignored = engine.evaluate(player, List.of(justPastSkew, farFuture), playtime, 0.0, NOW);
        assertEquals(0.0, ignored.federatedRisk(), 0.001);
        assertEquals(0.0, ignored.dynamicRisk(), 0.001);
        assertEquals(0, ignored.activeStrikeCount());
        assertEquals(0, ignored.corroboratingClusters());
        assertEquals(WantedLevel.L0_CLEAN, ignored.wantedLevel());
        assertEquals(87.5, ignored.trustScore(), 0.05,
                "Ignored future-dated incidents must not block clean-playtime recovery");

        // Small clock skew (<= 300s) is accepted and clamped to deltaDays = 0.0
        AdjudicatedIncident smallSkew = fedIncident(
                "skew-300", "s1", "c1", IncidentCategory.TNT_ABUSE,
                Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW + 300L, 1, false
        );
        AdjudicatedIncident atNow = fedIncident(
                "at-now", "s1", "c1", IncidentCategory.TNT_ABUSE,
                Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, 0.9, NOW, 1, false
        );
        assertEquals(
                engine.computeDecayedImpact(atNow, 1.0, NOW, false),
                engine.computeDecayedImpact(smallSkew, 1.0, NOW, false),
                1e-9,
                "Small future clock skew <= 300s must clamp age to 0"
        );
        RiskProfile acceptedSkew = engine.evaluate(player, List.of(smallSkew), List.of(), 0.0, NOW);
        assertTrue(acceptedSkew.federatedRisk() > 35.0);
        assertEquals(1, acceptedSkew.activeStrikeCount());
    }

    private static AdjudicatedIncident fedIncident(
            String id,
            String serverKeyId,
            String clusterId,
            IncidentCategory category,
            Severity severity,
            EvidenceTier tier,
            double cred,
            long ts,
            int reviewers,
            boolean emergencyCouncil
    ) {
        return new AdjudicatedIncident(
                id, serverKeyId, clusterId, category, severity, tier, cred, ts, false, false, reviewers, emergencyCouncil
        );
    }

    private static List<CleanPlaytimeRecord> buildPlaytimeDays(
            String serverKeyId,
            long nowEpochSec,
            int days,
            double hoursPerDay,
            double cred
    ) {
        long today = Math.floorDiv(nowEpochSec, DAY);
        List<CleanPlaytimeRecord> records = new ArrayList<>(days);
        for (int d = 1; d <= days; d++) {
            records.add(new CleanPlaytimeRecord(serverKeyId, today - d, hoursPerDay, cred));
        }
        return records;
    }
}
