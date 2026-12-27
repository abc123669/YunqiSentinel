package cn.yunqimc.sentinel.risk;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class CredibilityGovernanceEngineTest {
    private final CredibilityGovernanceEngine engine = new CredibilityGovernanceEngine();

    @Test
    void betaBinomialReporterAccuracyPenalizesMaliciousReporters3x() {
        // New reporter prior: (0 + 4) / (0 + 0 + 0 + 8) = 0.5, v_r = (1.0 - 0.8)^2 = 0.04
        ReporterCredibility fresh = engine.reporterAccuracy(0, 0, 0);
        assertEquals(0.5, fresh.accuracy(), 1e-9);
        assertEquals(0.04, fresh.votingWeight(), 1e-9);

        // Reliable reporter: 20 TP, 0 FP, 0 M -> 24 / 28 = 0.8571 -> v_r = (1.7143 - 0.8)^2 = 0.8359
        ReporterCredibility honest = engine.reporterAccuracy(20, 0, 0);
        assertEquals(24.0 / 28.0, honest.accuracy(), 1e-9);
        assertTrue(honest.votingWeight() > 0.80);

        // Malicious false-reporter: 1 TP, 1 FP, 5 M -> 5 / (1 + 1 + 15 + 8) = 5 / 25 = 0.20 -> v_r = 0.0!
        ReporterCredibility malicious = engine.reporterAccuracy(1, 1, 5);
        assertEquals(0.20, malicious.accuracy(), 1e-9);
        assertEquals(0.0, malicious.votingWeight(), 1e-9);
    }

    @Test
    void wilsonLowerBoundMatchesExact95PercentValues() {
        assertEquals(0.0, engine.wilsonLowerBound(0, 0), 1e-9);
        assertEquals(0.0, engine.wilsonLowerBound(0, 10), 1e-9);
        assertEquals(0.72246, engine.wilsonLowerBound(10, 10), 1e-4);
        assertEquals(0.96300, engine.wilsonLowerBound(100, 100), 1e-4);
        assertEquals(0.40383, engine.wilsonLowerBound(50, 100), 1e-4);
    }

    @Test
    void anchoredEigenTrustDefeatsIsolatedAndWeaklyLinkedSybilCollusionRings() {
        List<String> servers = new ArrayList<>(List.of("steward-1", "steward-2", "honest-1", "honest-2"));
        for (int i = 1; i <= 10; i++) {
            servers.add("sybil-" + i);
        }

        Map<String, Map<String, Double>> graph = new HashMap<>();
        // Honest network corroborates stewards and honest peers
        graph.put("steward-1", Map.of("steward-2", 5.0, "honest-1", 4.0, "honest-2", 4.0));
        graph.put("steward-2", Map.of("steward-1", 5.0, "honest-1", 4.0, "honest-2", 4.0));
        graph.put("honest-1", Map.of("steward-1", 5.0, "steward-2", 5.0, "honest-2", 5.0));
        graph.put("honest-2", Map.of("steward-1", 5.0, "steward-2", 5.0, "honest-1", 5.0));

        // 10-node Sybil clique massively corroborates each other (and self-edges which must be ignored)
        for (int i = 1; i <= 10; i++) {
            Map<String, Double> sybilRow = new HashMap<>();
            for (int j = 1; j <= 10; j++) {
                sybilRow.put("sybil-" + j, 10_000.0);
            }
            graph.put("sybil-" + i, sybilRow);
        }

        Map<String, Double> isolatedScores = engine.computeEigenTrust(
                servers, graph, Set.of("steward-1", "steward-2"), 50);

        assertTrue(isolatedScores.get("steward-1") >= 0.90);
        assertTrue(isolatedScores.get("honest-1") >= 0.55);
        for (int i = 1; i <= 10; i++) {
            assertEquals(0.0, isolatedScores.get("sybil-" + i), 1e-9,
                    "Isolated Sybil ring must receive 0.0 EigenTrust");
        }

        // Even if one honest server accidentally leaks 2% corroboration to sybil-1,
        // the 10-node Sybil ring remains orders of magnitude below honest peers.
        Map<String, Double> leakyHonestRow = new HashMap<>(graph.get("honest-1"));
        leakyHonestRow.put("sybil-1", 0.3);
        graph.put("honest-1", leakyHonestRow);

        Map<String, Double> leakyScores = engine.computeEigenTrust(
                servers, graph, Set.of("steward-1", "steward-2"), 60);
        for (int i = 1; i <= 10; i++) {
            assertTrue(leakyScores.get("sybil-" + i) < 0.05,
                    "Weakly linked Sybil node must stay < 0.05, got: " + leakyScores.get("sybil-" + i));
        }
        assertTrue(leakyScores.get("honest-2") > 0.55);
    }

    @Test
    void serverCredibilityCombinesMaturityRampWilsonSurvivalEigenTrustAndSlashing() {
        // Brand-new day-0 server has 0 credibility despite high EigenTrust
        assertEquals(0.0, engine.computeServerCredibility(1.0, 20, 20, 0.0, 1.0), 1e-9);

        // 15-day server is half-ramped
        double day15 = engine.computeServerCredibility(0.90, 20, 20, 15.0, 1.0);
        double day30 = engine.computeServerCredibility(0.90, 20, 20, 30.0, 1.0);
        assertEquals(day30 * 0.5, day15, 1e-6);
        assertTrue(day30 > 0.80);

        // Zero-EigenTrust Sybil gets 0 even with 100% self-upheld cases and 100d age
        assertEquals(0.0, engine.computeServerCredibility(0.0, 100, 100, 100.0, 1.0), 1e-9);

        // Slashed rogue server drops proportionally; revoked server (slash=0) gets 0
        double slashed = engine.computeServerCredibility(0.90, 20, 20, 60.0, 0.25);
        assertEquals(day30 * 0.25, slashed, 1e-6);
        assertEquals(0.0, engine.computeServerCredibility(0.90, 20, 20, 60.0, 0.0), 1e-9);
    }

    @Test
    void collapseClusterWeightTakesMaxNeverSum() {
        Map<String, Double> sybilKeysInOneCluster = Map.of(
                "srv-1", 0.40,
                "srv-2", 0.55,
                "srv-3", 0.50,
                "srv-4", 0.45
        );
        assertEquals(0.55, engine.collapseClusterWeight(sybilKeysInOneCluster), 1e-9);

        Map<String, Double> multiCluster = engine.collapseAllClusterWeights(Map.of(
                "cluster-a", List.of(0.40, 0.85, 0.70),
                "cluster-b", List.of(0.60, 0.60, 0.60)
        ));
        assertEquals(0.85, multiCluster.get("cluster-a"), 1e-9);
        assertEquals(0.60, multiCluster.get("cluster-b"), 1e-9);
    }

    @Test
    void brigadeCompressionFollowsExactLog2Formula() {
        assertEquals(0.0, engine.brigadeCompressedWeight(0), 1e-9);
        assertEquals(1.0, engine.brigadeCompressedWeight(1), 1e-9);
        assertEquals(2.0, engine.brigadeCompressedWeight(3), 1e-9);
        assertEquals(4.0, engine.brigadeCompressedWeight(15), 1e-9);
        assertEquals(Math.log(101.0) / Math.log(2.0), engine.brigadeCompressedWeight(100), 1e-9);
        assertEquals(10.0, engine.brigadeCompressedWeight(1023), 1e-9);
    }

    @Test
    void conflictOfInterestRecusesOwnClusterAndPrivilegedAdminReports() {
        // Player reporting privileged admin on their own server -> recuse + escalate to stewards
        RecusalDecision adminReport = engine.checkConflictOfInterest("cluster-alpha", "cluster-beta", true);
        assertTrue(adminReport.mustRecuseReporterCluster());
        assertTrue(adminReport.escalateToStewards());

        // Same operator cluster affiliation -> recuse + escalate to stewards
        RecusalDecision sameCluster = engine.checkConflictOfInterest("cluster-alpha", "cluster-alpha", false);
        assertTrue(sameCluster.mustRecuseReporterCluster());
        assertTrue(sameCluster.escalateToStewards());

        // Unrelated clusters and non-privileged target -> normal review
        RecusalDecision normal = engine.checkConflictOfInterest("cluster-alpha", "cluster-beta", false);
        assertFalse(normal.mustRecuseReporterCluster());
        assertFalse(normal.escalateToStewards());
    }

    @Test
    void rogueOwnerCircuitBreakerTriggersAbove20PercentOverturnOrHashTamper() {
        // Exactly 20% (2/10) -> NOT triggered
        CircuitBreakerVerdict atThreshold = engine.evaluateRogueOwnerCircuitBreaker(2, 10, 0.5, 0.10, false);
        assertFalse(atThreshold.triggered());
        assertEquals(1.0, atThreshold.newSlashFactor(), 1e-9);

        // >20% (3/9 = 33.3%) but below minAdjudicatedForBreaker (10) -> NOT triggered
        CircuitBreakerVerdict smallSample = engine.evaluateRogueOwnerCircuitBreaker(3, 9, 0.5, 0.10, false);
        assertFalse(smallSample.triggered());

        // >20% (3/10 = 30%) over >= 10 cases -> TRIGGERED & slashed below L2 threshold (0.45)
        CircuitBreakerVerdict triggered = engine.evaluateRogueOwnerCircuitBreaker(3, 10, 0.5, 0.10, false);
        assertTrue(triggered.triggered());
        assertFalse(triggered.permanentRevoke());
        assertTrue(triggered.newSlashFactor() < 0.45, "Rogue owner must be slashed below 0.45");

        // Legitimate raid wave: high volumeZScore (6.0) but very low rejectionRate (0.04) -> NOT triggered
        CircuitBreakerVerdict raidWave = engine.evaluateRogueOwnerCircuitBreaker(0, 15, 6.0, 0.04, false);
        assertFalse(raidWave.triggered());

        // Bogus spam flood: high volumeZScore (4.5) + high rejectionRate (0.55) -> TRIGGERED
        CircuitBreakerVerdict spamFlood = engine.evaluateRogueOwnerCircuitBreaker(0, 5, 4.5, 0.55, false);
        assertTrue(spamFlood.triggered());
        assertFalse(spamFlood.permanentRevoke());
        assertTrue(spamFlood.newSlashFactor() < 0.30);

        // Audit hash-chain tampering -> immediate PERMANENT revocation (slashFactor = 0.0)
        CircuitBreakerVerdict tampered = engine.evaluateRogueOwnerCircuitBreaker(0, 0, 0.0, 0.0, true);
        assertTrue(tampered.triggered());
        assertTrue(tampered.permanentRevoke());
        assertEquals(0.0, tampered.newSlashFactor(), 1e-9);
    }

    @Test
    void reporterAccuracyDoesNotOverflowOnExtremeIntegerCounts() {
        ReporterCredibility halfSplit = engine.reporterAccuracy(Integer.MAX_VALUE, Integer.MAX_VALUE, 0);
        assertTrue(Double.isFinite(halfSplit.accuracy()));
        assertTrue(Double.isFinite(halfSplit.votingWeight()));
        assertEquals(0.5, halfSplit.accuracy(), 1e-6);
        assertEquals(0.04, halfSplit.votingWeight(), 1e-6);

        ReporterCredibility allMax = engine.reporterAccuracy(Integer.MAX_VALUE, Integer.MAX_VALUE, Integer.MAX_VALUE);
        assertTrue(Double.isFinite(allMax.accuracy()));
        assertEquals(0.2, allMax.accuracy(), 1e-6);
        assertEquals(0.0, allMax.votingWeight(), 1e-9);

        ReporterCredibility negativeClamped = engine.reporterAccuracy(Integer.MIN_VALUE, Integer.MIN_VALUE, Integer.MIN_VALUE);
        assertEquals(0.5, negativeClamped.accuracy(), 1e-9);
        assertEquals(0.04, negativeClamped.votingWeight(), 1e-9);
    }

    @Test
    void eigenTrustGuardsAgainstRowSumOverflowInfinityAndNaN() {
        List<String> servers = List.of("steward-1", "peer-a", "peer-b", "poison-c");
        Map<String, Map<String, Double>> extremeGraph = new HashMap<>();
        // Sum of two Double.MAX_VALUE edges would overflow to +Infinity without row pre-scaling!
        extremeGraph.put("steward-1", Map.of(
                "peer-a", Double.MAX_VALUE,
                "peer-b", Double.MAX_VALUE,
                "poison-c", Double.POSITIVE_INFINITY
        ));
        extremeGraph.put("peer-a", Map.of(
                "steward-1", Double.MAX_VALUE,
                "peer-b", Double.MAX_VALUE / 2.0,
                "poison-c", Double.NaN
        ));
        extremeGraph.put("peer-b", Map.of(
                "steward-1", Double.MAX_VALUE,
                "peer-a", Double.MAX_VALUE / 2.0
        ));
        extremeGraph.put("poison-c", Map.of(
                "steward-1", Double.POSITIVE_INFINITY,
                "peer-a", Double.NaN
        ));

        Map<String, Double> scores = engine.computeEigenTrust(servers, extremeGraph, Set.of("steward-1"), 40);
        for (Map.Entry<String, Double> e : scores.entrySet()) {
            assertTrue(Double.isFinite(e.getValue()), "Score for " + e.getKey() + " must be finite");
            assertTrue(e.getValue() >= 0.0 && e.getValue() <= 1.0,
                    "Score for " + e.getKey() + " must be in [0, 1], got " + e.getValue());
        }
        assertEquals(1.0, scores.get("steward-1"), 1e-6);
        assertEquals(scores.get("peer-a"), scores.get("peer-b"), 1e-6,
                "Symmetric Double.MAX_VALUE peers must receive identical finite EigenTrust scores");
        assertTrue(scores.get("peer-a") > 0.3);
        assertEquals(0.0, scores.get("poison-c"), 1e-9,
                "Non-finite Infinity/NaN incoming edges must be ignored");
    }

    @Test
    void governanceParametersEnforcesEigenTrustDampingBounds() {
        GovernanceParameters d = GovernanceParameters.defaults();
        double[] invalidDampings = new double[] {
                -0.1, 0.0, 0.0499, 0.9501, 1.0, Double.NaN, Double.POSITIVE_INFINITY
        };
        for (double bad : invalidDampings) {
            assertThrows(IllegalArgumentException.class, () -> new GovernanceParameters(
                    d.clusterCap(), d.fedTau(), d.trustBaseline(), d.recoveryMax(),
                    d.recoveryHalfSatHours(), d.cleanGateDays(), d.wFed(), d.wLocal(),
                    d.wEvasion(), d.wVel(), d.recidivismStep(), d.recidivismMaxCount(),
                    d.recidivismCap(), d.overturnRateThreshold(), d.minAdjudicatedForBreaker(),
                    bad, d.maturityRampDays()
            ), "eigenTrustDamping=" + bad + " must be rejected");
        }

        // Exact inclusive bounds [0.05, 0.95] must be accepted
        for (double valid : new double[] {0.05, 0.95}) {
            GovernanceParameters ok = new GovernanceParameters(
                    d.clusterCap(), d.fedTau(), d.trustBaseline(), d.recoveryMax(),
                    d.recoveryHalfSatHours(), d.cleanGateDays(), d.wFed(), d.wLocal(),
                    d.wEvasion(), d.wVel(), d.recidivismStep(), d.recidivismMaxCount(),
                    d.recidivismCap(), d.overturnRateThreshold(), d.minAdjudicatedForBreaker(),
                    valid, d.maturityRampDays()
            );
            assertEquals(valid, ok.eigenTrustDamping(), 1e-9);
        }
    }
}
