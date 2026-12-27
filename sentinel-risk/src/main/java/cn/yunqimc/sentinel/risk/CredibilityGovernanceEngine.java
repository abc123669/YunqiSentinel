package cn.yunqimc.sentinel.risk;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Credibility, Anchored EigenTrust, Anti-Brigading, Conflict-of-Interest Recusal,
 * and Rogue-Owner Circuit Breaker governance engine.
 */
public final class CredibilityGovernanceEngine {
    private static final double WILSON_Z_95 = 1.96;
    private static final double NEUTRAL_APPEAL_PRIOR = 0.75;
    private static final double LN_2 = Math.log(2.0);

    private final GovernanceParameters params;

    public CredibilityGovernanceEngine() {
        this(GovernanceParameters.DEFAULT);
    }

    public CredibilityGovernanceEngine(GovernanceParameters params) {
        this.params = Objects.requireNonNull(params, "params");
    }

    public GovernanceParameters parameters() {
        return params;
    }

    /**
     * Computes Beta-Binomial reporter accuracy {@code A_r = (TP + 4) / (TP + FP + 3M + 8)}
     * and quadratic voting weight {@code v_r = max(0, 2 * A_r - 0.8)^2}.
     */
    public ReporterCredibility reporterAccuracy(int tp, int fp, int malicious) {
        double safeTp = Math.max(0, tp);
        double safeFp = Math.max(0, fp);
        double safeMalicious = Math.max(0, malicious);
        double accuracy = (safeTp + 4.0) / (safeTp + safeFp + 3.0 * safeMalicious + 8.0);
        double votingWeight = reporterVotingWeight(accuracy);
        return new ReporterCredibility(accuracy, votingWeight);
    }

    /**
     * Computes voting weight {@code v_r = max(0, 2 * A_r - 0.8)^2} from accuracy {@code A_r}.
     */
    public double reporterVotingWeight(double accuracy) {
        if (!Double.isFinite(accuracy)) {
            return 0.0;
        }
        double shifted = Math.max(0.0, 2.0 * accuracy - 0.8);
        return shifted * shifted;
    }

    /**
     * Computes the 95% (z = 1.96) Wilson score lower bound for binomial proportion {@code upheld / total}.
     */
    public double wilsonLowerBound(int upheld, int total) {
        if (total <= 0) {
            return 0.0;
        }
        int clampedUpheld = Math.max(0, Math.min(upheld, total));
        double n = total;
        double p = clampedUpheld / n;
        double z2 = WILSON_Z_95 * WILSON_Z_95;
        double denom = 1.0 + z2 / n;
        double center = p + z2 / (2.0 * n);
        double margin = WILSON_Z_95 * Math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n);
        return clamp((center - margin) / denom, 0.0, 1.0);
    }

    /**
     * Computes Anchored EigenTrust over the member server corroboration graph,
     * returning normalized scores {@code t_tilde_s in [0, 1]}.
     *
     * <p>Self-corroboration edges are strictly zeroed out, negative weights are ignored,
     * and damping ({@code alpha = eigenTrustDamping}) continuously pulls mass back to
     * pre-trusted {@code stewards}, defeating isolated or weakly connected Sybil collusion rings.
     */
    public Map<String, Double> computeEigenTrust(
            List<String> serverIds,
            Map<String, Map<String, Double>> corroborationMatrix,
            Set<String> stewards,
            int iterations
    ) {
        if (serverIds == null || serverIds.isEmpty()) {
            return Map.of();
        }
        List<String> nodes = new ArrayList<>(new LinkedHashSet<>(serverIds));
        nodes.removeIf(id -> id == null || id.isBlank());
        int n = nodes.size();
        if (n == 0) {
            return Map.of();
        }

        Map<String, Integer> indexById = new HashMap<>(n * 2);
        for (int i = 0; i < n; i++) {
            indexById.put(nodes.get(i), i);
        }

        Set<Integer> stewardIndices = new HashSet<>();
        if (stewards != null) {
            for (String s : stewards) {
                Integer idx = indexById.get(s);
                if (idx != null) {
                    stewardIndices.add(idx);
                }
            }
        }

        // Pre-trusted anchor vector p
        double[] p = new double[n];
        if (!stewardIndices.isEmpty()) {
            double weight = 1.0 / stewardIndices.size();
            for (int idx : stewardIndices) {
                p[idx] = weight;
            }
        } else {
            double uniform = 1.0 / n;
            for (int i = 0; i < n; i++) {
                p[i] = uniform;
            }
        }

        // Build row-stochastic local trust matrix C (zero diagonal, non-negative).
        // Pre-scale each row by its maximum finite positive weight so sums of large finite weights
        // (e.g. Double.MAX_VALUE) can never overflow to Infinity or produce NaN upon division.
        double[][] cMatrix = new double[n][n];
        for (int i = 0; i < n; i++) {
            Map<String, Double> row = corroborationMatrix == null ? null : corroborationMatrix.get(nodes.get(i));
            double rowMax = 0.0;
            if (row != null) {
                for (Map.Entry<String, Double> e : row.entrySet()) {
                    Integer j = indexById.get(e.getKey());
                    Double rawVal = e.getValue();
                    if (j == null || j == i || rawVal == null || !Double.isFinite(rawVal) || rawVal <= 0.0) {
                        continue;
                    }
                    if (rawVal > rowMax) {
                        rowMax = rawVal;
                    }
                }
            }
            double rowSum = 0.0;
            if (row != null && rowMax > 0.0) {
                for (Map.Entry<String, Double> e : row.entrySet()) {
                    Integer j = indexById.get(e.getKey());
                    Double rawVal = e.getValue();
                    if (j == null || j == i || rawVal == null || !Double.isFinite(rawVal) || rawVal <= 0.0) {
                        continue;
                    }
                    double scaled = rawVal / rowMax;
                    if (Double.isFinite(scaled) && scaled > 0.0) {
                        cMatrix[i][j] += scaled;
                        rowSum += scaled;
                    }
                }
            }
            if (Double.isFinite(rowSum) && rowSum > 0.0) {
                for (int j = 0; j < n; j++) {
                    cMatrix[i][j] /= rowSum;
                }
            } else {
                // Dangling node falls back to pre-trusted stewards distribution
                System.arraycopy(p, 0, cMatrix[i], 0, n);
            }
        }

        // Power iteration: t^(k+1) = (1 - alpha) * C^T * t^(k) + alpha * p
        double alpha = params.eigenTrustDamping();
        double oneMinusAlpha = 1.0 - alpha;
        double[] t = new double[n];
        System.arraycopy(p, 0, t, 0, n);

        int iters = Math.max(1, iterations);
        double[] next = new double[n];
        for (int iter = 0; iter < iters; iter++) {
            for (int j = 0; j < n; j++) {
                next[j] = alpha * p[j];
            }
            for (int i = 0; i < n; i++) {
                double ti = t[i];
                if (ti == 0.0) {
                    continue;
                }
                double scaled = oneMinusAlpha * ti;
                double[] row = cMatrix[i];
                for (int j = 0; j < n; j++) {
                    if (row[j] != 0.0) {
                        next[j] += scaled * row[j];
                    }
                }
            }
            double l1 = 0.0;
            for (double v : next) {
                if (Double.isFinite(v) && v > 0.0) {
                    l1 += v;
                }
            }
            if (Double.isFinite(l1) && l1 > 0.0) {
                for (int j = 0; j < n; j++) {
                    double v = (Double.isFinite(next[j]) && next[j] > 0.0) ? next[j] : 0.0;
                    t[j] = v / l1;
                }
            }
        }

        double maxT = 0.0;
        for (double v : t) {
            if (Double.isFinite(v) && v > maxT) {
                maxT = v;
            }
        }

        Map<String, Double> result = new LinkedHashMap<>(n * 2);
        for (int i = 0; i < n; i++) {
            double normalized = (Double.isFinite(t[i]) && maxT > 0.0) ? clamp(t[i] / maxT, 0.0, 1.0) : 0.0;
            result.put(nodes.get(i), normalized);
        }
        return Collections.unmodifiableMap(result);
    }

    /**
     * Combines Anchored EigenTrust score, Wilson 95% appeal survival lower bound,
     * 30-day maturity ramp, and governance slashing into a bounded server credibility score {@code c_s in [0, 1]}.
     */
    public double computeServerCredibility(
            double eigenTrustScore,
            int upheldAppeals,
            int totalAdjudicated,
            double ageDays,
            double slashFactor
    ) {
        double eigen = Double.isFinite(eigenTrustScore) ? clamp(eigenTrustScore, 0.0, 1.0) : 0.0;
        double slash = Double.isFinite(slashFactor) ? clamp(slashFactor, 0.0, 1.0) : 0.0;
        double safeAge = (!Double.isFinite(ageDays) || ageDays < 0.0) ? 0.0 : ageDays;
        double maturity = clamp(safeAge / params.maturityRampDays(), 0.0, 1.0);
        double appealSurvival = totalAdjudicated <= 0
                ? NEUTRAL_APPEAL_PRIOR
                : wilsonLowerBound(upheldAppeals, totalAdjudicated);

        // Geometric coupling ensures neither a zero-EigenTrust Sybil nor a zero-survival rogue steward retains weight
        double baseQuality = Math.sqrt(eigen * appealSurvival);
        return clamp(baseQuality * maturity * slash, 0.0, 1.0);
    }

    /**
     * Collapses multiple server keys within a single operator cluster by taking the {@code max}, NEVER the {@code sum}.
     */
    public double collapseClusterWeight(Map<String, Double> serverCredsInCluster) {
        if (serverCredsInCluster == null || serverCredsInCluster.isEmpty()) {
            return 0.0;
        }
        double max = 0.0;
        for (Double val : serverCredsInCluster.values()) {
            if (val != null && Double.isFinite(val)) {
                double clamped = clamp(val, 0.0, 1.0);
                if (clamped > max) {
                    max = clamped;
                }
            }
        }
        return max;
    }

    /**
     * Collapses each operator cluster's server credibilities to {@code max} per cluster.
     */
    public Map<String, Double> collapseAllClusterWeights(Map<String, ? extends Collection<Double>> credsByCluster) {
        if (credsByCluster == null || credsByCluster.isEmpty()) {
            return Map.of();
        }
        Map<String, Double> collapsed = new LinkedHashMap<>();
        for (Map.Entry<String, ? extends Collection<Double>> entry : credsByCluster.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank()) {
                continue;
            }
            double max = 0.0;
            Collection<Double> values = entry.getValue();
            if (values != null) {
                for (Double v : values) {
                    if (v != null && Double.isFinite(v)) {
                        max = Math.max(max, clamp(v, 0.0, 1.0));
                    }
                }
            }
            collapsed.put(entry.getKey(), max);
        }
        return Collections.unmodifiableMap(collapsed);
    }

    /**
     * Applies logarithmic anti-brigading burst compression within a 10-minute window:
     * {@code log2(1 + count)}.
     */
    public double brigadeCompressedWeight(int reportCountIn10MinWindow) {
        if (reportCountIn10MinWindow <= 0) {
            return 0.0;
        }
        return Math.log(1.0 + reportCountIn10MinWindow) / LN_2;
    }

    /**
     * Evaluates conflict-of-interest recusal rules when reviewing an incident report.
     * Any report targeting a privileged admin on the reporter's server or an account affiliated
     * with the reporter's own operator cluster forces recusal and independent steward escalation.
     */
    public RecusalDecision checkConflictOfInterest(
            String reporterClusterId,
            String targetAffiliationClusterId,
            boolean targetIsPrivilegedOnReporterServer
    ) {
        String reporter = normalizeCluster(reporterClusterId);
        String targetCluster = normalizeCluster(targetAffiliationClusterId);
        boolean sameCluster = !reporter.isEmpty() && reporter.equalsIgnoreCase(targetCluster);

        if (targetIsPrivilegedOnReporterServer && sameCluster) {
            return new RecusalDecision(
                    true,
                    true,
                    "Target is privileged on reporter's server and affiliated with reporter cluster '"
                            + reporter + "'; reporter cluster must recuse and escalate to independent stewards."
            );
        }
        if (targetIsPrivilegedOnReporterServer) {
            return new RecusalDecision(
                    true,
                    true,
                    "Target holds privileged/admin status on reporter's server; reporter cluster must recuse and escalate to independent stewards."
            );
        }
        if (sameCluster) {
            return new RecusalDecision(
                    true,
                    true,
                    "Reporter cluster '" + reporter
                            + "' matches target's affiliated operator cluster; must recuse and escalate to independent stewards."
            );
        }
        return new RecusalDecision(
                false,
                false,
                "No conflict of interest detected; standard cross-cluster review applies."
        );
    }

    /**
     * Evaluates the Rogue-Owner Circuit Breaker for a member server node.
     *
     * <p>Triggers on:
     * <ol>
     *   <li>Audit hash-chain tampering: immediate permanent key revocation ({@code slashFactor = 0.0}).</li>
     *   <li>Appeal overturn rate strictly exceeding {@code overturnRateThreshold} ({@code 20%})
     *       across at least {@code minAdjudicatedForBreaker} ({@code 10}) adjudicated cases in 90d.</li>
     *   <li>Anomalous report-flood volume combined with high reviewer rejection rate.</li>
     * </ol>
     */
    public CircuitBreakerVerdict evaluateRogueOwnerCircuitBreaker(
            int overturned90d,
            int adjudicated90d,
            double volumeZScore,
            double rejectionRate,
            boolean hashChainTampered
    ) {
        if (hashChainTampered) {
            return new CircuitBreakerVerdict(
                    true,
                    true,
                    0.0,
                    "Audit hash-chain tampering detected; permanent federation key revocation triggered."
            );
        }

        int safeOverturned = Math.max(0, overturned90d);
        int safeAdjudicated = Math.max(safeOverturned, Math.max(0, adjudicated90d));
        double safeZ = Double.isFinite(volumeZScore) ? volumeZScore : 0.0;
        double safeRejection = Double.isFinite(rejectionRate) ? clamp(rejectionRate, 0.0, 1.0) : 0.0;

        if (safeAdjudicated >= params.minAdjudicatedForBreaker()) {
            double overturnRate = (double) safeOverturned / safeAdjudicated;
            if (overturnRate > params.overturnRateThreshold()) {
                double newSlash = clamp(Math.max(0.05, 0.40 * (1.0 - overturnRate)), 0.0, 1.0);
                return new CircuitBreakerVerdict(
                        true,
                        false,
                        newSlash,
                        String.format(Locale.ROOT,
                                "Appeal overturn rate %.1f%% (%d/%d) exceeded %.1f%% threshold over >=%d cases; server credibility slashed to %.2fx.",
                                overturnRate * 100.0,
                                safeOverturned,
                                safeAdjudicated,
                                params.overturnRateThreshold() * 100.0,
                                params.minAdjudicatedForBreaker(),
                                newSlash)
                );
            }
        }

        boolean spamFlood = (safeZ >= 3.5 && safeRejection >= 0.35)
                || (safeZ >= 2.0 && safeRejection >= 0.50);
        if (spamFlood) {
            double newSlash = clamp(Math.max(0.10, 0.45 * (1.0 - safeRejection)), 0.0, 1.0);
            return new CircuitBreakerVerdict(
                    true,
                    false,
                    newSlash,
                    String.format(Locale.ROOT,
                            "Anomalous report-volume spike (z=%.2f) paired with high rejection rate (%.1f%%); server throttled and slashed to %.2fx.",
                            safeZ, safeRejection * 100.0, newSlash)
            );
        }

        return new CircuitBreakerVerdict(
                false,
                false,
                1.0,
                "Server node operating within governance thresholds."
        );
    }

    private static String normalizeCluster(String clusterId) {
        return clusterId == null ? "" : clusterId.trim();
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }
}
