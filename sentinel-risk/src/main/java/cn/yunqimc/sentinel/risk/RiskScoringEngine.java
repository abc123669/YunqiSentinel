package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Mathematically grounded decoupled Trust/Risk and Hard-Gated Wanted Level engine.
 *
 * <p>Core invariants enforced structurally and mathematically:
 * <ol>
 *   <li>Identity Namespace Rule: non-federatable ({@code OFFLINE_LOCAL}) identities always
 *       yield {@code federatedRisk = 0.0}, {@code velocityRisk = 0.0}, and {@code corroboratingClusters = 0}.</li>
 *   <li>Per-Operator-Cluster Cap ({@code M_cap = 26.0}, {@code tau = 45.0}): a single cluster's
 *       federated risk is bounded by {@code 100 * (1 - exp(-26/45)) = 43.89 < 60}.</li>
 *   <li>Hard Evidence &amp; Corroboration Gates: a single unreviewed server can NEVER push a player
 *       above {@link WantedLevel#L2_CAUTION}, regardless of strike count or severity.</li>
 *   <li>Overturned appeals contribute {@code 0.0} impact and do not block clean-playtime recovery.</li>
 * </ol>
 */
public final class RiskScoringEngine {
    private static final double SECONDS_PER_DAY = 86_400.0;
    private static final long SECONDS_PER_DAY_LONG = 86_400L;
    private static final long VELOCITY_WINDOW_SECONDS = 86_400L;
    private static final double VELOCITY_HALF_LIFE_HOURS = 48.0;
    private static final long RECIDIVISM_WINDOW_SECONDS = 180L * SECONDS_PER_DAY_LONG;
    private static final double DAILY_PLAYTIME_CAP_HOURS = 2.0;
    private static final double LOCAL_E0_WEIGHT = 0.30;
    private static final long MAX_FUTURE_SKEW_SECONDS = 300L;
    private static final double MIN_ACTIVE_DECAYED_IMPACT = 0.5;
    private static final double EPS = 1e-9;

    private final GovernanceParameters params;

    public RiskScoringEngine() {
        this(GovernanceParameters.DEFAULT);
    }

    public RiskScoringEngine(GovernanceParameters params) {
        this.params = Objects.requireNonNull(params, "params");
    }

    public GovernanceParameters parameters() {
        return params;
    }

    /**
     * Evaluates a player's full decoupled Trust Score, Dynamic Risk, channel breakdown,
     * and Hard-Gated Wanted Level (L0-L5) with human-readable explanations.
     */
    public RiskProfile evaluate(
            PlayerIdentity id,
            List<AdjudicatedIncident> incidents,
            List<CleanPlaytimeRecord> playtime,
            double evasionRisk,
            long nowEpochSec
    ) {
        Objects.requireNonNull(id, "id");
        List<AdjudicatedIncident> safeIncidents = sanitizeIncidents(incidents);
        List<CleanPlaytimeRecord> safePlaytime = sanitizePlaytime(playtime);
        double clampedEvasion = sanitizeScore(evasionRisk);

        List<String> explanations = new ArrayList<>();
        boolean federatable = id.isFederatable();

        int overturnedCount = 0;
        int ignoredFedE0Count = 0;
        int ignoredFutureCount = 0;
        List<AdjudicatedIncident> fedIncidents = new ArrayList<>();
        List<AdjudicatedIncident> localIncidents = new ArrayList<>();

        for (AdjudicatedIncident inc : safeIncidents) {
            if (inc.overturned()) {
                overturnedCount++;
                continue;
            }
            if (isFutureDated(inc.occurredAtEpochSec(), nowEpochSec)) {
                ignoredFutureCount++;
                continue;
            }
            if (inc.localOnly()) {
                localIncidents.add(inc);
            } else if (federatable) {
                if (inc.evidenceTier() == EvidenceTier.E0_ASSERTION) {
                    ignoredFedE0Count++;
                } else {
                    fedIncidents.add(inc);
                }
            }
        }

        if (!federatable) {
            explanations.add("Identity namespace " + id.namespace()
                    + " is non-federatable; federatedRisk and velocityRisk are forced to 0.0 (local scoring only).");
        }
        if (overturnedCount > 0) {
            explanations.add("Excluded " + overturnedCount + " overturned incident(s) (0.0 impact).");
        }
        if (ignoredFutureCount > 0) {
            explanations.add("Excluded " + ignoredFutureCount + " future-dated incident(s) (> "
                    + MAX_FUTURE_SKEW_SECONDS + "s ahead of evaluation clock).");
        }
        if (ignoredFedE0Count > 0) {
            explanations.add("Excluded " + ignoredFedE0Count + " federated E0 assertion-only report(s) (0.0 federated impact).");
        }

        // 1. Federated Risk with recidivism, half-life decay, and per-operator-cluster cap
        double federatedRisk = 0.0;
        int corroboratingClusters = 0;
        int decayedExcludedCount = 0;
        List<AdjudicatedIncident> activeFedIncidents = new ArrayList<>();
        if (federatable && !fedIncidents.isEmpty()) {
            int fedRecidivismPrior = countDistinctClusterDaysIn180d(fedIncidents, nowEpochSec, false);
            double fedRho = computeRecidivismMultiplier(fedRecidivismPrior);

            Map<String, Double> clusterRawImpact = new HashMap<>();
            Set<String> activeFedClusters = new HashSet<>();
            for (AdjudicatedIncident inc : fedIncidents) {
                double impact = computeDecayedImpact(inc, fedRho, nowEpochSec, false);
                String cluster = normalizeClusterId(inc.operatorClusterId());
                if (impact >= MIN_ACTIVE_DECAYED_IMPACT) {
                    activeFedIncidents.add(inc);
                    activeFedClusters.add(cluster);
                } else if (inc.serverCredibilityAtTime() > 0.0) {
                    decayedExcludedCount++;
                }
                if (impact > 0.0) {
                    clusterRawImpact.merge(cluster, impact, Double::sum);
                }
            }

            double totalCappedMass = 0.0;
            int cappedClusterCount = 0;
            for (Map.Entry<String, Double> entry : clusterRawImpact.entrySet()) {
                double raw = entry.getValue();
                double capped = Math.min(params.clusterCap(), raw);
                if (raw > params.clusterCap() + EPS) {
                    cappedClusterCount++;
                }
                totalCappedMass += capped;
            }
            corroboratingClusters = activeFedClusters.size();
            federatedRisk = saturationScore(totalCappedMass);

            if (fedRho > 1.0 + EPS) {
                explanations.add(String.format(Locale.ROOT,
                        "Federated recidivism multiplier %.2fx applied (%d prior active cluster-day(s) in 180d).",
                        fedRho, fedRecidivismPrior));
            }
            if (cappedClusterCount > 0) {
                explanations.add(String.format(Locale.ROOT,
                        "Per-operator-cluster cap (M_cap=%.1f) clamped %d cluster(s); R_fed=%.2f across %d corroborating cluster(s).",
                        params.clusterCap(), cappedClusterCount, federatedRisk, corroboratingClusters));
            } else if (corroboratingClusters > 0) {
                explanations.add(String.format(Locale.ROOT,
                        "Federated risk R_fed=%.2f from %d corroborating cluster(s).",
                        federatedRisk, corroboratingClusters));
            }
        }

        // 2. Local Risk
        double localRisk = 0.0;
        List<AdjudicatedIncident> activeLocalIncidents = new ArrayList<>();
        if (!localIncidents.isEmpty()) {
            int localRecidivismPrior = countDistinctClusterDaysIn180d(localIncidents, nowEpochSec, true);
            double localRho = computeRecidivismMultiplier(localRecidivismPrior);
            double localMass = 0.0;
            for (AdjudicatedIncident inc : localIncidents) {
                double impact = computeDecayedImpact(inc, localRho, nowEpochSec, true);
                if (impact >= MIN_ACTIVE_DECAYED_IMPACT) {
                    activeLocalIncidents.add(inc);
                } else if (inc.serverCredibilityAtTime() > 0.0) {
                    decayedExcludedCount++;
                }
                localMass += impact;
            }
            localRisk = saturationScore(localMass);
            if (!activeLocalIncidents.isEmpty()) {
                explanations.add(String.format(Locale.ROOT,
                        "Local risk R_local=%.2f from %d active local incident(s).",
                        localRisk, activeLocalIncidents.size()));
            }
        }
        if (decayedExcludedCount > 0) {
            explanations.add("Excluded " + decayedExcludedCount
                    + " ancient decayed incident(s) (decayed impact < 0.5) from active wanted-level gates.");
        }

        // 3. Cross-Cluster Velocity Risk (distinct clusters within 24h with 48h half-life decay)
        double velocityRisk = federatable ? computeVelocityRisk(activeFedIncidents, nowEpochSec) : 0.0;
        if (velocityRisk > 0.0) {
            explanations.add(String.format(Locale.ROOT,
                    "Cross-cluster burst velocity R_vel=%.2f (24h multi-cluster spike with 48h half-life decay).",
                    velocityRisk));
        }
        if (clampedEvasion > 0.0) {
            explanations.add(String.format(Locale.ROOT,
                    "Ban evasion channel input R_evasion=%.2f.", clampedEvasion));
        }

        // 4. Composite Dynamic Risk [0, 100]
        double dynamicRisk = computeCompositeDynamicRisk(
                federatable, federatedRisk, localRisk, clampedEvasion, velocityRisk);

        // 5. Hard-Gated Wanted Level (L0-L5) — only active (non-decayed, impact >= 0.5) incidents count toward gates
        WantedLevel wantedLevel = determineWantedLevel(
                federatable, dynamicRisk, activeFedIncidents, activeLocalIncidents, explanations);

        // 6. Positive Clean-Playtime Recovery B(u, t) & Decoupled Trust Score [0, 100]
        boolean hasRecentBlockingIncident = hasUnresolvedL2PlusInCleanGate(
                federatable, fedIncidents, localIncidents, wantedLevel, nowEpochSec);
        double effectivePlaytimeHours = computeEffectivePlaytimeHours(safePlaytime, nowEpochSec);
        double recoveryBonus = 0.0;
        if (hasRecentBlockingIncident) {
            explanations.add("Playtime trust recovery gated to 0.0: unresolved L2+ incident within past "
                    + params.cleanGateDays() + " days.");
        } else if (effectivePlaytimeHours > 0.0) {
            recoveryBonus = params.recoveryMax()
                    * (effectivePlaytimeHours / (effectivePlaytimeHours + params.recoveryHalfSatHours()));
            explanations.add(String.format(Locale.ROOT,
                    "Clean playtime recovery +%.2f trust (H_eff=%.2fh, 2.0h/day cap, %dd clean gate satisfied).",
                    recoveryBonus, effectivePlaytimeHours, params.cleanGateDays()));
        }

        double trustPenalty = federatable ? Math.max(federatedRisk, localRisk) : localRisk;
        double trustScore = clamp(params.trustBaseline() + recoveryBonus - trustPenalty, 0.0, 100.0);

        int activeStrikeCount = (federatable ? activeFedIncidents.size() : 0) + activeLocalIncidents.size();
        explanations.add(String.format(Locale.ROOT,
                "Final profile: Wanted=%s, DynamicRisk=%.2f, Trust=%.2f (activeStrikes=%d, clusters=%d).",
                wantedLevel.name(), dynamicRisk, trustScore, activeStrikeCount, corroboratingClusters));

        return new RiskProfile(
                id,
                round2(trustScore),
                round2(dynamicRisk),
                round2(federatedRisk),
                round2(localRisk),
                round2(clampedEvasion),
                round2(velocityRisk),
                wantedLevel,
                activeStrikeCount,
                corroboratingClusters,
                nowEpochSec,
                List.copyOf(explanations)
        );
    }

    /**
     * Computes recidivism multiplier {@code min(cap, 1.0 + step * min(n180d, maxCount))}.
     */
    public double computeRecidivismMultiplier(int priorIncidentsIn180d) {
        int clamped = Math.max(0, Math.min(priorIncidentsIn180d, params.recidivismMaxCount()));
        return Math.min(params.recidivismCap(), 1.0 + params.recidivismStep() * clamped);
    }

    /**
     * Computes exponential half-life decayed impact:
     * {@code D_i(t) = w_sev * q_ev * c_s * rho_u * 2^(-dt / H_sev)}.
     */
    public double computeDecayedImpact(
            AdjudicatedIncident incident,
            double recidivismMultiplier,
            long nowEpochSec,
            boolean localMode
    ) {
        Objects.requireNonNull(incident, "incident");
        if (incident.overturned() || isFutureDated(incident.occurredAtEpochSec(), nowEpochSec)) {
            return 0.0;
        }
        double evidenceWeight;
        if (localMode) {
            evidenceWeight = incident.evidenceTier() == EvidenceTier.E0_ASSERTION
                    ? LOCAL_E0_WEIGHT
                    : incident.evidenceTier().weightMultiplier();
        } else {
            if (incident.localOnly() || incident.evidenceTier() == EvidenceTier.E0_ASSERTION) {
                return 0.0;
            }
            evidenceWeight = incident.evidenceTier().weightMultiplier();
        }
        double credibility = incident.serverCredibilityAtTime();
        if (evidenceWeight <= 0.0 || credibility <= 0.0) {
            return 0.0;
        }
        double deltaDays = (nowEpochSec <= incident.occurredAtEpochSec())
                ? 0.0
                : ((double) nowEpochSec - (double) incident.occurredAtEpochSec()) / SECONDS_PER_DAY;
        double halfLifeDays = incident.severity().halfLifeDays();
        double decay = Math.pow(2.0, -deltaDays / halfLifeDays);
        double rho = Math.max(1.0, recidivismMultiplier);
        return incident.severity().baseWeight() * evidenceWeight * credibility * rho * decay;
    }

    /**
     * Computes effective credibility-weighted playtime hours enforcing the 2.0h/day global cap.
     */
    public double computeEffectivePlaytimeHours(List<CleanPlaytimeRecord> playtime, long nowEpochSec) {
        if (playtime == null || playtime.isEmpty()) {
            return 0.0;
        }
        long nowEpochDay = Math.floorDiv(nowEpochSec, SECONDS_PER_DAY_LONG);
        Map<Long, List<CleanPlaytimeRecord>> byDay = new HashMap<>();
        for (CleanPlaytimeRecord rec : playtime) {
            if (rec == null || rec.hoursPlayed() <= 0.0 || rec.serverCredibility() <= 0.0) {
                continue;
            }
            if (rec.epochDay() > nowEpochDay) {
                continue;
            }
            byDay.computeIfAbsent(rec.epochDay(), ignored -> new ArrayList<>()).add(rec);
        }

        double totalEffectiveHours = 0.0;
        for (List<CleanPlaytimeRecord> dayRecords : byDay.values()) {
            dayRecords.sort(Comparator.comparingDouble(CleanPlaytimeRecord::serverCredibility).reversed());
            double remainingDailyHours = DAILY_PLAYTIME_CAP_HOURS;
            for (CleanPlaytimeRecord rec : dayRecords) {
                if (remainingDailyHours <= 0.0) {
                    break;
                }
                double counted = Math.min(remainingDailyHours, rec.hoursPlayed());
                totalEffectiveHours += counted * rec.serverCredibility();
                remainingDailyHours -= counted;
            }
        }
        return totalEffectiveHours;
    }

    private double computeVelocityRisk(List<AdjudicatedIncident> fedIncidents, long nowEpochSec) {
        List<AdjudicatedIncident> credible = new ArrayList<>();
        for (AdjudicatedIncident inc : fedIncidents) {
            if (inc.serverCredibilityAtTime() > 0.0) {
                credible.add(inc);
            }
        }
        if (credible.size() < 2) {
            return 0.0;
        }

        double maxVelocity = 0.0;
        for (AdjudicatedIncident anchor : credible) {
            long windowEnd = anchor.occurredAtEpochSec();
            long windowStart = safeSubtract(windowEnd, VELOCITY_WINDOW_SECONDS);
            Set<String> clustersIn24h = new HashSet<>();
            for (AdjudicatedIncident candidate : credible) {
                long ts = candidate.occurredAtEpochSec();
                if (ts >= windowStart && ts <= windowEnd) {
                    clustersIn24h.add(normalizeClusterId(candidate.operatorClusterId()));
                }
            }
            int distinct = clustersIn24h.size();
            if (distinct >= 2) {
                double baseVelocity = Math.min(100.0, (distinct - 1) * 35.0);
                double ageHours = (nowEpochSec <= windowEnd)
                        ? 0.0
                        : ((double) nowEpochSec - (double) windowEnd) / 3600.0;
                double decayed = baseVelocity * Math.pow(2.0, -ageHours / VELOCITY_HALF_LIFE_HOURS);
                if (decayed > maxVelocity) {
                    maxVelocity = decayed;
                }
            }
        }
        return clamp(maxVelocity, 0.0, 100.0);
    }

    private double computeCompositeDynamicRisk(
            boolean federatable,
            double federatedRisk,
            double localRisk,
            double evasionRisk,
            double velocityRisk
    ) {
        double linear = params.wFed() * federatedRisk
                + params.wLocal() * localRisk
                + params.wEvasion() * evasionRisk
                + params.wVel() * velocityRisk;

        double localScale = params.wLocal() <= 0.0
                ? 0.0
                : Math.min(1.0, params.wLocal() / GovernanceParameters.DEFAULT_W_LOCAL);
        double localBase = localRisk * localScale;

        if (!federatable) {
            double localBoosted = localBase
                    + (100.0 - localBase) * ((params.wEvasion() * evasionRisk) / 100.0);
            return clamp(Math.max(linear, localBoosted), 0.0, 100.0);
        }

        double fedScale = params.wFed() <= 0.0
                ? 0.0
                : Math.min(1.0, params.wFed() / GovernanceParameters.DEFAULT_W_FED);
        double fedBase = federatedRisk * fedScale;
        double fedBoosted = fedBase
                + (100.0 - fedBase)
                * ((params.wLocal() * localRisk + params.wEvasion() * evasionRisk + params.wVel() * velocityRisk) / 100.0);
        double localBoosted = localBase
                + (100.0 - localBase)
                * ((params.wEvasion() * evasionRisk + params.wVel() * velocityRisk) / 100.0);

        return clamp(Math.max(linear, Math.max(fedBoosted, localBoosted)), 0.0, 100.0);
    }

    private WantedLevel determineWantedLevel(
            boolean federatable,
            double dynamicRisk,
            List<AdjudicatedIncident> fedIncidents,
            List<AdjudicatedIncident> localIncidents,
            List<String> explanations
    ) {
        if (federatable) {
            Map<String, Double> e2ClusterMaxCred = new HashMap<>();
            Map<String, Integer> e2ClusterMaxReviewers = new HashMap<>();
            Map<String, Double> e1ClusterMaxCred = new HashMap<>();
            boolean hasCriticalExploitOrRaidE3 = false;
            boolean hasEmergencyCouncilApproved = false;
            boolean hasPeerReviewedE2 = false;

            for (AdjudicatedIncident inc : fedIncidents) {
                if (inc.serverCredibilityAtTime() <= 0.0) {
                    continue;
                }
                String cluster = normalizeClusterId(inc.operatorClusterId());
                if (inc.evidenceTier().isAtLeast(EvidenceTier.E1_TELEMETRY)) {
                    e1ClusterMaxCred.merge(cluster, inc.serverCredibilityAtTime(), Math::max);
                }
                boolean isVerifiedE2Plus = inc.evidenceTier().isAtLeast(EvidenceTier.E2_PEER_VERIFIED)
                        && inc.verifiedReviewerCount() >= 1;
                if (isVerifiedE2Plus) {
                    e2ClusterMaxCred.merge(cluster, inc.serverCredibilityAtTime(), Math::max);
                    e2ClusterMaxReviewers.merge(cluster, inc.verifiedReviewerCount(), Math::max);
                    if (inc.verifiedReviewerCount() >= 2) {
                        hasPeerReviewedE2 = true;
                    }
                }
                if (inc.emergencyCouncilApproved()) {
                    hasEmergencyCouncilApproved = true;
                }
                if (inc.severity() == Severity.CRITICAL
                        && (inc.category() == IncidentCategory.EXPLOIT_CRASH
                        || inc.category() == IncidentCategory.HARASSMENT_RAID)
                        && inc.evidenceTier() == EvidenceTier.E3_CORROBORATED
                        && inc.verifiedReviewerCount() >= 1) {
                    hasCriticalExploitOrRaidE3 = true;
                }
            }

            int distinctE2Clusters = e2ClusterMaxCred.size();
            double sumE2Cred = e2ClusterMaxCred.values().stream().mapToDouble(Double::doubleValue).sum();
            // Conservative lower bound on distinct independent reviewers across clusters:
            // using max instead of sum prevents double-counting the same reviewer(s) across clusters.
            int distinctReviewers = e2ClusterMaxReviewers.values().stream().mapToInt(Integer::intValue).max().orElse(0);

            // L5: (R >= 90 or CRITICAL EXPLOIT_CRASH/HARASSMENT_RAID with E3) AND (>= 3 distinct clusters with E2+ OR emergencyCouncilApproved)
            if ((dynamicRisk >= 90.0 - EPS || hasCriticalExploitOrRaidE3)
                    && (distinctE2Clusters >= 3 || hasEmergencyCouncilApproved)) {
                explanations.add("Wanted L5 gate met: critical threat corroborated by "
                        + (hasEmergencyCouncilApproved ? "emergency council approval" : distinctE2Clusters + " distinct E2+ clusters") + ".");
                return WantedLevel.L5_CRITICAL_THREAT;
            }

            // L4: R >= 75 AND >= 2 distinct clusters with E2+ (sum(c_k) >= 1.4) AND >= 3 distinct independent reviewers
            if (dynamicRisk >= 75.0 - EPS
                    && distinctE2Clusters >= 2
                    && sumE2Cred >= 1.4 - EPS
                    && distinctReviewers >= 3) {
                explanations.add(String.format(Locale.ROOT,
                        "Wanted L4 gate met: R=%.2f >= 75, %d E2+ clusters (sum c_k=%.2f >= 1.4), >=%d distinct independent reviewers.",
                        dynamicRisk, distinctE2Clusters, sumE2Cred, distinctReviewers));
                return WantedLevel.L4_WANTED;
            }

            // L3: R >= 60 AND ((>= 2 distinct clusters with c_k >= 0.50, sum >= 1.1 and E1+) OR (>= 1 E2 bundle verified by >= 2 independent reviewers))
            int qualifiedE1Clusters = 0;
            double sumQualifiedE1Cred = 0.0;
            for (double ck : e1ClusterMaxCred.values()) {
                if (ck >= 0.50 - EPS) {
                    qualifiedE1Clusters++;
                    sumQualifiedE1Cred += ck;
                }
            }
            boolean l3MultiCluster = qualifiedE1Clusters >= 2 && sumQualifiedE1Cred >= 1.1 - EPS;
            if (dynamicRisk >= 60.0 - EPS && (l3MultiCluster || hasPeerReviewedE2)) {
                explanations.add(l3MultiCluster
                        ? String.format(Locale.ROOT,
                        "Wanted L3 gate met: R=%.2f >= 60 across %d E1+ clusters (sum c_k=%.2f >= 1.1).",
                        dynamicRisk, qualifiedE1Clusters, sumQualifiedE1Cred)
                        : String.format(Locale.ROOT,
                        "Wanted L3 gate met: R=%.2f >= 60 with peer-verified E2+ bundle (>= 2 independent reviewers).",
                        dynamicRisk));
                return WantedLevel.L3_WATCHLIST;
            }

            if (dynamicRisk >= 60.0 - EPS) {
                explanations.add("Wanted level hard-capped at <= L2: multi-cluster corroboration or >=2 independent E2 reviewers required for L3+.");
            }
        }

        // L2: R >= 40 AND >= 1 E1+ bundle with c_s >= 0.45
        boolean hasQualifiedE1ForL2 = hasQualifiedBundle(federatable, fedIncidents, localIncidents, 0.45 - EPS);
        if (dynamicRisk >= 40.0 - EPS && hasQualifiedE1ForL2) {
            explanations.add(String.format(Locale.ROOT,
                    "Wanted L2 gate met: R=%.2f >= 40 with E1+ evidence (c_s >= 0.45).", dynamicRisk));
            return WantedLevel.L2_CAUTION;
        }

        // L1: R >= 20 OR >= 1 E1+ bundle
        boolean hasAnyE1 = hasQualifiedBundle(federatable, fedIncidents, localIncidents, 0.0);
        if (dynamicRisk >= 20.0 - EPS || hasAnyE1) {
            explanations.add(String.format(Locale.ROOT,
                    "Wanted L1 advisory: R=%.2f%s.", dynamicRisk, hasAnyE1 ? " with >=1 E1+ bundle" : ""));
            return WantedLevel.L1_ADVISORY;
        }

        return WantedLevel.L0_CLEAN;
    }

    private boolean hasQualifiedBundle(
            boolean federatable,
            List<AdjudicatedIncident> fedIncidents,
            List<AdjudicatedIncident> localIncidents,
            double minCredibility
    ) {
        if (federatable) {
            for (AdjudicatedIncident inc : fedIncidents) {
                if (inc.evidenceTier().isAtLeast(EvidenceTier.E1_TELEMETRY)
                        && inc.serverCredibilityAtTime() >= minCredibility
                        && inc.serverCredibilityAtTime() > 0.0) {
                    return true;
                }
            }
        }
        for (AdjudicatedIncident inc : localIncidents) {
            if (inc.evidenceTier().isAtLeast(EvidenceTier.E1_TELEMETRY)
                    && inc.serverCredibilityAtTime() >= minCredibility
                    && inc.serverCredibilityAtTime() > 0.0) {
                return true;
            }
        }
        return false;
    }

    private boolean hasUnresolvedL2PlusInCleanGate(
            boolean federatable,
            List<AdjudicatedIncident> fedIncidents,
            List<AdjudicatedIncident> localIncidents,
            WantedLevel wantedLevel,
            long nowEpochSec
    ) {
        long gateWindowSeconds = params.cleanGateDays() * SECONDS_PER_DAY_LONG;
        if (gateWindowSeconds <= 0L) {
            return false;
        }
        if (federatable && hasBlockingIncidentInWindow(fedIncidents, wantedLevel, nowEpochSec, gateWindowSeconds)) {
            return true;
        }
        return hasBlockingIncidentInWindow(localIncidents, wantedLevel, nowEpochSec, gateWindowSeconds);
    }

    private boolean hasBlockingIncidentInWindow(
            List<AdjudicatedIncident> incidents,
            WantedLevel wantedLevel,
            long nowEpochSec,
            long gateWindowSeconds
    ) {
        long minEpochSec = safeSubtract(nowEpochSec, gateWindowSeconds);
        for (AdjudicatedIncident inc : incidents) {
            if (inc.overturned() || inc.serverCredibilityAtTime() <= 0.0) {
                continue;
            }
            if (isFutureDated(inc.occurredAtEpochSec(), nowEpochSec) || inc.occurredAtEpochSec() < minEpochSec) {
                continue;
            }
            boolean hasSubstantiveEvidence = inc.localOnly()
                    || inc.evidenceTier().isAtLeast(EvidenceTier.E1_TELEMETRY);
            if (!hasSubstantiveEvidence) {
                continue;
            }
            if (inc.severity().rank() >= Severity.MODERATE.rank()
                    || wantedLevel.isAtLeast(WantedLevel.L2_CAUTION)) {
                return true;
            }
        }
        return false;
    }

    private int countDistinctClusterDaysIn180d(
            List<AdjudicatedIncident> incidents,
            long nowEpochSec,
            boolean localMode
    ) {
        long minEpochSec = safeSubtract(nowEpochSec, RECIDIVISM_WINDOW_SECONDS);
        Set<String> clusterDays = new HashSet<>();
        for (AdjudicatedIncident inc : incidents) {
            if (inc.serverCredibilityAtTime() <= 0.0) {
                continue;
            }
            if (!isFutureDated(inc.occurredAtEpochSec(), nowEpochSec) && inc.occurredAtEpochSec() >= minEpochSec) {
                long epochDay = Math.floorDiv(inc.occurredAtEpochSec(), SECONDS_PER_DAY_LONG);
                String scope = localMode
                        ? normalizeClusterId(inc.serverKeyId())
                        : normalizeClusterId(inc.operatorClusterId());
                clusterDays.add(scope + ":" + epochDay);
            }
        }
        return Math.max(0, clusterDays.size() - 1);
    }

    private static String normalizeClusterId(String clusterId) {
        return clusterId == null ? "" : clusterId.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean isFutureDated(long occurredAtEpochSec, long nowEpochSec) {
        if (nowEpochSec > Long.MAX_VALUE - MAX_FUTURE_SKEW_SECONDS) {
            return false;
        }
        return occurredAtEpochSec > nowEpochSec + MAX_FUTURE_SKEW_SECONDS;
    }

    private static long safeSubtract(long a, long b) {
        try {
            return Math.subtractExact(a, b);
        } catch (ArithmeticException e) {
            return b >= 0L ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
    }

    private double saturationScore(double mass) {
        if (mass <= 0.0) {
            return 0.0;
        }
        return clamp(100.0 * (1.0 - Math.exp(-mass / params.fedTau())), 0.0, 100.0);
    }

    private static List<AdjudicatedIncident> sanitizeIncidents(List<AdjudicatedIncident> incidents) {
        if (incidents == null || incidents.isEmpty()) {
            return List.of();
        }
        List<AdjudicatedIncident> result = new ArrayList<>(incidents.size());
        for (AdjudicatedIncident inc : incidents) {
            if (inc != null) {
                result.add(inc);
            }
        }
        return result;
    }

    private static List<CleanPlaytimeRecord> sanitizePlaytime(List<CleanPlaytimeRecord> playtime) {
        if (playtime == null || playtime.isEmpty()) {
            return List.of();
        }
        List<CleanPlaytimeRecord> result = new ArrayList<>(playtime.size());
        for (CleanPlaytimeRecord rec : playtime) {
            if (rec != null) {
                result.add(rec);
            }
        }
        return result;
    }

    private static double sanitizeScore(double value) {
        return Double.isFinite(value) ? clamp(value, 0.0, 100.0) : 0.0;
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }
}
