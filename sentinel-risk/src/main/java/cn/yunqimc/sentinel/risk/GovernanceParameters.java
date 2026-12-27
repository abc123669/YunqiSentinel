package cn.yunqimc.sentinel.risk;

/**
 * Immutable governance and risk-scoring parameters with verified anti-abuse defaults.
 *
 * <p>Key structural invariants enforced by the defaults:
 * <ul>
 *   <li>Per-operator-cluster cap {@code M_cap = 26.0} with {@code tau = 45.0} guarantees
 *       {@code R_fed <= 100 * (1 - exp(-26/45)) = 43.89 < 60}, preventing any single
 *       unreviewed cluster from pushing federated risk into L3+.</li>
 *   <li>Trust baseline {@code 75.0} plus Michaelis-Menten clean playtime recovery up to
 *       {@code +25.0} (half-saturation {@code 40.0h}, gated by {@code 14} clean days)
 *       keeps long-term Trust decoupled from acute Dynamic Risk.</li>
 *   <li>Rogue-owner circuit breaker triggers when appeal overturn rate exceeds {@code 20%}
 *       over at least {@code 10} adjudicated cases, or immediately on tamper detection.</li>
 * </ul>
 */
public record GovernanceParameters(
        double clusterCap,
        double fedTau,
        double trustBaseline,
        double recoveryMax,
        double recoveryHalfSatHours,
        int cleanGateDays,
        double wFed,
        double wLocal,
        double wEvasion,
        double wVel,
        double recidivismStep,
        int recidivismMaxCount,
        double recidivismCap,
        double overturnRateThreshold,
        int minAdjudicatedForBreaker,
        double eigenTrustDamping,
        double maturityRampDays
) {
    public static final double DEFAULT_CLUSTER_CAP = 26.0;
    public static final double DEFAULT_FED_TAU = 45.0;
    public static final double DEFAULT_TRUST_BASELINE = 75.0;
    public static final double DEFAULT_RECOVERY_MAX = 25.0;
    public static final double DEFAULT_RECOVERY_HALF_SAT_HOURS = 40.0;
    public static final int DEFAULT_CLEAN_GATE_DAYS = 14;
    public static final double DEFAULT_W_FED = 0.55;
    public static final double DEFAULT_W_LOCAL = 0.25;
    public static final double DEFAULT_W_EVASION = 0.15;
    public static final double DEFAULT_W_VEL = 0.05;
    public static final double DEFAULT_RECIDIVISM_STEP = 0.25;
    public static final int DEFAULT_RECIDIVISM_MAX_COUNT = 4;
    public static final double DEFAULT_RECIDIVISM_CAP = 2.0;
    public static final double DEFAULT_OVERTURN_RATE_THRESHOLD = 0.20;
    public static final int DEFAULT_MIN_ADJUDICATED_FOR_BREAKER = 10;
    public static final double DEFAULT_EIGENTRUST_DAMPING = 0.20;
    public static final double MIN_EIGENTRUST_DAMPING = 0.05;
    public static final double MAX_EIGENTRUST_DAMPING = 0.95;
    public static final double DEFAULT_MATURITY_RAMP_DAYS = 30.0;

    public static final GovernanceParameters DEFAULT = defaults();

    public GovernanceParameters {
        requirePositiveFinite(clusterCap, "clusterCap");
        requirePositiveFinite(fedTau, "fedTau");
        requireInRange(trustBaseline, 0.0, 100.0, "trustBaseline");
        requireInRange(recoveryMax, 0.0, 100.0, "recoveryMax");
        requirePositiveFinite(recoveryHalfSatHours, "recoveryHalfSatHours");
        if (cleanGateDays < 0) {
            throw new IllegalArgumentException("cleanGateDays must be >= 0");
        }
        requireInRange(wFed, 0.0, 1.0, "wFed");
        requireInRange(wLocal, 0.0, 1.0, "wLocal");
        requireInRange(wEvasion, 0.0, 1.0, "wEvasion");
        requireInRange(wVel, 0.0, 1.0, "wVel");
        if (wFed + wLocal + wEvasion + wVel <= 0.0) {
            throw new IllegalArgumentException("Composite weights must sum to > 0");
        }
        if (!Double.isFinite(recidivismStep) || recidivismStep < 0.0) {
            throw new IllegalArgumentException("recidivismStep must be finite and >= 0");
        }
        if (recidivismMaxCount < 0) {
            throw new IllegalArgumentException("recidivismMaxCount must be >= 0");
        }
        if (!Double.isFinite(recidivismCap) || recidivismCap < 1.0) {
            throw new IllegalArgumentException("recidivismCap must be finite and >= 1.0");
        }
        if (!Double.isFinite(overturnRateThreshold) || overturnRateThreshold <= 0.0 || overturnRateThreshold > 1.0) {
            throw new IllegalArgumentException("overturnRateThreshold must be in (0, 1]");
        }
        if (minAdjudicatedForBreaker < 1) {
            throw new IllegalArgumentException("minAdjudicatedForBreaker must be >= 1");
        }
        requireInRange(eigenTrustDamping, MIN_EIGENTRUST_DAMPING, MAX_EIGENTRUST_DAMPING, "eigenTrustDamping");
        requirePositiveFinite(maturityRampDays, "maturityRampDays");
    }

    public static GovernanceParameters defaults() {
        return new GovernanceParameters(
                DEFAULT_CLUSTER_CAP,
                DEFAULT_FED_TAU,
                DEFAULT_TRUST_BASELINE,
                DEFAULT_RECOVERY_MAX,
                DEFAULT_RECOVERY_HALF_SAT_HOURS,
                DEFAULT_CLEAN_GATE_DAYS,
                DEFAULT_W_FED,
                DEFAULT_W_LOCAL,
                DEFAULT_W_EVASION,
                DEFAULT_W_VEL,
                DEFAULT_RECIDIVISM_STEP,
                DEFAULT_RECIDIVISM_MAX_COUNT,
                DEFAULT_RECIDIVISM_CAP,
                DEFAULT_OVERTURN_RATE_THRESHOLD,
                DEFAULT_MIN_ADJUDICATED_FOR_BREAKER,
                DEFAULT_EIGENTRUST_DAMPING,
                DEFAULT_MATURITY_RAMP_DAYS
        );
    }

    private static void requirePositiveFinite(double value, String name) {
        if (!Double.isFinite(value) || value <= 0.0) {
            throw new IllegalArgumentException(name + " must be finite and > 0, got: " + value);
        }
    }

    private static void requireInRange(double value, double min, double max, String name) {
        if (!Double.isFinite(value) || value < min || value > max) {
            throw new IllegalArgumentException(name + " must be in [" + min + ", " + max + "], got: " + value);
        }
    }
}
