package cn.yunqimc.sentinel.api.model;

/**
 * Cryptographic and peer-verification evidence tiers governing federated risk weight.
 * E0 is strictly local and contributes zero weight to cross-server scoring.
 */
public enum EvidenceTier {
    E0_ASSERTION(0, 0.0, "仅断言 (本地)", "Assertion Only (Local)"),
    E1_TELEMETRY(1, 0.45, "签名取证包", "Signed Telemetry Bundle"),
    E2_PEER_VERIFIED(2, 0.80, "复核确证", "Peer-Verified Proof"),
    E3_CORROBORATED(3, 1.00, "多服交叉确证", "Cross-Cluster Corroborated");

    private final int rank;
    private final double weightMultiplier;
    private final String labelZh;
    private final String labelEn;

    EvidenceTier(int rank, double weightMultiplier, String labelZh, String labelEn) {
        this.rank = rank;
        this.weightMultiplier = weightMultiplier;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public int rank() {
        return rank;
    }

    public double weightMultiplier() {
        return weightMultiplier;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }

    public boolean isAtLeast(EvidenceTier other) {
        return this.rank >= other.rank;
    }
}
