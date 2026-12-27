package cn.yunqimc.sentinel.api.model;

/**
 * Incident severity tiers with base risk weights and exponential decay half-lives.
 */
public enum Severity {
    MINOR(1, 8.0, 30, "轻微", "Minor"),
    MODERATE(2, 18.0, 90, "中度", "Moderate"),
    SEVERE(3, 35.0, 180, "严重", "Severe"),
    CRITICAL(4, 60.0, 365, "极危", "Critical");

    private final int rank;
    private final double baseWeight;
    private final int halfLifeDays;
    private final String labelZh;
    private final String labelEn;

    Severity(int rank, double baseWeight, int halfLifeDays, String labelZh, String labelEn) {
        this.rank = rank;
        this.baseWeight = baseWeight;
        this.halfLifeDays = halfLifeDays;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public int rank() {
        return rank;
    }

    public double baseWeight() {
        return baseWeight;
    }

    public int halfLifeDays() {
        return halfLifeDays;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }
}
