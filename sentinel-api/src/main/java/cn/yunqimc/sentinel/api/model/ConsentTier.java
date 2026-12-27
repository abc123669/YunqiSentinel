package cn.yunqimc.sentinel.api.model;

/**
 * Privacy-by-design consent tiers controlling what outbound data (if any) leaves a server.
 */
public enum ConsentTier {
    TIER_0_LOCAL_ONLY(0, "仅本地运行 (零外发)", "Local Sentinel Only (Zero Egress)"),
    TIER_1_READ_ONLY(1, "只读联防查询", "Federation Read-Only"),
    TIER_2_VERIFIED_EVIDENCE(2, "验证证据共享 (默认)", "Verified Evidence Contributor (Default)"),
    TIER_3_EVASION_TELEMETRY(3, "规避关联遥测 (需显式开启)", "Evasion-Assist Telemetry (Explicit Opt-In)");

    private final int level;
    private final String labelZh;
    private final String labelEn;

    ConsentTier(int level, String labelZh, String labelEn) {
        this.level = level;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public int level() {
        return level;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }

    public boolean allowsRead() {
        return level >= 1;
    }

    public boolean allowsEvidenceUpload() {
        return level >= 2;
    }

    public boolean allowsEvasionTelemetry() {
        return level >= 3;
    }
}
