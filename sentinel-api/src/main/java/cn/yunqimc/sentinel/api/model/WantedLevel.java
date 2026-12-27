package cn.yunqimc.sentinel.api.model;

/**
 * Graduated federation wanted levels (L0-L5).
 * Single-server submissions are mathematically and structurally capped at L2.
 */
public enum WantedLevel {
    L0_CLEAN(0, "正常", "Clean", EnforcementAction.NONE),
    L1_ADVISORY(1, "本地提示", "Local Advisory", EnforcementAction.STAFF_ALERT),
    L2_CAUTION(2, "提升警惕", "Elevated Caution", EnforcementAction.ELEVATED_MONITOR),
    L3_WATCHLIST(3, "联盟关注", "Federated Watchlist", EnforcementAction.SOFT_QUARANTINE),
    L4_WANTED(4, "高级通缉", "High-Severity Wanted", EnforcementAction.DENY_JOIN),
    L5_CRITICAL_THREAT(5, "全网极危威胁", "Critical Network Threat", EnforcementAction.DENY_JOIN);

    private final int level;
    private final String labelZh;
    private final String labelEn;
    private final EnforcementAction recommendedAction;

    WantedLevel(int level, String labelZh, String labelEn, EnforcementAction recommendedAction) {
        this.level = level;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
        this.recommendedAction = recommendedAction;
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

    public EnforcementAction recommendedAction() {
        return recommendedAction;
    }

    public boolean isAtLeast(WantedLevel other) {
        return this.level >= other.level;
    }

    public static WantedLevel fromLevel(int level) {
        for (WantedLevel wl : values()) {
            if (wl.level == level) {
                return wl;
            }
        }
        return L0_CLEAN;
    }
}
