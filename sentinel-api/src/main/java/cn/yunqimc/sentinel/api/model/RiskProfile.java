package cn.yunqimc.sentinel.api.model;

import java.util.List;

public record RiskProfile(
        PlayerIdentity identity,
        double trustScore,
        double dynamicRisk,
        double federatedRisk,
        double localRisk,
        double evasionRisk,
        double velocityRisk,
        WantedLevel wantedLevel,
        int activeStrikeCount,
        int corroboratingClusters,
        long evaluatedAtEpochSec,
        List<String> explanations
) {}
