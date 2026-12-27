package cn.yunqimc.sentinel.api.model;

import java.util.List;
import java.util.Objects;

/**
 * Single verified player risk intelligence entry published inside a Hub-signed {@link SignedIntelFeed}.
 *
 * <p>Privacy &amp; namespace invariant: ONLY federatable identities ({@link IdentityNamespace#MOJANG_ONLINE}
 * and {@link IdentityNamespace#BEDROCK_XUID}) may appear in a published intelligence feed; local offline-mode
 * identities ({@link IdentityNamespace#OFFLINE_LOCAL}) are strictly excluded.
 */
public record IntelFeedEntry(
        PlayerIdentity identity,
        double trustScore,
        double dynamicRisk,
        double federatedRisk,
        double evasionRisk,
        WantedLevel wantedLevel,
        int activeStrikeCount,
        int corroboratingClusters,
        long evaluatedAtEpochSec,
        List<String> explanations,
        String latestReportId
) {
    public IntelFeedEntry {
        Objects.requireNonNull(identity, "identity");
        wantedLevel = (wantedLevel == null) ? WantedLevel.L0_CLEAN : wantedLevel;
        explanations = (explanations == null) ? List.of() : List.copyOf(explanations);
        latestReportId = (latestReportId == null) ? "" : latestReportId.trim();
    }

    /**
     * Converts this signed intelligence entry into a standard {@link RiskProfile} so local server
     * enforcement policies ({@code L0}..{@code L5}) apply uniformly while preserving 100% local autonomy.
     */
    public RiskProfile toRiskProfile() {
        return new RiskProfile(
                identity,
                trustScore,
                dynamicRisk,
                federatedRisk,
                0.0,
                evasionRisk,
                0.0,
                wantedLevel,
                activeStrikeCount,
                corroboratingClusters,
                evaluatedAtEpochSec,
                explanations
        );
    }
}
