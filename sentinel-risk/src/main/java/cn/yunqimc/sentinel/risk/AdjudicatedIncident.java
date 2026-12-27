package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.Severity;

import java.util.Objects;

/**
 * Adjudicated security or governance incident input for risk evaluation.
 */
public record AdjudicatedIncident(
        String incidentId,
        String serverKeyId,
        String operatorClusterId,
        IncidentCategory category,
        Severity severity,
        EvidenceTier evidenceTier,
        double serverCredibilityAtTime,
        long occurredAtEpochSec,
        boolean localOnly,
        boolean overturned,
        int verifiedReviewerCount,
        boolean emergencyCouncilApproved
) {
    public AdjudicatedIncident {
        Objects.requireNonNull(incidentId, "incidentId");
        Objects.requireNonNull(serverKeyId, "serverKeyId");
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(evidenceTier, "evidenceTier");
        serverKeyId = serverKeyId.trim();
        operatorClusterId = (operatorClusterId == null || operatorClusterId.isBlank())
                ? serverKeyId
                : operatorClusterId.trim();
        if (!Double.isFinite(serverCredibilityAtTime)) {
            serverCredibilityAtTime = 0.0;
        } else {
            serverCredibilityAtTime = Math.max(0.0, Math.min(1.0, serverCredibilityAtTime));
        }
        verifiedReviewerCount = Math.max(0, verifiedReviewerCount);
    }

    /**
     * Returns true if this incident is active (not overturned) and eligible to contribute
     * to cross-server federated scoring (non-local and at least E1 signed evidence).
     */
    public boolean isFederatedEligible() {
        return !overturned && !localOnly && evidenceTier != EvidenceTier.E0_ASSERTION;
    }

    /**
     * Returns true if this incident is active (not overturned) and locally scoped.
     */
    public boolean isLocalActive() {
        return !overturned && localOnly;
    }
}
