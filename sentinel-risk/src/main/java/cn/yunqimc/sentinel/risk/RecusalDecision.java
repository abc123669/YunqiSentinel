package cn.yunqimc.sentinel.risk;

import java.util.Objects;

/**
 * Conflict-of-interest recusal and escalation verdict for incident review.
 */
public record RecusalDecision(
        boolean mustRecuseReporterCluster,
        boolean escalateToStewards,
        String reason
) {
    public RecusalDecision {
        Objects.requireNonNull(reason, "reason");
    }
}
