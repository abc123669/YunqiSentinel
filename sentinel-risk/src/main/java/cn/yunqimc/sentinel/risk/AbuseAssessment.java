package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.Severity;

import java.util.Objects;

/**
 * Structured classification output separating benign staff moderation from malicious admin/griefer abuse.
 */
public record AbuseAssessment(
        boolean anomalous,
        boolean looksLikeNormalModeration,
        IncidentCategory category,
        Severity severity,
        double abuseScore,
        boolean recommendEmergencyBrake,
        String explanation
) {
    public AbuseAssessment {
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(explanation, "explanation");
        abuseScore = !Double.isFinite(abuseScore) ? 0.0 : Math.max(0.0, Math.min(100.0, abuseScore));
    }
}
