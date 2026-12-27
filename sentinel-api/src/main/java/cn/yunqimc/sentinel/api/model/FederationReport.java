package cn.yunqimc.sentinel.api.model;

public record FederationReport(
        String reportId,
        String serverKeyId,
        String operatorClusterId,
        PlayerIdentity reporter,
        PlayerIdentity target,
        boolean targetIsPrivileged,
        IncidentCategory category,
        Severity severity,
        EvidenceTier evidenceTier,
        String reason,
        String bundleId,
        String bundleSha256,
        ReportStatus status,
        long createdAtEpochSec,
        long updatedAtEpochSec,
        int corroboratingClusters
) {}
