package cn.yunqimc.sentinel.api.model;

import java.util.List;

/**
 * Tamper-evident Ed25519-signed forensic evidence bundle.
 */
public record EvidenceBundle(
        String bundleVersion,
        String bundleId,
        String serverKeyId,
        String prevServerBundleSha256,
        long createdAtEpochSec,
        PlayerIdentity subject,
        IncidentCategory category,
        Severity proposedSeverity,
        EvidenceTier evidenceTier,
        long windowStartEpochSec,
        long windowEndEpochSec,
        boolean targetIsPrivileged,
        String summary,
        List<EvidenceArtifact> artifacts,
        String artifactMerkleRoot,
        String serverSignature
) {
    public static final String CURRENT_VERSION = "1.0";
}
