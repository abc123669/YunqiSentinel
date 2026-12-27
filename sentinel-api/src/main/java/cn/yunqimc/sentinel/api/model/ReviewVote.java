package cn.yunqimc.sentinel.api.model;

public record ReviewVote(
        String voteId,
        String reportId,
        String reviewerKeyId,
        String reviewerClusterId,
        String decision,
        Severity recommendedSeverity,
        EvidenceTier verifiedTier,
        String rationale,
        long votedAtEpochSec,
        String signature
) {}
