package cn.yunqimc.sentinel.api.model;

public record AppealCase(
        String appealId,
        String reportId,
        String appealToken,
        PlayerIdentity appellant,
        String statement,
        String status,
        String reviewerKeyId,
        String verdictNote,
        long createdAtEpochSec,
        long resolvedAtEpochSec
) {}
