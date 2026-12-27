package cn.yunqimc.sentinel.api.model;

public record PunishmentSyncEvent(
        String eventId,
        String serverKeyId,
        String operatorClusterId,
        PlayerIdentity target,
        EnforcementAction action,
        String reason,
        String bundleSha256,
        long issuedAtEpochSec,
        Long expiresAtEpochSec,
        boolean revoked,
        String revokedReason,
        String signature
) {}
