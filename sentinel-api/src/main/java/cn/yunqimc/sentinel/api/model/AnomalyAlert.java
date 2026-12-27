package cn.yunqimc.sentinel.api.model;

public record AnomalyAlert(
        String alertId,
        String serverKeyId,
        PlayerIdentity actor,
        boolean actorIsPrivileged,
        IncidentCategory category,
        Severity severity,
        double ratePerSecond,
        int eventCount,
        double serverMspt,
        String world,
        int x,
        int y,
        int z,
        boolean brakeTriggered,
        String description,
        long detectedAtEpochSec
) {}
