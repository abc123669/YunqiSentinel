package cn.yunqimc.sentinel.api.model;

public record ServerNodeInfo(
        String keyId,
        String serverName,
        String operatorClusterId,
        String publicKeyBase64,
        String platform,
        String platformVersion,
        String pluginVersion,
        double credibilityScore,
        double appealSurvivalRate,
        boolean slashed,
        boolean steward,
        long registeredAtEpochSec,
        long lastSeenEpochSec
) {}
