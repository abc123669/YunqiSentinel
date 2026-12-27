package cn.yunqimc.sentinel.risk;

/**
 * Sliding-window behavioral telemetry snapshot for an online player or privileged staff member.
 */
public record ActorTelemetrySnapshot(
        boolean isPrivileged,
        int tntPlacedOrPrimed,
        int npcOrEntitySpawns,
        int dangerousCommandsExecuted,
        int normalModerationCommandsExecuted,
        int blocksDestroyed,
        int containersEmptied,
        double serverMspt,
        double windowSeconds
) {
    public ActorTelemetrySnapshot {
        tntPlacedOrPrimed = Math.max(0, tntPlacedOrPrimed);
        npcOrEntitySpawns = Math.max(0, npcOrEntitySpawns);
        dangerousCommandsExecuted = Math.max(0, dangerousCommandsExecuted);
        normalModerationCommandsExecuted = Math.max(0, normalModerationCommandsExecuted);
        blocksDestroyed = Math.max(0, blocksDestroyed);
        containersEmptied = Math.max(0, containersEmptied);
        serverMspt = (!Double.isFinite(serverMspt) || serverMspt < 0.0) ? 0.0 : serverMspt;
        windowSeconds = (!Double.isFinite(windowSeconds) || windowSeconds < 1.0) ? 1.0 : windowSeconds;
    }
}
