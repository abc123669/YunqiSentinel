package cn.yunqimc.sentinel.api.model;

import java.util.Set;

/**
 * Structured query over local forensic segments (1-30+ days).
 */
public record ForensicQuery(
        String world,
        Integer centerX,
        Integer centerY,
        Integer centerZ,
        Integer radius,
        String actorFilter,
        Set<ForensicAction> actions,
        long sinceEpochSec,
        long untilEpochSec,
        int limit,
        boolean includeAutomation
) {
    public boolean hasSpatialBounds() {
        return world != null && !world.isEmpty() && centerX != null && centerZ != null && radius != null && radius >= 0;
    }
}
