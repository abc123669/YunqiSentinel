package cn.yunqimc.sentinel.api.model;

import java.util.Set;

/**
 * Decoded forensic event or coalesced burst summary returned from the .yqseg storage engine.
 */
public record ForensicRecord(
        long epochSec,
        String world,
        int x,
        int y,
        int z,
        String actorId,
        String actorName,
        ActorKind actorKind,
        String causeId,
        String causeName,
        ForensicAction action,
        String subject,
        int auxData,
        boolean burst,
        int burstCount,
        int minX,
        int minY,
        int minZ,
        int maxX,
        int maxY,
        int maxZ,
        String payload
) {
    public String effectiveActorName() {
        if (causeName != null && !causeName.isEmpty() && !causeName.equals(actorName)) {
            return causeName + " via " + actorName;
        }
        return actorName != null && !actorName.isEmpty() ? actorName : actorId;
    }
}
