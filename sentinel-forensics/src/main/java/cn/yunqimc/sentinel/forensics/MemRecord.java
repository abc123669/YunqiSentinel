package cn.yunqimc.sentinel.forensics;

/**
 * Internal compact representation of a single forensic event or coalesced burst record
 * flowing through BurstCoalescer, MemTable, WAL, and YqsegCodec.
 */
final class MemRecord {
    final long epochSec;
    final int worldId;
    final int x;
    final int y;
    final int z;
    final int actorId;
    final int causeId;
    final int actionId;
    final int subjectId;
    final int auxData;
    final int flags;
    final boolean burst;
    final int burstCount;
    final int minX;
    final int minY;
    final int minZ;
    final int maxX;
    final int maxY;
    final int maxZ;
    final String payload;

    MemRecord(
            long epochSec,
            int worldId,
            int x,
            int y,
            int z,
            int actorId,
            int causeId,
            int actionId,
            int subjectId,
            int auxData,
            int flags,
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
        this.epochSec = epochSec;
        this.worldId = worldId;
        this.x = x;
        this.y = y;
        this.z = z;
        this.actorId = actorId;
        this.causeId = causeId;
        this.actionId = actionId;
        this.subjectId = subjectId;
        this.auxData = auxData;
        this.flags = flags;
        this.burst = burst;
        this.burstCount = burst ? Math.max(1, burstCount) : 1;
        this.minX = burst ? minX : x;
        this.minY = burst ? minY : y;
        this.minZ = burst ? minZ : z;
        this.maxX = burst ? maxX : x;
        this.maxY = burst ? maxY : y;
        this.maxZ = burst ? maxZ : z;
        this.payload = (payload != null && !payload.isEmpty()) ? payload : null;
    }

    static MemRecord individual(
            long epochSec,
            int worldId,
            int x,
            int y,
            int z,
            int actorId,
            int causeId,
            int actionId,
            int subjectId,
            int auxData,
            int flags,
            String payload
    ) {
        return new MemRecord(
                epochSec, worldId, x, y, z,
                actorId, causeId, actionId, subjectId, auxData,
                flags & ~PosPacking.FLAG_BURST,
                false, 1,
                x, y, z, x, y, z,
                payload
        );
    }

    static MemRecord burst(
            long epochSec,
            int worldId,
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            int actorId,
            int causeId,
            int actionId,
            int topSubjectId,
            int auxData,
            int flags,
            int burstCount,
            String payload
    ) {
        int cx = minX + ((maxX - minX) >>> 1);
        int cy = minY + ((maxY - minY) >>> 1);
        int cz = minZ + ((maxZ - minZ) >>> 1);
        return new MemRecord(
                epochSec, worldId, cx, cy, cz,
                actorId, causeId, actionId, topSubjectId, auxData,
                flags | PosPacking.FLAG_BURST,
                true, Math.max(1, burstCount),
                minX, minY, minZ, maxX, maxY, maxZ,
                payload
        );
    }

    int superChunkX() {
        return PosPacking.superChunkX(x);
    }

    int superChunkZ() {
        return PosPacking.superChunkZ(z);
    }

    long utcDay() {
        return Math.floorDiv(epochSec, 86_400L);
    }

    boolean isWideBurst() {
        if (!burst) {
            return false;
        }
        int scX = superChunkX();
        int scZ = superChunkZ();
        return PosPacking.superChunkX(minX) != scX
                || PosPacking.superChunkX(maxX) != scX
                || PosPacking.superChunkZ(minZ) != scZ
                || PosPacking.superChunkZ(maxZ) != scZ;
    }
}
