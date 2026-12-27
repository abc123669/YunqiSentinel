package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 5-second sliding-window burst coalescer grouping high-frequency non-bypass events by
 * {@code (worldId, superChunkX, superChunkZ, actorId, causeId, actionId)}.
 * <p>
 * Flushes buckets on:
 * - 5s sliding window expiry / idle
 * - AABB span > 64 blocks on any axis
 * - burst count reaching 65,535
 * - segment seal or explicit {@link #flushAll(Consumer)}
 * <p>
 * Also includes a per-chunk 10-second spawn storm detector (>10 same-type spawns/10s/chunk)
 * that preserves the first 10 individual spawns and folds storm excess into compact Burst Records.
 */
public final class BurstCoalescer {
    public static final int DEFAULT_WINDOW_SECONDS = 5;
    public static final int MAX_AABB_SPAN = 64;
    public static final int MAX_BURST_COUNT = 65_535;
    public static final int MAX_OPEN_BUCKETS = 4096;
    public static final int DEFAULT_PLAYER_BURST_THRESHOLD = 32;
    public static final int AUTOMATION_BURST_THRESHOLD = 2;

    // Spawn storm detector: >10 same-type spawns / 10s / chunk
    public static final int SPAWN_STORM_WINDOW_SECONDS = 10;
    public static final int SPAWN_STORM_THRESHOLD = 10;
    private static final int MAX_SPAWN_COUNTERS = 4096;

    private record BucketKey(
            int worldId,
            int scX,
            int scZ,
            int actorId,
            int causeId,
            int actionId
    ) {}

    private record SpawnChunkKey(
            int worldId,
            int chunkX,
            int chunkZ,
            int subjectId
    ) {}

    private static final class SpawnCounter {
        long windowStartEpoch;
        int count;

        SpawnCounter(long windowStartEpoch) {
            this.windowStartEpoch = windowStartEpoch;
            this.count = 0;
        }
    }

    private static final class Bucket {
        final BucketKey key;
        final int burstThreshold;
        final boolean forceBurst;

        long firstEpochSec;
        long lastEpochSec;
        int minX, minY, minZ;
        int maxX, maxY, maxZ;
        int count;
        int lastAux;
        int mergedFlags;

        // Top-subject tracking
        int topSubjectId;
        int topSubjectCount;
        HashMap<Integer, Integer> subjectCounts;

        // Small raw buffer held ONLY until count reaches burstThreshold (preserves individual small edits!)
        boolean burstMode;
        MemRecord[] rawBuffer;

        Bucket(BucketKey key, int burstThreshold, boolean forceBurst, MemRecord first) {
            this.key = key;
            this.burstThreshold = burstThreshold;
            this.forceBurst = forceBurst;
            this.firstEpochSec = first.epochSec;
            this.lastEpochSec = first.epochSec;
            this.minX = first.x;
            this.minY = first.y;
            this.minZ = first.z;
            this.maxX = first.x;
            this.maxY = first.y;
            this.maxZ = first.z;
            this.count = 1;
            this.lastAux = first.auxData;
            this.mergedFlags = first.flags & ~PosPacking.FLAG_HAS_PAYLOAD;
            this.topSubjectId = first.subjectId;
            this.topSubjectCount = 1;

            if (forceBurst || burstThreshold <= 1) {
                this.burstMode = true;
                this.rawBuffer = null;
            } else {
                this.burstMode = false;
                this.rawBuffer = new MemRecord[burstThreshold - 1];
                this.rawBuffer[0] = first;
            }
        }

        boolean wouldOverflow(long epochSec, int x, int y, int z, int windowSeconds) {
            if (count >= MAX_BURST_COUNT) {
                return true;
            }
            if (Math.abs(epochSec - firstEpochSec) >= windowSeconds) {
                return true;
            }
            int nMinX = Math.min(minX, x);
            int nMaxX = Math.max(maxX, x);
            if ((nMaxX - nMinX) > MAX_AABB_SPAN) {
                return true;
            }
            int nMinY = Math.min(minY, y);
            int nMaxY = Math.max(maxY, y);
            if ((nMaxY - nMinY) > MAX_AABB_SPAN) {
                return true;
            }
            int nMinZ = Math.min(minZ, z);
            int nMaxZ = Math.max(maxZ, z);
            return (nMaxZ - nMinZ) > MAX_AABB_SPAN;
        }

        void add(MemRecord rec) {
            if (rec.epochSec < firstEpochSec) {
                firstEpochSec = rec.epochSec;
            }
            if (rec.epochSec > lastEpochSec) {
                lastEpochSec = rec.epochSec;
            }
            minX = Math.min(minX, rec.x);
            minY = Math.min(minY, rec.y);
            minZ = Math.min(minZ, rec.z);
            maxX = Math.max(maxX, rec.x);
            maxY = Math.max(maxY, rec.y);
            maxZ = Math.max(maxZ, rec.z);
            lastAux = rec.auxData;
            mergedFlags |= (rec.flags & ~PosPacking.FLAG_HAS_PAYLOAD);

            // Track top subject
            if (rec.subjectId == topSubjectId && subjectCounts == null) {
                topSubjectCount++;
            } else {
                if (subjectCounts == null) {
                    subjectCounts = new HashMap<>(4);
                    subjectCounts.put(topSubjectId, topSubjectCount);
                }
                int updated = subjectCounts.merge(rec.subjectId, 1, Integer::sum);
                if (updated > topSubjectCount) {
                    topSubjectCount = updated;
                    topSubjectId = rec.subjectId;
                }
            }

            if (!burstMode) {
                if (count < rawBuffer.length) {
                    rawBuffer[count] = rec;
                } else {
                    // Threshold crossed -> transition to compact Burst Mode!
                    burstMode = true;
                    rawBuffer = null;
                }
            }
            count++;
        }

        void emit(ForensicDictionary dictionary, Consumer<MemRecord> out) {
            if (!burstMode && rawBuffer != null) {
                for (int i = 0; i < count; i++) {
                    if (rawBuffer[i] != null) {
                        out.accept(rawBuffer[i]);
                    }
                }
                return;
            }
            long spanSec = Math.max(0L, lastEpochSec - firstEpochSec);
            int distinctSubjects = subjectCounts != null ? subjectCounts.size() : 1;
            String topName = dictionary.subject(topSubjectId);
            StringBuilder summary = new StringBuilder(96);
            summary.append("top=").append(topName)
                    .append(";count=").append(count)
                    .append(";span=").append(spanSec).append('s');
            if (distinctSubjects > 1 && subjectCounts != null) {
                summary.append(";kinds=").append(distinctSubjects);
                summary.append(";mix=");
                java.util.List<Map.Entry<Integer, Integer>> topEntries = new java.util.ArrayList<>(subjectCounts.entrySet());
                topEntries.sort((a, b) -> {
                    int c = Integer.compare(b.getValue(), a.getValue());
                    return c != 0 ? c : Integer.compare(a.getKey(), b.getKey());
                });
                int limit = Math.min(3, topEntries.size());
                for (int i = 0; i < limit; i++) {
                    if (i > 0) summary.append(',');
                    Map.Entry<Integer, Integer> entry = topEntries.get(i);
                    summary.append(dictionary.subject(entry.getKey())).append(':').append(entry.getValue());
                }
            }
            out.accept(MemRecord.burst(
                    lastEpochSec,
                    key.worldId(),
                    minX, minY, minZ,
                    maxX, maxY, maxZ,
                    key.actorId(),
                    key.causeId(),
                    key.actionId(),
                    topSubjectId,
                    lastAux,
                    mergedFlags,
                    count,
                    summary.toString()
            ));
        }
    }

    private final ForensicDictionary dictionary;
    private final ForensicBypassPolicy bypassPolicy;
    private final int windowSeconds;
    private final int playerBurstThreshold;

    private final LinkedHashMap<BucketKey, Bucket> buckets = new LinkedHashMap<>(256, 0.75f, true);
    private final LinkedHashMap<SpawnChunkKey, SpawnCounter> spawnCounters = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<SpawnChunkKey, SpawnCounter> eldest) {
            return size() > MAX_SPAWN_COUNTERS;
        }
    };

    public BurstCoalescer(ForensicDictionary dictionary, ForensicBypassPolicy bypassPolicy) {
        this(dictionary, bypassPolicy, DEFAULT_WINDOW_SECONDS, DEFAULT_PLAYER_BURST_THRESHOLD);
    }

    public BurstCoalescer(
            ForensicDictionary dictionary,
            ForensicBypassPolicy bypassPolicy,
            int windowSeconds,
            int playerBurstThreshold
    ) {
        this.dictionary = dictionary;
        this.bypassPolicy = bypassPolicy;
        this.windowSeconds = Math.max(1, windowSeconds);
        this.playerBurstThreshold = Math.max(2, playerBurstThreshold);
    }

    /**
     * Processes one event from the ring buffer on the single worker thread.
     * Emits zero, one, or more finalized {@link MemRecord}s to {@code sink}.
     */
    public void accept(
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
            String payload,
            ForensicRingBuffer.BurstSpec prebuiltBurst,
            Consumer<MemRecord> sink
    ) {
        // 1. Pre-built burst (e.g., WorldEdit recordBulkEdit / Create recordContraptionBurst)
        if (prebuiltBurst != null) {
            sink.accept(MemRecord.burst(
                    epochSec,
                    worldId,
                    prebuiltBurst.minX(), prebuiltBurst.minY(), prebuiltBurst.minZ(),
                    prebuiltBurst.maxX(), prebuiltBurst.maxY(), prebuiltBurst.maxZ(),
                    actorId, causeId, actionId, subjectId, auxData, flags,
                    prebuiltBurst.burstCount(),
                    payload
            ));
            return;
        }

        ForensicAction action = ForensicAction.fromId(actionId);
        boolean subjectBypass = dictionary.isSubjectBypass(subjectId);

        // 2. Spawn storm detector for ENTITY_SPAWN & NPC_MANNEQUIN_SPAWN (>10 same-type spawns/10s/chunk)
        boolean isSpawnStormExcess = false;
        if (action == ForensicAction.ENTITY_SPAWN || action == ForensicAction.NPC_MANNEQUIN_SPAWN) {
            if ((flags & PosPacking.FLAG_CROSS_CLAIM) == 0) {
                isSpawnStormExcess = trackSpawnAndCheckStorm(worldId, x >> 4, z >> 4, subjectId, epochSec);
                if (!isSpawnStormExcess) {
                    // First 10 same-type spawns in 10s/chunk ALWAYS stay individual forensic records!
                    sink.accept(MemRecord.individual(
                            epochSec, worldId, x, y, z,
                            actorId, causeId, actionId, subjectId, auxData, flags, payload
                    ));
                    return;
                }
            }
        }

        // 3. Forensic Bypass Policy (never coalesce containers, high-value blocks, bypass actions, or cross-claim!)
        if (!isSpawnStormExcess && bypassPolicy.shouldBypassFast(action, subjectBypass, flags)) {
            sink.accept(MemRecord.individual(
                    epochSec, worldId, x, y, z,
                    actorId, causeId, actionId, subjectId, auxData, flags, payload
            ));
            return;
        }

        // 4. Coalescable event -> group by (worldId, superChunkX, superChunkZ, actorId, causeId, actionId)
        int scX = PosPacking.superChunkX(x);
        int scZ = PosPacking.superChunkZ(z);
        BucketKey key = new BucketKey(worldId, scX, scZ, actorId, causeId, actionId);

        MemRecord rec = MemRecord.individual(
                epochSec, worldId, x, y, z,
                actorId, causeId, actionId, subjectId, auxData, flags, payload
        );

        Bucket bucket = buckets.get(key);
        if (bucket != null) {
            if (bucket.wouldOverflow(epochSec, x, y, z, windowSeconds)) {
                buckets.remove(key);
                bucket.emit(dictionary, sink);
                bucket = null;
            }
        }

        if (bucket == null) {
            if (buckets.size() >= MAX_OPEN_BUCKETS) {
                evictOldest(sink);
            }
            boolean forceBurst = isSpawnStormExcess || action == ForensicAction.CONTRAPTION_BURST;
            int threshold = computeThreshold(actorId, action, forceBurst);
            buckets.put(key, new Bucket(key, threshold, forceBurst, rec));
        } else {
            bucket.add(rec);
        }
    }

    private boolean trackSpawnAndCheckStorm(int worldId, int chunkX, int chunkZ, int subjectId, long epochSec) {
        SpawnChunkKey key = new SpawnChunkKey(worldId, chunkX, chunkZ, subjectId);
        SpawnCounter counter = spawnCounters.get(key);
        if (counter == null || (epochSec - counter.windowStartEpoch) >= SPAWN_STORM_WINDOW_SECONDS) {
            counter = new SpawnCounter(epochSec);
            spawnCounters.put(key, counter);
        }
        counter.count++;
        return counter.count > SPAWN_STORM_THRESHOLD;
    }

    private int computeThreshold(int actorId, ForensicAction action, boolean forceBurst) {
        if (forceBurst) {
            return 1;
        }
        if (action == ForensicAction.CONTRAPTION_BURST
                || action == ForensicAction.PISTON_CYCLE
                || action == ForensicAction.DISPENSER_TRIGGER) {
            return AUTOMATION_BURST_THRESHOLD;
        }
        ForensicDictionary.ActorEntry actor = dictionary.actor(actorId);
        if (actor != null && actor.kind().isAutomation()) {
            return AUTOMATION_BURST_THRESHOLD;
        }
        return playerBurstThreshold;
    }

    /**
     * Flushes all open buckets whose sliding window has expired relative to {@code currentEpochSec}.
     */
    public int flushExpired(long currentEpochSec, Consumer<MemRecord> sink) {
        int flushed = 0;
        Iterator<Map.Entry<BucketKey, Bucket>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            Bucket bucket = it.next().getValue();
            if ((currentEpochSec - bucket.lastEpochSec) >= windowSeconds
                    || (currentEpochSec - bucket.firstEpochSec) >= windowSeconds) {
                it.remove();
                bucket.emit(dictionary, sink);
                flushed++;
            }
        }
        return flushed;
    }

    /**
     * Flushes every open bucket immediately (used on segment seal, manual flushNow, and shutdown).
     */
    public int flushAll(Consumer<MemRecord> sink) {
        int flushed = 0;
        for (Bucket bucket : buckets.values()) {
            bucket.emit(dictionary, sink);
            flushed++;
        }
        buckets.clear();
        return flushed;
    }

    private void evictOldest(Consumer<MemRecord> sink) {
        Iterator<Map.Entry<BucketKey, Bucket>> it = buckets.entrySet().iterator();
        if (it.hasNext()) {
            Bucket oldest = it.next().getValue();
            it.remove();
            oldest.emit(dictionary, sink);
        }
    }

    public int openBucketCount() {
        return buckets.size();
    }
}
