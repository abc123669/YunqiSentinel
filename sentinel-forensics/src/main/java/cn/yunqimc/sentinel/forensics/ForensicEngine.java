package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;

/**
 * Public facade for YunqiSentinel's ultra-lightweight {@code .yqseg} columnar Zstd forensic engine.
 * <p>
 * Architecture:
 * <ul>
 *   <li>Lock-free 65,536-slot primitive {@link ForensicRingBuffer} (zero hot-path allocations, never stalls server ticks)</li>
 *   <li>Single dedicated background worker running {@link BurstCoalescer}, {@link ForensicWal}, and automatic segment sealing</li>
 *   <li>Synchronous O(1) {@link CausalTaintTracker} for race-free TNT chain &amp; Create contraption attribution</li>
 *   <li>Immutable Zstd-3 {@code .yqseg} SuperChunk segments + tiny SQLite {@code catalog.db} + O(1) instant retention purge</li>
 * </ul>
 */
public final class ForensicEngine implements AutoCloseable {
    private static final int DEFAULT_QUERY_LIMIT = 1000;
    private static final int MAX_SAMPLE_RECORDS_PER_SUSPECT = 5;

    private enum CommandType {
        FLUSH_WAL_ONLY,
        FLUSH_AND_SEAL,
        STOP_GRACEFUL,
        STOP_CRASH
    }

    private record ControlCommand(CommandType type, CompletableFuture<Void> future) {}

    private static final class MemTable {
        final List<MemRecord> records = new ArrayList<>(1024);
        long logicalEvents = 0L;

        void add(MemRecord r) {
            records.add(r);
            logicalEvents += r.burst ? r.burstCount : 1;
        }

        int size() {
            return records.size();
        }

        boolean isEmpty() {
            return records.isEmpty();
        }
    }

    private final Path dataDir;
    private final ForensicConfig config;
    private final ForensicBypassPolicy bypassPolicy;
    private final CatalogDatabase catalogDb;
    private final ForensicDictionary dictionary;
    private final CausalTaintTracker taintTracker;
    private final ForensicRingBuffer ringBuffer;
    private final BurstCoalescer coalescer;
    private final ForensicWal wal;
    private final YqsegSegmentStore segmentStore;

    // Live & sealing MemTables protected by brief RWLock (no disk I/O under lock)
    private final ReentrantReadWriteLock memLock = new ReentrantReadWriteLock();
    private MemTable activeMemTable = new MemTable();
    private MemTable sealingMemTable = null;

    // Background worker coordination
    private final ConcurrentLinkedQueue<ControlCommand> commands = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean workerParked = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Thread workerThread;

    // Worker-only mutable state
    private final List<MemRecord> pendingWalBatch = new ArrayList<>(1024);
    private long lastWalFlushNanos;
    private long lastCoalesceSweepNanos;
    private long lastSealEpochSec;

    public ForensicEngine(Path dataDir) throws IOException {
        this(dataDir, ForensicConfig.defaults());
    }

    public ForensicEngine(Path dataDir, ForensicConfig config) throws IOException {
        this.dataDir = dataDir;
        this.config = config;
        Files.createDirectories(dataDir);

        this.bypassPolicy = new ForensicBypassPolicy();
        this.catalogDb = new CatalogDatabase(dataDir.resolve("catalog.db"));
        this.dictionary = new ForensicDictionary(catalogDb, bypassPolicy);
        this.taintTracker = new CausalTaintTracker(config.taintMaxEntries(), config.taintTtlSeconds());
        this.ringBuffer = new ForensicRingBuffer();
        this.coalescer = new BurstCoalescer(
                dictionary, bypassPolicy, config.coalescerWindowSeconds(), config.playerBurstThreshold()
        );
        this.wal = new ForensicWal(dataDir.resolve("wal").resolve("active.yqwal"));
        this.segmentStore = new YqsegSegmentStore(dataDir, catalogDb);

        // Replay unsealed WAL entries on startup (crash recovery!)
        long lastSealedWalId = catalogDb.getMetaLong("last_sealed_wal_id", 0L);
        ForensicWal.ReplayResult replay = wal.openAndReplay(lastSealedWalId);
        if (!replay.records().isEmpty()) {
            memLock.writeLock().lock();
            try {
                for (MemRecord r : replay.records()) {
                    activeMemTable.add(r);
                }
            } finally {
                memLock.writeLock().unlock();
            }
        }

        this.lastWalFlushNanos = System.nanoTime();
        this.lastCoalesceSweepNanos = this.lastWalFlushNanos;
        this.lastSealEpochSec = nowEpochSec();

        this.workerThread = new Thread(this::workerLoop, "YunqiSentinel-ForensicWorker");
        this.workerThread.setDaemon(true);
        this.workerThread.start();
    }

    // -------------------------------------------------------------------------
    // High-Level Non-Blocking Recording APIs
    // -------------------------------------------------------------------------

    public boolean recordBlock(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            ForensicAction action,
            String material,
            boolean crossClaim
    ) {
        return recordBlock(
                nowEpochSec(), world, x, y, z,
                actorKey, actorName, kind, null, null, null,
                action, material, 0, crossClaim, null
        );
    }

    public boolean recordBlock(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String classHint,
            String causeKey,
            String causeName,
            ForensicAction action,
            String material,
            int auxData,
            boolean crossClaim,
            String payload
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, classHint, kind);
        int actorId = dictionary.internActor(effectiveKind, actorKey, actorName);
        int subjectId = dictionary.internSubject(material);

        int causeId = 0;
        if (causeKey != null && !causeKey.isEmpty()) {
            causeId = dictionary.internActor(ActorKind.PLAYER, causeKey, causeName);
        } else if (effectiveKind.isAutomation()) {
            causeId = taintTracker.resolveAutomationOwner(actorId, worldId, x, y, z, epochSec);
        }

        // Placing TNT / Piston / Dispenser / Create Deployer/Bearing/CartAssembler establishes a causal anchor
        if (action == ForensicAction.BLOCK_PLACE && CausalTaintTracker.isTaintAnchorSubject(material)) {
            int rootActor = causeId > 0 ? causeId : (!effectiveKind.isAutomation() ? actorId : 0);
            if (rootActor > 0) {
                taintTracker.taintBlock(worldId, x, y, z, rootActor, epochSec);
            }
        }

        return offerInternal(epochSec, worldId, x, y, z, actorId, causeId, action, subjectId, auxData, crossClaim, payload, null);
    }

    public boolean recordContainer(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            ForensicAction action,
            String containerOrItem,
            int itemCount,
            boolean crossClaim,
            String payload
    ) {
        return recordContainer(
                nowEpochSec(), world, x, y, z, actorKey, actorName, kind, action, containerOrItem, itemCount, crossClaim, payload
        );
    }

    public boolean recordContainer(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            ForensicAction action,
            String containerOrItem,
            int itemCount,
            boolean crossClaim,
            String payload
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, null, kind);
        int actorId = dictionary.internActor(effectiveKind, actorKey, actorName);
        int causeId = effectiveKind.isAutomation()
                ? taintTracker.resolveAutomationOwner(actorId, worldId, x, y, z, epochSec) : 0;
        int subjectId = dictionary.internSubject(containerOrItem);
        return offerInternal(epochSec, worldId, x, y, z, actorId, causeId, action, subjectId, itemCount, crossClaim, payload, null);
    }

    public boolean recordTntPrime(
            String world,
            int x,
            int y,
            int z,
            int primedEntityId,
            String actorKey,
            String actorName,
            ActorKind kind,
            String sourceDetail
    ) {
        return recordTntPrime(nowEpochSec(), world, x, y, z, primedEntityId, 0, actorKey, actorName, kind, sourceDetail);
    }

    public boolean recordTntPrime(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            int primedEntityId,
            int sourceEntityId,
            String actorKey,
            String actorName,
            ActorKind kind,
            String sourceDetail
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, null, kind);
        int actorId = (actorKey == null || actorKey.isEmpty())
                ? dictionary.tntActorId()
                : dictionary.internActor(effectiveKind, actorKey, actorName);

        int causeId = 0;
        if (sourceEntityId != 0) {
            // TNT chain ignition: Entity A -> Entity B!
            causeId = taintTracker.propagateEntityToEntity(sourceEntityId, primedEntityId, epochSec);
            if (causeId > 0) {
                taintTracker.propagateEntityToBlock(sourceEntityId, worldId, x, y, z, epochSec);
            }
        } else if (effectiveKind.isAutomation()) {
            // Redstone / Dispenser / Chain block priming TNT
            causeId = taintTracker.propagateBlockToEntity(worldId, x, y, z, primedEntityId, 0, epochSec);
        } else {
            // Human player directly primed TNT
            taintTracker.taintBlock(worldId, x, y, z, actorId, epochSec);
            if (primedEntityId != 0) {
                taintTracker.taintEntity(primedEntityId, actorId, 0, epochSec);
            }
        }

        int subjectId = dictionary.internSubject("minecraft:tnt");
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, causeId,
                ForensicAction.TNT_PRIME, subjectId, primedEntityId, false, sourceDetail, null
        );
    }

    public boolean recordExplosion(
            String world,
            int x,
            int y,
            int z,
            int sourceEntityId,
            String actorKey,
            String actorName,
            String destroyedBlock,
            boolean crossClaim
    ) {
        return recordExplosion(nowEpochSec(), world, x, y, z, sourceEntityId, actorKey, actorName, destroyedBlock, crossClaim);
    }

    public boolean recordExplosion(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            int sourceEntityId,
            String actorKey,
            String actorName,
            String destroyedBlock,
            boolean crossClaim
    ) {
        int worldId = dictionary.internWorld(world);
        int actorId = (actorKey == null || actorKey.isEmpty())
                ? dictionary.explosionActorId()
                : dictionary.internActor(ActorKind.SYSTEM, actorKey, actorName);

        int causeId = 0;
        if (sourceEntityId != 0) {
            causeId = taintTracker.resolveEntityCause(sourceEntityId, epochSec);
        }
        if (causeId == 0) {
            causeId = taintTracker.resolveBlockCause(worldId, x, y, z, epochSec);
        }

        int subjectId = dictionary.internSubject(destroyedBlock);
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, causeId,
                ForensicAction.EXPLOSION, subjectId, sourceEntityId, crossClaim, null, null
        );
    }

    public boolean recordEntitySpawn(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String entityType,
            int entityId
    ) {
        return recordEntitySpawn(nowEpochSec(), world, x, y, z, actorKey, actorName, kind, entityType, entityId);
    }

    public boolean recordEntitySpawn(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String entityType,
            int entityId
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, null, kind);
        int actorId = dictionary.internActor(effectiveKind, actorKey, actorName);
        int causeId = effectiveKind.isAutomation()
                ? taintTracker.resolveAutomationOwner(actorId, worldId, x, y, z, epochSec) : 0;
        if (entityId != 0) {
            int root = causeId > 0 ? causeId : (!effectiveKind.isAutomation() ? actorId : 0);
            if (root > 0) {
                taintTracker.taintEntity(entityId, root, 0, epochSec);
            }
        }
        int subjectId = dictionary.internSubject(entityType);
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, causeId,
                ForensicAction.ENTITY_SPAWN, subjectId, entityId, false, null, null
        );
    }

    public boolean recordNpcSpawn(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String entityType,
            String detail
    ) {
        return recordNpcSpawn(nowEpochSec(), world, x, y, z, actorKey, actorName, kind, entityType, detail);
    }

    public boolean recordNpcSpawn(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String entityType,
            String detail
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, null, kind);
        int actorId = dictionary.internActor(effectiveKind, actorKey, actorName);
        int causeId = effectiveKind.isAutomation()
                ? taintTracker.resolveAutomationOwner(actorId, worldId, x, y, z, epochSec) : 0;
        int subjectId = dictionary.internSubject(entityType);
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, causeId,
                ForensicAction.NPC_MANNEQUIN_SPAWN, subjectId, 0, false, detail, null
        );
    }

    public boolean recordAdminCommand(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String command
    ) {
        return recordAdminCommand(nowEpochSec(), world, x, y, z, actorKey, actorName, kind, command);
    }

    public boolean recordAdminCommand(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String command
    ) {
        int worldId = dictionary.internWorld(world);
        int actorId = dictionary.internActor(kind != null ? kind : ActorKind.ADMIN, actorKey, actorName);
        String cmdRoot = extractCommandRoot(command);
        int subjectId = dictionary.internSubject(cmdRoot);
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, 0,
                ForensicAction.ADMIN_COMMAND, subjectId, 0, false, command, null
        );
    }

    public boolean recordPermissionChange(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String changeDetail
    ) {
        return recordPermissionChange(nowEpochSec(), world, x, y, z, actorKey, actorName, kind, changeDetail);
    }

    public boolean recordPermissionChange(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String changeDetail
    ) {
        int worldId = dictionary.internWorld(world);
        int actorId = dictionary.internActor(kind != null ? kind : ActorKind.ADMIN, actorKey, actorName);
        int subjectId = dictionary.internSubject("permission");
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, 0,
                ForensicAction.PERMISSION_CHANGE, subjectId, 0, false, changeDetail, null
        );
    }

    public boolean recordBulkEdit(
            String world,
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            String actorKey,
            String actorName,
            ActorKind kind,
            String topSubject,
            int blockCount,
            String toolPayload
    ) {
        return recordBulkEdit(
                nowEpochSec(), world, minX, minY, minZ, maxX, maxY, maxZ,
                actorKey, actorName, kind, topSubject, blockCount, toolPayload
        );
    }

    public boolean recordBulkEdit(
            long epochSec,
            String world,
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            String actorKey,
            String actorName,
            ActorKind kind,
            String topSubject,
            int blockCount,
            String toolPayload
    ) {
        int loX = Math.min(minX, maxX), hiX = Math.max(minX, maxX);
        int loY = Math.min(minY, maxY), hiY = Math.max(minY, maxY);
        int loZ = Math.min(minZ, maxZ), hiZ = Math.max(minZ, maxZ);
        int cx = loX + ((hiX - loX) >>> 1);
        int cy = loY + ((hiY - loY) >>> 1);
        int cz = loZ + ((hiZ - loZ) >>> 1);

        int worldId = dictionary.internWorld(world);
        int actorId = (actorKey == null || actorKey.isEmpty())
                ? dictionary.worldEditActorId()
                : dictionary.internActor(kind != null ? kind : ActorKind.ADMIN, actorKey, actorName);
        int subjectId = dictionary.internSubject(topSubject);
        ForensicRingBuffer.BurstSpec spec = new ForensicRingBuffer.BurstSpec(
                loX, loY, loZ, hiX, hiY, hiZ, Math.max(1, blockCount)
        );
        return offerInternal(
                epochSec, worldId, cx, cy, cz, actorId, 0,
                ForensicAction.BULK_EDIT, subjectId, blockCount, false, toolPayload, spec
        );
    }

    public boolean recordContraptionBurst(
            String world,
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            String contraptionKey,
            String contraptionName,
            String ownerKey,
            String ownerName,
            String topSubject,
            int blockCount,
            String summary
    ) {
        return recordContraptionBurst(
                nowEpochSec(), world, minX, minY, minZ, maxX, maxY, maxZ,
                contraptionKey, contraptionName, ownerKey, ownerName, topSubject, blockCount, summary
        );
    }

    public boolean recordContraptionBurst(
            long epochSec,
            String world,
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            String contraptionKey,
            String contraptionName,
            String ownerKey,
            String ownerName,
            String topSubject,
            int blockCount,
            String summary
    ) {
        int loX = Math.min(minX, maxX), hiX = Math.max(minX, maxX);
        int loY = Math.min(minY, maxY), hiY = Math.max(minY, maxY);
        int loZ = Math.min(minZ, maxZ), hiZ = Math.max(minZ, maxZ);
        int cx = loX + ((hiX - loX) >>> 1);
        int cy = loY + ((hiY - loY) >>> 1);
        int cz = loZ + ((hiZ - loZ) >>> 1);

        int worldId = dictionary.internWorld(world);
        int actorId = (contraptionKey == null || contraptionKey.isEmpty())
                ? dictionary.createContraptionActorId()
                : dictionary.internActor(ActorKind.CONTRAPTION, contraptionKey, contraptionName);
        int causeId = 0;
        if (ownerKey != null && !ownerKey.isEmpty()) {
            causeId = dictionary.internActor(ActorKind.PLAYER, ownerKey, ownerName);
        } else {
            causeId = taintTracker.resolveAutomationOwner(actorId, worldId, cx, cy, cz, epochSec);
        }
        int subjectId = dictionary.internSubject(topSubject);
        ForensicRingBuffer.BurstSpec spec = new ForensicRingBuffer.BurstSpec(
                loX, loY, loZ, hiX, hiY, hiZ, Math.max(1, blockCount)
        );
        return offerInternal(
                epochSec, worldId, cx, cy, cz, actorId, causeId,
                ForensicAction.CONTRAPTION_BURST, subjectId, blockCount, false, summary, spec
        );
    }

    public boolean recordEmergencyBrake(
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String reason
    ) {
        return recordEmergencyBrake(nowEpochSec(), world, x, y, z, actorKey, actorName, kind, reason);
    }

    public boolean recordEmergencyBrake(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String reason
    ) {
        int worldId = dictionary.internWorld(world);
        int actorId = dictionary.internActor(kind != null ? kind : ActorKind.SYSTEM, actorKey, actorName);
        int subjectId = dictionary.internSubject("emergency_brake");
        return offerInternal(
                epochSec, worldId, x, y, z, actorId, 0,
                ForensicAction.EMERGENCY_BRAKE, subjectId, 0, false, reason, null
        );
    }

    public boolean recordEvent(
            long epochSec,
            String world,
            int x,
            int y,
            int z,
            String actorKey,
            String actorName,
            ActorKind kind,
            String causeKey,
            String causeName,
            ForensicAction action,
            String subject,
            int auxData,
            boolean crossClaim,
            String payload
    ) {
        int worldId = dictionary.internWorld(world);
        ActorKind effectiveKind = resolveActorKind(actorName, actorKey, null, kind);
        int actorId = dictionary.internActor(effectiveKind, actorKey, actorName);
        int causeId = (causeKey != null && !causeKey.isEmpty())
                ? dictionary.internActor(ActorKind.PLAYER, causeKey, causeName) : 0;
        int subjectId = dictionary.internSubject(subject);
        return offerInternal(epochSec, worldId, x, y, z, actorId, causeId, action, subjectId, auxData, crossClaim, payload, null);
    }

    private boolean offerInternal(
            long epochSec,
            int worldId,
            int x,
            int y,
            int z,
            int actorId,
            int causeId,
            ForensicAction action,
            int subjectId,
            int auxData,
            boolean crossClaim,
            String payload,
            ForensicRingBuffer.BurstSpec burstSpec
    ) {
        if (closed.get()) {
            return false;
        }
        ForensicAction effectiveAction = action != null ? action : ForensicAction.BLOCK_BREAK;
        int flags = PosPacking.FLAG_NONE;
        if (crossClaim) {
            flags |= PosPacking.FLAG_CROSS_CLAIM;
        }
        if (bypassPolicy.shouldBypassFast(effectiveAction, dictionary.isSubjectBypass(subjectId), flags)) {
            flags |= PosPacking.FLAG_BYPASS_COALESCE;
        }
        if (burstSpec != null) {
            flags |= PosPacking.FLAG_BURST;
        }
        short waf = PosPacking.packWorldActionFlags(worldId, effectiveAction.id(), flags);
        long packedPos = PosPacking.packPos(x, y, z);

        boolean offered = ringBuffer.tryOffer(
                (int) epochSec, packedPos, actorId, causeId, subjectId, auxData, waf, (short) 0, payload, burstSpec
        );
        if (offered) {
            wakeWorkerIfParked();
        }
        return offered;
    }

    private static ActorKind resolveActorKind(String name, String uuidOrKey, String classHint, ActorKind supplied) {
        Optional<ActorKind> detected = CausalTaintTracker.isFakeOrAutomationActor(name, uuidOrKey, classHint);
        if (detected.isPresent()) {
            return detected.get();
        }
        return supplied != null ? supplied : ActorKind.PLAYER;
    }

    private static String extractCommandRoot(String command) {
        if (command == null || command.isBlank()) {
            return "cmd:/";
        }
        String trimmed = command.trim();
        int space = trimmed.indexOf(' ');
        String root = space > 0 ? trimmed.substring(0, space) : trimmed;
        return root.startsWith("/") ? ("cmd:" + root) : ("cmd:/" + root);
    }

    // -------------------------------------------------------------------------
    // Query & Nearby Suspect Investigation APIs
    // -------------------------------------------------------------------------

    /**
     * Queries live MemTable and matching immutable {@code .yqseg} segments using
     * time, SuperChunk, 1024-bit/64-bit Actor Bloom, and 64-bit actionMask pruning.
     * Results are sorted newest-first ({@code epochSec DESC}).
     */
    public List<ForensicRecord> query(ForensicQuery query) throws IOException {
        if (query == null) {
            return List.of();
        }
        int limit = query.limit() > 0 ? query.limit() : DEFAULT_QUERY_LIMIT;
        QueryPlan plan = compileQuery(query);
        if (plan == null) {
            return List.of();
        }

        List<MemRecord> matched = new ArrayList<>(Math.min(limit, 256));
        scanAllMatching(plan, limit, matched::add);

        matched.sort(Comparator.comparingLong((MemRecord r) -> r.epochSec).reversed());
        if (matched.size() > limit) {
            matched = matched.subList(0, limit);
        }

        List<ForensicRecord> out = new ArrayList<>(matched.size());
        for (MemRecord r : matched) {
            out.add(toForensicRecord(r));
        }
        return out;
    }

    /**
     * Aggregates nearby suspects within {@code radius} blocks over the past {@code lookbackDays}
     * (15-30+ days) for the no-screenshot {@code /report here} player experience.
     */
    public List<SuspectSummary> findNearbySuspects(
            String world,
            int x,
            int y,
            int z,
            int radius,
            int lookbackDays,
            int maxSuspects
    ) throws IOException {
        if (world == null || world.isEmpty() || maxSuspects <= 0) {
            return List.of();
        }
        long now = nowEpochSec();
        long since = now - (long) Math.max(1, lookbackDays) * 86_400L;
        ForensicQuery q = new ForensicQuery(
                world, x, y, z, Math.max(0, radius),
                null, null, since, now, 500_000, true
        );
        QueryPlan plan = compileQuery(q);
        if (plan == null) {
            return List.of();
        }

        Map<Integer, SuspectAccumulator> accMap = new HashMap<>();
        scanAllMatching(plan, Integer.MAX_VALUE, rec -> {
            ForensicAction action = ForensicAction.fromId(rec.actionId);
            if (action == ForensicAction.PLAYER_JOIN || action == ForensicAction.PLAYER_QUIT) {
                return;
            }
            int effectiveId = rec.causeId > 0 ? rec.causeId : rec.actorId;
            if (effectiveId <= 0) {
                return;
            }
            SuspectAccumulator acc = accMap.computeIfAbsent(effectiveId, SuspectAccumulator::new);
            acc.add(rec, action, toForensicRecord(rec));
        });

        if (accMap.isEmpty()) {
            return List.of();
        }

        List<SuspectAccumulator> ranked = new ArrayList<>(accMap.values());
        ranked.sort(Comparator
                .comparingLong((SuspectAccumulator a) -> a.riskScore).reversed()
                .thenComparing(Comparator.comparingInt((SuspectAccumulator a) -> a.totalEvents).reversed())
                .thenComparing(Comparator.comparingLong((SuspectAccumulator a) -> a.lastEpochSec).reversed()));

        int outSize = Math.min(maxSuspects, ranked.size());
        List<SuspectSummary> summaries = new ArrayList<>(outSize);
        for (int i = 0; i < outSize; i++) {
            summaries.add(ranked.get(i).toSummary(dictionary));
        }
        return summaries;
    }

    private static final class SuspectAccumulator {
        final int effectiveActorId;
        int totalEvents = 0;
        long riskScore = 0L;
        long firstEpochSec = Long.MAX_VALUE;
        long lastEpochSec = Long.MIN_VALUE;
        boolean hasIndirectCause = false;
        final EnumMap<ForensicAction, Integer> breakdown = new EnumMap<>(ForensicAction.class);
        final List<ForensicRecord> samples = new ArrayList<>(MAX_SAMPLE_RECORDS_PER_SUSPECT + 1);

        SuspectAccumulator(int effectiveActorId) {
            this.effectiveActorId = effectiveActorId;
        }

        void add(MemRecord raw, ForensicAction action, ForensicRecord decoded) {
            int weightCount = raw.burst ? raw.burstCount : 1;
            totalEvents += weightCount;
            riskScore += (long) weightCount * actionRiskWeight(action);
            if (raw.epochSec < firstEpochSec) firstEpochSec = raw.epochSec;
            if (raw.epochSec > lastEpochSec) lastEpochSec = raw.epochSec;
            if (raw.causeId > 0) hasIndirectCause = true;
            breakdown.merge(action, weightCount, Integer::sum);

            if (samples.size() < MAX_SAMPLE_RECORDS_PER_SUSPECT) {
                samples.add(decoded);
            } else {
                // Replace lowest-priority / oldest sample if new record is higher risk or newer
                int replaceIdx = -1;
                int newWeight = actionRiskWeight(action);
                for (int i = 0; i < samples.size(); i++) {
                    ForensicRecord existing = samples.get(i);
                    int oldWeight = actionRiskWeight(existing.action());
                    if (newWeight > oldWeight || (newWeight == oldWeight && decoded.epochSec() > existing.epochSec())) {
                        replaceIdx = i;
                        break;
                    }
                }
                if (replaceIdx >= 0) {
                    samples.set(replaceIdx, decoded);
                }
            }
        }

        SuspectSummary toSummary(ForensicDictionary dict) {
            samples.sort(Comparator
                    .comparingInt((ForensicRecord r) -> actionRiskWeight(r.action())).reversed()
                    .thenComparing(Comparator.comparingLong(ForensicRecord::epochSec).reversed()));
            ForensicRecord primarySample = samples.get(0);
            ForensicDictionary.ActorEntry entry = dict.actor(effectiveActorId);
            String actorKey = entry != null ? entry.key() : ("#" + effectiveActorId);
            String actorName = entry != null ? entry.displayName() : actorKey;
            ActorKind actorKind = entry != null ? entry.kind() : ActorKind.SYSTEM;
            String causeName = hasIndirectCause ? actorName : null;

            return new SuspectSummary(
                    actorKey,
                    actorName,
                    actorKind,
                    causeName,
                    totalEvents,
                    Collections.unmodifiableMap(breakdown),
                    firstEpochSec,
                    lastEpochSec,
                    primarySample.x(),
                    primarySample.y(),
                    primarySample.z(),
                    List.copyOf(samples)
            );
        }

        private static int actionRiskWeight(ForensicAction action) {
            return switch (action) {
                case EXPLOSION, TNT_PRIME, CONTAINER_TAKE, FIRE_LAVA_PLACE,
                        NPC_MANNEQUIN_SPAWN, ADMIN_COMMAND, PERMISSION_CHANGE, EMERGENCY_BRAKE -> 5;
                case CONTAINER_OPEN, CONTAINER_PUT, SIGN_EDIT, BULK_EDIT -> 2;
                default -> 1;
            };
        }
    }

    private record QueryPlan(
            int worldId,
            boolean hasSpatial,
            int centerX,
            Integer centerY,
            int centerZ,
            int radius,
            int minScX,
            int maxScX,
            int minScZ,
            int maxScZ,
            int[] actorIds,
            Set<Integer> actorIdSet,
            long actionMask,
            long sinceEpochSec,
            long untilEpochSec,
            boolean includeAutomation
    ) {}

    private QueryPlan compileQuery(ForensicQuery q) {
        int worldId = -1;
        if (q.world() != null && !q.world().isEmpty()) {
            worldId = dictionary.lookupWorldId(q.world());
            if (worldId < 0) {
                return null;
            }
        }

        int[] actorIds = null;
        Set<Integer> actorIdSet = null;
        if (q.actorFilter() != null && !q.actorFilter().isEmpty()) {
            actorIds = dictionary.findActorIdsByFilter(q.actorFilter());
            if (actorIds.length == 0) {
                return null;
            }
            actorIdSet = new HashSet<>(actorIds.length * 2);
            for (int id : actorIds) {
                actorIdSet.add(id);
            }
        }

        long actionMask = 0L;
        if (q.actions() != null && !q.actions().isEmpty()) {
            for (ForensicAction a : q.actions()) {
                actionMask |= a.bitMask();
            }
        }

        long since = Math.max(0L, q.sinceEpochSec());
        long until = q.untilEpochSec() > 0L ? q.untilEpochSec() : Long.MAX_VALUE;
        if (since > until) {
            return null;
        }

        boolean hasSpatial = q.hasSpatialBounds();
        int cx = hasSpatial ? q.centerX() : 0;
        int cz = hasSpatial ? q.centerZ() : 0;
        int radius = hasSpatial ? q.radius() : 0;
        int minScX = hasSpatial ? PosPacking.superChunkX(cx - radius) : Integer.MIN_VALUE;
        int maxScX = hasSpatial ? PosPacking.superChunkX(cx + radius) : Integer.MAX_VALUE;
        int minScZ = hasSpatial ? PosPacking.superChunkZ(cz - radius) : Integer.MIN_VALUE;
        int maxScZ = hasSpatial ? PosPacking.superChunkZ(cz + radius) : Integer.MAX_VALUE;

        return new QueryPlan(
                worldId, hasSpatial, cx, q.centerY(), cz, radius,
                minScX, maxScX, minScZ, maxScZ,
                actorIds, actorIdSet, actionMask, since, until, q.includeAutomation()
        );
    }

    private void scanAllMatching(QueryPlan plan, int earlyStopLimit, Consumer<MemRecord> sink) throws IOException {
        List<MemRecord> memMatches = new ArrayList<>();
        List<YqsegSegmentStore.SegmentMeta> segSnapshot;

        memLock.readLock().lock();
        try {
            scanMemTable(activeMemTable, plan, memMatches::add);
            if (sealingMemTable != null) {
                scanMemTable(sealingMemTable, plan, memMatches::add);
            }
            segSnapshot = segmentStore.snapshotSegments();
        } finally {
            memLock.readLock().unlock();
        }

        long earliestTopEpoch = Long.MAX_VALUE;
        int collected = 0;

        for (MemRecord r : memMatches) {
            sink.accept(r);
            collected++;
            if (r.epochSec < earliestTopEpoch) {
                earliestTopEpoch = r.epochSec;
            }
        }

        // Scan segments newest-first; early-terminate once limit is satisfied and older segments are strictly older
        for (YqsegSegmentStore.SegmentMeta meta : segSnapshot) {
            if (earlyStopLimit < Integer.MAX_VALUE
                    && collected >= earlyStopLimit
                    && meta.maxEpochSec() < earliestTopEpoch) {
                break;
            }
            int[] segCount = {0};
            long[] segMinEpoch = {earliestTopEpoch};
            segmentStore.scanSegment(
                    meta,
                    plan.worldId(),
                    plan.hasSpatial(),
                    plan.minScX(),
                    plan.maxScX(),
                    plan.minScZ(),
                    plan.maxScZ(),
                    plan.actorIds(),
                    plan.actionMask(),
                    plan.sinceEpochSec(),
                    plan.untilEpochSec(),
                    rec -> {
                        if (recordMatchesPlan(rec, plan)) {
                            sink.accept(rec);
                            segCount[0]++;
                            if (rec.epochSec < segMinEpoch[0]) {
                                segMinEpoch[0] = rec.epochSec;
                            }
                        }
                    }
            );
            collected += segCount[0];
            earliestTopEpoch = segMinEpoch[0];
        }
    }

    private void scanMemTable(MemTable table, QueryPlan plan, Consumer<MemRecord> sink) {
        for (int i = 0; i < table.records.size(); i++) {
            MemRecord r = table.records.get(i);
            if (recordMatchesPlan(r, plan)) {
                sink.accept(r);
            }
        }
    }

    private boolean recordMatchesPlan(MemRecord r, QueryPlan plan) {
        if (r.epochSec < plan.sinceEpochSec() || r.epochSec > plan.untilEpochSec()) {
            return false;
        }
        if (plan.worldId() >= 0 && r.worldId != plan.worldId()) {
            return false;
        }
        if (plan.actionMask() != 0L && ((1L << r.actionId) & plan.actionMask()) == 0L) {
            return false;
        }
        if (plan.actorIdSet() != null) {
            if (!plan.actorIdSet().contains(r.actorId)
                    && !(r.causeId > 0 && plan.actorIdSet().contains(r.causeId))) {
                return false;
            }
        }
        if (!plan.includeAutomation()) {
            ForensicDictionary.ActorEntry actor = dictionary.actor(r.actorId);
            if (actor != null && actor.kind().isAutomation()) {
                return false;
            }
        }
        if (plan.hasSpatial()) {
            int rMinX = plan.centerX() - plan.radius();
            int rMaxX = plan.centerX() + plan.radius();
            int rMinZ = plan.centerZ() - plan.radius();
            int rMaxZ = plan.centerZ() + plan.radius();
            if (r.burst) {
                if (r.maxX < rMinX || r.minX > rMaxX || r.maxZ < rMinZ || r.minZ > rMaxZ) {
                    return false;
                }
                if (plan.centerY() != null) {
                    int rMinY = plan.centerY() - plan.radius();
                    int rMaxY = plan.centerY() + plan.radius();
                    if (r.maxY < rMinY || r.minY > rMaxY) {
                        return false;
                    }
                }
            } else {
                if (r.x < rMinX || r.x > rMaxX || r.z < rMinZ || r.z > rMaxZ) {
                    return false;
                }
                if (plan.centerY() != null) {
                    int rMinY = plan.centerY() - plan.radius();
                    int rMaxY = plan.centerY() + plan.radius();
                    if (r.y < rMinY || r.y > rMaxY) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    private ForensicRecord toForensicRecord(MemRecord r) {
        ForensicDictionary.ActorEntry actor = dictionary.actor(r.actorId);
        ForensicDictionary.ActorEntry cause = r.causeId > 0 ? dictionary.actor(r.causeId) : null;
        return new ForensicRecord(
                r.epochSec,
                dictionary.worldName(r.worldId),
                r.x, r.y, r.z,
                actor != null ? actor.key() : ("#" + r.actorId),
                actor != null ? actor.displayName() : ("#" + r.actorId),
                actor != null ? actor.kind() : ActorKind.SYSTEM,
                cause != null ? cause.key() : null,
                cause != null ? cause.displayName() : null,
                ForensicAction.fromId(r.actionId),
                dictionary.subject(r.subjectId),
                r.auxData,
                r.burst,
                r.burstCount,
                r.minX, r.minY, r.minZ,
                r.maxX, r.maxY, r.maxZ,
                r.payload
        );
    }

    // -------------------------------------------------------------------------
    // Retention, Flush, Stats & Lifecycle
    // -------------------------------------------------------------------------

    /**
     * O(1) instant retention purge deleting all sealed segments older than {@code retentionDays}.
     */
    public int purgeOlderThan(int retentionDays) throws IOException {
        return segmentStore.purgeOlderThan(retentionDays, nowEpochSec());
    }

    /**
     * Deterministically drains the ring buffer, flushes the BurstCoalescer, flushes dictionary
     * writes, and seals the live MemTable into immutable {@code .yqseg} segments.
     */
    public void flushNow() throws IOException {
        submitCommand(CommandType.FLUSH_AND_SEAL);
    }

    /**
     * Drains the ring buffer and flushes BurstCoalescer + dictionary + {@code wal/active.yqwal}
     * without sealing {@code .yqseg} segments (durability checkpoint).
     */
    public void flushWalNow() throws IOException {
        submitCommand(CommandType.FLUSH_WAL_ONLY);
    }

    public ForensicStats stats() {
        long memPhysical;
        long memLogical;
        memLock.readLock().lock();
        try {
            memPhysical = activeMemTable.size() + (sealingMemTable != null ? sealingMemTable.size() : 0);
            memLogical = activeMemTable.logicalEvents + (sealingMemTable != null ? sealingMemTable.logicalEvents : 0);
        } finally {
            memLock.readLock().unlock();
        }

        long segPhysical = segmentStore.totalSegmentRecordCount();
        long segLogical = segmentStore.totalSegmentLogicalEvents();
        int segCount = segmentStore.segmentCount();

        long totalPhysical = segPhysical + memPhysical;
        long totalLogical = segLogical + memLogical;
        long diskBytes = segmentStore.totalSegmentDiskBytes() + wal.diskSizeBytes() + catalogDb.diskSizeBytes();
        double bytesPerLogical = totalLogical > 0L ? (double) diskBytes / (double) totalLogical : 0.0;

        return new ForensicStats(
                totalPhysical,
                totalLogical,
                memPhysical,
                segCount,
                diskBytes,
                bytesPerLogical,
                ringBuffer.droppedEvents(),
                config.retentionDays()
        );
    }

    public CausalTaintTracker taintTracker() {
        return taintTracker;
    }

    public ForensicDictionary dictionary() {
        return dictionary;
    }

    public ForensicBypassPolicy bypassPolicy() {
        return bypassPolicy;
    }

    public ForensicRingBuffer ringBuffer() {
        return ringBuffer;
    }

    public YqsegSegmentStore segmentStore() {
        return segmentStore;
    }

    CatalogDatabase catalogDb() {
        return catalogDb;
    }

    public Path dataDir() {
        return dataDir;
    }

    @Override
    public void close() throws IOException {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            submitCommandUnchecked(CommandType.STOP_GRACEFUL);
        } finally {
            joinWorkerQuietly();
            IOException firstErr = null;
            try {
                wal.close();
            } catch (IOException e) {
                firstErr = e;
            }
            try {
                catalogDb.close();
            } catch (IOException e) {
                if (firstErr == null) firstErr = e;
            }
            if (firstErr != null) {
                throw firstErr;
            }
        }
    }

    /**
     * Simulates an abrupt shutdown / crash without sealing MemTable or truncating {@code wal/active.yqwal}.
     * Used for WAL crash-recovery verification.
     */
    public void closeWithoutSealing() throws IOException {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            submitCommandUnchecked(CommandType.STOP_CRASH);
        } finally {
            joinWorkerQuietly();
            IOException firstErr = null;
            try {
                wal.close();
            } catch (IOException e) {
                firstErr = e;
            }
            try {
                catalogDb.close();
            } catch (IOException e) {
                if (firstErr == null) firstErr = e;
            }
            if (firstErr != null) {
                throw firstErr;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Background Worker Loop
    // -------------------------------------------------------------------------

    private void workerLoop() {
        long walIntervalNanos = TimeUnit.MILLISECONDS.toNanos(config.walFlushIntervalMillis());
        long coalesceSweepNanos = TimeUnit.MILLISECONDS.toNanos(500);

        while (true) {
            try {
                int drained = drainRingBatch(4096);
                long nowNanos = System.nanoTime();

                if (nowNanos - lastCoalesceSweepNanos >= coalesceSweepNanos) {
                    coalescer.flushExpired(nowEpochSec(), this::acceptFinalizedRecord);
                    lastCoalesceSweepNanos = nowNanos;
                }

                boolean timedWalDue = (nowNanos - lastWalFlushNanos) >= walIntervalNanos;
                if (pendingWalBatch.size() >= config.walFlushBatchSize()
                        || (!pendingWalBatch.isEmpty() && timedWalDue)) {
                    flushPendingWalBatch(timedWalDue);
                }

                long nowSec = nowEpochSec();
                int activeSize = activeMemTableSize();
                if (activeSize >= config.sealRecordThreshold()
                        || (activeSize > 0 && (nowSec - lastSealEpochSec) >= config.sealIntervalSeconds())) {
                    coalescer.flushAll(this::acceptFinalizedRecord);
                    flushPendingWalBatch(false);
                    sealMemTable();
                    lastSealEpochSec = nowSec;
                }

                ControlCommand cmd = commands.poll();
                if (cmd != null) {
                    boolean shouldStop = handleCommand(cmd);
                    if (shouldStop) {
                        return;
                    }
                    continue;
                }

                if (drained == 0 && commands.isEmpty()) {
                    workerParked.set(true);
                    if (ringBuffer.size() == 0 && commands.isEmpty()) {
                        LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                    }
                    workerParked.set(false);
                }
            } catch (Throwable t) {
                // Fail pending command if any, never die silently on background errors
                ControlCommand cmd = commands.poll();
                if (cmd != null) {
                    cmd.future().completeExceptionally(t);
                }
            }
        }
    }

    private boolean handleCommand(ControlCommand cmd) {
        try {
            switch (cmd.type()) {
                case FLUSH_WAL_ONLY -> {
                    drainAllRingPublished();
                    coalescer.flushAll(this::acceptFinalizedRecord);
                    flushPendingWalBatch(true);
                    cmd.future().complete(null);
                    return false;
                }
                case FLUSH_AND_SEAL -> {
                    drainAllRingPublished();
                    coalescer.flushAll(this::acceptFinalizedRecord);
                    flushPendingWalBatch(false);
                    sealMemTable();
                    lastSealEpochSec = nowEpochSec();
                    cmd.future().complete(null);
                    return false;
                }
                case STOP_GRACEFUL -> {
                    drainAllRingPublished();
                    coalescer.flushAll(this::acceptFinalizedRecord);
                    flushPendingWalBatch(false);
                    sealMemTable();
                    cmd.future().complete(null);
                    return true;
                }
                case STOP_CRASH -> {
                    // Abort immediately without sealing or truncating active.yqwal
                    cmd.future().complete(null);
                    return true;
                }
            }
        } catch (Throwable t) {
            cmd.future().completeExceptionally(t);
            if (cmd.type() == CommandType.STOP_GRACEFUL || cmd.type() == CommandType.STOP_CRASH) {
                return true;
            }
        }
        return false;
    }

    private int drainRingBatch(int maxItems) {
        return ringBuffer.drain(this::onRingSlot, maxItems);
    }

    private void drainAllRingPublished() {
        ringBuffer.drainAllPublished(this::onRingSlot);
    }

    private void onRingSlot(
            long sequence,
            int epochSec,
            long packedPos,
            int actorId,
            int causeId,
            int subjectId,
            int auxData,
            short worldActionFlags,
            short subTickMeta,
            String payload,
            ForensicRingBuffer.BurstSpec burstSpec
    ) {
        long epoch = PosPacking.unsignedEpoch(epochSec);
        int worldId = PosPacking.unpackWorldId(worldActionFlags);
        int actionId = PosPacking.unpackActionId(worldActionFlags);
        int flags = PosPacking.unpackFlags(worldActionFlags);
        int x = PosPacking.unpackX(packedPos);
        int y = PosPacking.unpackY(packedPos);
        int z = PosPacking.unpackZ(packedPos);

        coalescer.accept(
                epoch, worldId, x, y, z,
                actorId, causeId, actionId, subjectId, auxData, flags,
                payload, burstSpec, this::acceptFinalizedRecord
        );
    }

    private void acceptFinalizedRecord(MemRecord record) {
        pendingWalBatch.add(record);
        memLock.writeLock().lock();
        try {
            activeMemTable.add(record);
        } finally {
            memLock.writeLock().unlock();
        }
    }

    private void flushPendingWalBatch(boolean fsync) throws IOException {
        dictionary.flushPendingWrites();
        if (!pendingWalBatch.isEmpty()) {
            wal.appendBatch(pendingWalBatch, fsync);
            pendingWalBatch.clear();
        } else if (fsync) {
            wal.appendBatch(List.of(), true);
        }
        if (fsync) {
            lastWalFlushNanos = System.nanoTime();
        }
    }

    private void sealMemTable() throws IOException {
        MemTable toSeal;
        memLock.writeLock().lock();
        try {
            if (activeMemTable.isEmpty()) {
                return;
            }
            toSeal = activeMemTable;
            sealingMemTable = toSeal;
            activeMemTable = new MemTable();
        } finally {
            memLock.writeLock().unlock();
        }

        boolean sealed = false;
        try {
            dictionary.flushPendingWrites();
            long walId = wal.currentWalId();
            segmentStore.sealRecords(toSeal.records, walId);
            sealed = true;
            wal.rotateAfterSeal();
        } catch (IOException e) {
            if (!sealed) {
                // Roll back swap on seal failure so records are never lost
                memLock.writeLock().lock();
                try {
                    toSeal.records.addAll(activeMemTable.records);
                    toSeal.logicalEvents += activeMemTable.logicalEvents;
                    activeMemTable = toSeal;
                    sealingMemTable = null;
                } finally {
                    memLock.writeLock().unlock();
                }
            } else {
                memLock.writeLock().lock();
                try {
                    sealingMemTable = null;
                } finally {
                    memLock.writeLock().unlock();
                }
            }
            throw e;
        }

        memLock.writeLock().lock();
        try {
            sealingMemTable = null;
        } finally {
            memLock.writeLock().unlock();
        }
    }

    private int activeMemTableSize() {
        memLock.readLock().lock();
        try {
            return activeMemTable.size();
        } finally {
            memLock.readLock().unlock();
        }
    }

    private void submitCommand(CommandType type) throws IOException {
        if (closed.get() && type != CommandType.STOP_GRACEFUL && type != CommandType.STOP_CRASH) {
            throw new IOException("ForensicEngine is closed");
        }
        CompletableFuture<Void> fut = new CompletableFuture<>();
        commands.add(new ControlCommand(type, fut));
        wakeWorkerAlways();
        try {
            fut.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted waiting for forensic worker command " + type, e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException ioe) {
                throw ioe;
            }
            if (cause instanceof UncheckedIOException uioe) {
                throw uioe.getCause();
            }
            throw new IOException("Forensic worker failed executing " + type, cause);
        }
    }

    private void submitCommandUnchecked(CommandType type) throws IOException {
        CompletableFuture<Void> fut = new CompletableFuture<>();
        commands.add(new ControlCommand(type, fut));
        wakeWorkerAlways();
        try {
            fut.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted stopping forensic worker", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException ioe) {
                throw ioe;
            }
            throw new IOException("Forensic worker failed on shutdown", cause);
        }
    }

    private void wakeWorkerIfParked() {
        if (workerParked.get() && workerParked.compareAndSet(true, false)) {
            LockSupport.unpark(workerThread);
        }
    }

    private void wakeWorkerAlways() {
        workerParked.set(false);
        LockSupport.unpark(workerThread);
    }

    private void joinWorkerQuietly() {
        try {
            workerThread.join(10_000L);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private long nowEpochSec() {
        return config.clock().instant().getEpochSecond();
    }
}
