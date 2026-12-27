package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Bounded LRU/TTL causal attribution tracker (16,384 entries, 60s TTL) propagating
 * root player attribution across:
 * - Block anchors: (worldId, packedPos) -> (rootActorId, epochSec, depth) for TNT, pistons,
 *   dispensers, and Create Deployer / Bearing / CartAssembler anchors.
 * - Entity chains: entityId -> (rootActorId, chainDepth, epochSec) propagating TNT chain
 *   ignitions up to depth 16.
 * - Modded FakePlayer / Contraption classification & owner attribution.
 */
public final class CausalTaintTracker {
    public static final int DEFAULT_MAX_ENTRIES = 16_384;
    public static final int DEFAULT_TTL_SECONDS = 60;
    public static final int MAX_CHAIN_DEPTH = 16;

    // Known fixed FakePlayer UUIDs from Create & Forge
    private static final String CREATE_DEPLOYER_FALLBACK_UUID = "9e2fcdc7-39b3-4c09-a696-173a4c52676c";
    private static final String FORGE_FAKE_PLAYER_UUID = "41c82c87-7afb-4024-ba57-13d2c99cae77";
    private static final String NIL_UUID = "00000000-0000-0000-0000-000000000000";

    private record BlockKey(int worldId, long packedPos) {}
    public record TaintEntry(int rootActorId, long epochSec, int chainDepth) {}

    private final int maxEntries;
    private final int ttlSeconds;
    private final LinkedHashMap<BlockKey, TaintEntry> blockTaints;
    private final LinkedHashMap<Integer, TaintEntry> entityTaints;
    private final LinkedHashMap<Integer, TaintEntry> automationOwners;

    public CausalTaintTracker() {
        this(DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS);
    }

    public CausalTaintTracker(int maxEntries, int ttlSeconds) {
        if (maxEntries <= 0 || ttlSeconds <= 0) {
            throw new IllegalArgumentException("maxEntries and ttlSeconds must be positive");
        }
        this.maxEntries = maxEntries;
        this.ttlSeconds = ttlSeconds;
        this.blockTaints = createLruMap(maxEntries);
        this.entityTaints = createLruMap(maxEntries);
        this.automationOwners = createLruMap(Math.min(maxEntries, 4096));
    }

    private static <K, V> LinkedHashMap<K, V> createLruMap(int limit) {
        return new LinkedHashMap<>(Math.min(limit, 512), 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > limit;
            }
        };
    }

    /**
     * Taints a block coordinate (e.g., placed TNT, piston, dispenser, Create Deployer/Bearing/CartAssembler).
     */
    public synchronized void taintBlock(int worldId, long packedPos, int rootActorId, long epochSec) {
        taintBlock(worldId, packedPos, rootActorId, 0, epochSec);
    }

    public synchronized void taintBlock(int worldId, int x, int y, int z, int rootActorId, long epochSec) {
        taintBlock(worldId, PosPacking.packPos(x, y, z), rootActorId, 0, epochSec);
    }

    public synchronized void taintBlock(int worldId, long packedPos, int rootActorId, int chainDepth, long epochSec) {
        if (rootActorId <= 0 || chainDepth > MAX_CHAIN_DEPTH) {
            return;
        }
        blockTaints.put(new BlockKey(worldId, packedPos), new TaintEntry(rootActorId, epochSec, chainDepth));
    }

    public synchronized int resolveBlockCause(int worldId, long packedPos, long nowEpochSec) {
        TaintEntry entry = resolveBlockEntry(worldId, packedPos, nowEpochSec);
        return entry != null ? entry.rootActorId() : 0;
    }

    public synchronized int resolveBlockCause(int worldId, int x, int y, int z, long nowEpochSec) {
        return resolveBlockCause(worldId, PosPacking.packPos(x, y, z), nowEpochSec);
    }

    private TaintEntry resolveBlockEntry(int worldId, long packedPos, long nowEpochSec) {
        BlockKey key = new BlockKey(worldId, packedPos);
        TaintEntry entry = blockTaints.get(key);
        if (entry == null) {
            return null;
        }
        if (isExpired(entry, nowEpochSec)) {
            blockTaints.remove(key);
            return null;
        }
        return entry;
    }

    /**
     * Records direct entity taint (depth 0 = directly primed/spawned by a player).
     */
    public synchronized void taintEntity(int entityId, int rootActorId, int chainDepth, long epochSec) {
        if (entityId == 0 || rootActorId <= 0 || chainDepth > MAX_CHAIN_DEPTH) {
            return;
        }
        entityTaints.put(entityId, new TaintEntry(rootActorId, epochSec, chainDepth));
    }

    /**
     * Propagates block taint at (worldId, x, y, z) into a newly spawned entity (e.g., PrimedTNT).
     * Falls back to {@code fallbackActorId} at depth 0 if no unexpired block taint exists.
     */
    public synchronized int propagateBlockToEntity(
            int worldId,
            int x,
            int y,
            int z,
            int targetEntityId,
            int fallbackActorId,
            long epochSec
    ) {
        long packed = PosPacking.packPos(x, y, z);
        TaintEntry blockEntry = resolveBlockEntry(worldId, packed, epochSec);
        if (blockEntry != null) {
            int nextDepth = blockEntry.chainDepth() + 1;
            if (nextDepth <= MAX_CHAIN_DEPTH && targetEntityId != 0) {
                entityTaints.put(targetEntityId, new TaintEntry(blockEntry.rootActorId(), epochSec, nextDepth));
            }
            return blockEntry.rootActorId();
        }
        if (fallbackActorId > 0) {
            if (targetEntityId != 0) {
                entityTaints.put(targetEntityId, new TaintEntry(fallbackActorId, epochSec, 0));
            }
            return fallbackActorId;
        }
        return 0;
    }

    /**
     * Transfers an existing block taint at (worldId, x, y, z) directly onto a newly spawned entity
     * at that exact coordinate (e.g., Paper {@code TNTPrimeEvent -> EntitySpawnEvent(TNTPrimed)})
     * WITHOUT double-incrementing {@code chainDepth}. Falls back to {@code fallbackActorId} at depth 0.
     */
    public synchronized int attachBlockTaintToSpawnedEntity(
            int worldId,
            int x,
            int y,
            int z,
            int targetEntityId,
            int fallbackActorId,
            long epochSec
    ) {
        long packed = PosPacking.packPos(x, y, z);
        TaintEntry blockEntry = resolveBlockEntry(worldId, packed, epochSec);
        if (blockEntry != null) {
            if (blockEntry.chainDepth() <= MAX_CHAIN_DEPTH && targetEntityId != 0) {
                entityTaints.put(targetEntityId, new TaintEntry(blockEntry.rootActorId(), epochSec, blockEntry.chainDepth()));
            }
            return blockEntry.rootActorId();
        }
        if (fallbackActorId > 0) {
            if (targetEntityId != 0) {
                entityTaints.put(targetEntityId, new TaintEntry(fallbackActorId, epochSec, 0));
            }
            return fallbackActorId;
        }
        return 0;
    }

    /**
     * Propagates entity taint along a TNT chain ignition (sourceEntityId -> targetEntityId),
     * capped at {@link #MAX_CHAIN_DEPTH} (16 hops).
     */
    public synchronized int propagateEntityToEntity(int sourceEntityId, int targetEntityId, long epochSec) {
        TaintEntry source = resolveEntityEntry(sourceEntityId, epochSec);
        if (source == null) {
            return 0;
        }
        int nextDepth = source.chainDepth() + 1;
        if (nextDepth > MAX_CHAIN_DEPTH) {
            return 0;
        }
        if (targetEntityId != 0) {
            entityTaints.put(targetEntityId, new TaintEntry(source.rootActorId(), epochSec, nextDepth));
        }
        return source.rootActorId();
    }

    /**
     * Propagates entity taint onto a block (e.g., TNT A exploding and priming TNT block B).
     */
    public synchronized int propagateEntityToBlock(int sourceEntityId, int worldId, int x, int y, int z, long epochSec) {
        TaintEntry source = resolveEntityEntry(sourceEntityId, epochSec);
        if (source == null) {
            return 0;
        }
        int nextDepth = source.chainDepth() + 1;
        if (nextDepth > MAX_CHAIN_DEPTH) {
            return 0;
        }
        blockTaints.put(new BlockKey(worldId, PosPacking.packPos(x, y, z)),
                new TaintEntry(source.rootActorId(), epochSec, nextDepth));
        return source.rootActorId();
    }

    public synchronized int resolveEntityCause(int entityId, long nowEpochSec) {
        TaintEntry entry = resolveEntityEntry(entityId, nowEpochSec);
        return entry != null ? entry.rootActorId() : 0;
    }

    public synchronized int resolveEntityDepth(int entityId, long nowEpochSec) {
        TaintEntry entry = resolveEntityEntry(entityId, nowEpochSec);
        return entry != null ? entry.chainDepth() : -1;
    }

    private TaintEntry resolveEntityEntry(int entityId, long nowEpochSec) {
        if (entityId == 0) {
            return null;
        }
        TaintEntry entry = entityTaints.get(entityId);
        if (entry == null) {
            return null;
        }
        if (isExpired(entry, nowEpochSec)) {
            entityTaints.remove(entityId);
            return null;
        }
        return entry;
    }

    /**
     * Associates a FakePlayer/Contraption interned actor ID with its resolved real owner actor ID.
     */
    public synchronized void registerAutomationOwner(int automationActorId, int ownerActorId, long epochSec) {
        if (automationActorId <= 0 || ownerActorId <= 0 || automationActorId == ownerActorId) {
            return;
        }
        automationOwners.put(automationActorId, new TaintEntry(ownerActorId, epochSec, 0));
    }

    /**
     * Resolves the real owner for a FakePlayer or Contraption acting at (worldId, x, y, z).
     * Checks exact block anchor taint first, then adjacent cardinal anchors (distance 1-2 blocks,
     * covering Create Deployers, Mechanical Drills, Pistons, and Dispensers operating on adjacent
     * target blocks), falling back to registered automation actor ownership.
     */
    public synchronized int resolveAutomationOwner(int automationActorId, int worldId, int x, int y, int z, long nowEpochSec) {
        int blockCause = resolveBlockCause(worldId, x, y, z, nowEpochSec);
        if (blockCause > 0) {
            return blockCause;
        }
        // Create Deployers & Dispensers sit 1-2 blocks away from the target block they manipulate
        for (int dist = 1; dist <= 2; dist++) {
            int c;
            if ((c = resolveBlockCause(worldId, x + dist, y, z, nowEpochSec)) > 0) return c;
            if ((c = resolveBlockCause(worldId, x - dist, y, z, nowEpochSec)) > 0) return c;
            if ((c = resolveBlockCause(worldId, x, y, z + dist, nowEpochSec)) > 0) return c;
            if ((c = resolveBlockCause(worldId, x, y, z - dist, nowEpochSec)) > 0) return c;
            if ((c = resolveBlockCause(worldId, x, y + dist, z, nowEpochSec)) > 0) return c;
            if ((c = resolveBlockCause(worldId, x, y - dist, z, nowEpochSec)) > 0) return c;
        }
        TaintEntry owner = automationOwners.get(automationActorId);
        if (owner != null) {
            if (isExpired(owner, nowEpochSec)) {
                automationOwners.remove(automationActorId);
            } else {
                return owner.rootActorId();
            }
        }
        return 0;
    }

    public synchronized int blockTaintSize() {
        return blockTaints.size();
    }

    public synchronized int entityTaintSize() {
        return entityTaints.size();
    }

    public int maxEntries() {
        return maxEntries;
    }

    public int ttlSeconds() {
        return ttlSeconds;
    }

    private boolean isExpired(TaintEntry entry, long nowEpochSec) {
        return (nowEpochSec - entry.epochSec()) > ttlSeconds;
    }

    /**
     * Classifies modded FakePlayers and Contraptions (Create mod [Create], Deployer, Contraption,
     * FakePlayer, ComputerCraft, Mekanism, ModularRouters, Carpet, etc.).
     *
     * @return {@code Optional.of(ActorKind.CONTRAPTION)} or {@code Optional.of(ActorKind.FAKE_PLAYER)}
     * if recognized as fake/automation; {@code Optional.empty()} for normal human players.
     */
    public static Optional<ActorKind> isFakeOrAutomationActor(String name, String uuid, String classHint) {
        String n = name != null ? name.toLowerCase(Locale.ROOT).trim() : "";
        String u = uuid != null ? uuid.toLowerCase(Locale.ROOT).trim() : "";
        String c = classHint != null ? classHint.toLowerCase(Locale.ROOT).trim() : "";

        // 1. Create mod Deployers & Contraptions -> ActorKind.CONTRAPTION
        if (u.equals(CREATE_DEPLOYER_FALLBACK_UUID)
                || c.contains("contraption")
                || c.contains("simibubi.create")
                || c.contains("deployer")
                || c.contains("mechanicalbearing")
                || c.contains("cartassembler")
                || c.contains("mechanicaldrill")
                || c.contains("mechanicalharvester")
                || n.contains("[create]")
                || n.startsWith("@create:")
                || n.contains("contraption")
                || n.equals("deployer")
                || n.contains("create_deployer")
                || n.contains("mechanical_drill")
                || n.contains("mechanical_harvester")) {
            return Optional.of(ActorKind.CONTRAPTION);
        }

        // 2. Modded FakePlayers & Autonomous Agents -> ActorKind.FAKE_PLAYER
        if (u.equals(FORGE_FAKE_PLAYER_UUID)
                || c.contains("fakeplayer")
                || c.contains("fake_player")
                || c.contains("computercraft")
                || c.contains("turtle")
                || c.contains("mekanism")
                || c.contains("industrialforegoing")
                || c.contains("modularrouters")
                || c.contains("integrateddynamics")
                || c.contains("appliedenergistics")
                || c.contains("buildcraft")
                || c.contains("clickmachine")
                || c.contains("entityplayeractionpack")
                || n.contains("fakeplayer")
                || n.contains("fake_player")
                || n.contains("computercraft")
                || n.contains("[minecraft]")
                || n.contains("[computercraft]")
                || n.contains("[mekanism]")
                || n.contains("[industrialforegoing]")
                || n.contains("[modularrouters]")
                || n.contains("[cofh]")
                || n.contains("[buildcraft]")
                || n.contains("[turtle]")
                || (n.startsWith("[") && n.endsWith("]") && n.length() >= 3)) {
            return Optional.of(ActorKind.FAKE_PLAYER);
        }

        if (u.equals(NIL_UUID) && !n.equals("console") && !n.equals("#console")) {
            return Optional.of(ActorKind.FAKE_PLAYER);
        }

        return Optional.empty();
    }

    /**
     * Checks whether placing/interacting with a block subject establishes a causal taint anchor.
     */
    public static boolean isTaintAnchorSubject(String subject) {
        if (subject == null || subject.isEmpty()) {
            return false;
        }
        String lower = subject.toLowerCase(Locale.ROOT);
        int colon = lower.indexOf(':');
        String path = colon >= 0 ? lower.substring(colon + 1) : lower;
        return path.equals("tnt")
                || path.endsWith("_tnt")
                || path.equals("piston")
                || path.equals("sticky_piston")
                || path.equals("dispenser")
                || path.equals("dropper")
                || path.contains("deployer")
                || path.contains("mechanical_bearing")
                || path.contains("windmill_bearing")
                || path.contains("cart_assembler")
                || path.contains("gantry_carriage")
                || path.contains("mechanical_drill")
                || path.contains("mechanical_harvester")
                || path.contains("mechanical_plough")
                || path.contains("mechanical_saw")
                || path.contains("mechanical_piston")
                || path.contains("rope_pulley")
                || path.contains("schematicannon");
    }

    public static long nowEpochSec() {
        return Instant.now().getEpochSecond();
    }
}
