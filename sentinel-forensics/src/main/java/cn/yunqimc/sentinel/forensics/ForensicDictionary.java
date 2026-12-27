package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;

/**
 * Thread-safe interning dictionary for worlds (0..63), actors (1..N), and subjects (1..N),
 * persisted atomically into SQLite {@code catalog.db} via batched background writes.
 * <p>
 * Pre-interns common system/automation actors (#tnt, #explosion, #piston, #dispenser,
 * @create:deployer, @create:contraption, @worldedit) and caches subject bypass flags
 * for O(1) zero-allocation hot-path checks.
 */
public final class ForensicDictionary {
    public static final int MAX_WORLDS = 64;

    public static final String ACTOR_TNT = "#tnt";
    public static final String ACTOR_EXPLOSION = "#explosion";
    public static final String ACTOR_PISTON = "#piston";
    public static final String ACTOR_DISPENSER = "#dispenser";
    public static final String ACTOR_CREATE_DEPLOYER = "@create:deployer";
    public static final String ACTOR_CREATE_CONTRAPTION = "@create:contraption";
    public static final String ACTOR_WORLDEDIT = "@worldedit";

    public record ActorEntry(int id, ActorKind kind, String key, String displayName) {}

    private final CatalogDatabase catalogDb;
    private final ForensicBypassPolicy bypassPolicy;

    // Worlds (0..63)
    private final ConcurrentHashMap<String, Integer> worldNameToId = new ConcurrentHashMap<>();
    private final String[] worldIdToName = new String[MAX_WORLDS];
    private int nextWorldId = 0;

    // Actors (1..N; 0 = NONE)
    private final ConcurrentHashMap<String, ActorEntry> actorKeyToEntry = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, ActorEntry> actorIdToEntry = new ConcurrentHashMap<>();
    private int nextActorId = 1;

    // Subjects (1..N; 0 = NONE)
    private final ConcurrentHashMap<String, Integer> subjectNameToId = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, String> subjectIdToName = new ConcurrentHashMap<>();
    private volatile boolean[] subjectBypassFlags = new boolean[1024];
    private int nextSubjectId = 1;

    // Async batched SQLite queues (never block hot path!)
    private final ConcurrentLinkedQueue<CatalogDatabase.WorldRow> pendingWorlds = new ConcurrentLinkedQueue<>();
    private final ConcurrentLinkedQueue<CatalogDatabase.ActorRow> pendingActors = new ConcurrentLinkedQueue<>();
    private final ConcurrentLinkedQueue<CatalogDatabase.SubjectRow> pendingSubjects = new ConcurrentLinkedQueue<>();

    private final Object allocLock = new Object();

    // Pre-interned common system actor IDs
    private final int tntActorId;
    private final int explosionActorId;
    private final int pistonActorId;
    private final int dispenserActorId;
    private final int createDeployerActorId;
    private final int createContraptionActorId;
    private final int worldEditActorId;

    ForensicDictionary(CatalogDatabase catalogDb, ForensicBypassPolicy bypassPolicy) throws IOException {
        this.catalogDb = catalogDb;
        this.bypassPolicy = bypassPolicy;

        loadExisting();

        this.tntActorId = internActor(ActorKind.SYSTEM, ACTOR_TNT, ACTOR_TNT);
        this.explosionActorId = internActor(ActorKind.SYSTEM, ACTOR_EXPLOSION, ACTOR_EXPLOSION);
        this.pistonActorId = internActor(ActorKind.SYSTEM, ACTOR_PISTON, ACTOR_PISTON);
        this.dispenserActorId = internActor(ActorKind.SYSTEM, ACTOR_DISPENSER, ACTOR_DISPENSER);
        this.createDeployerActorId = internActor(ActorKind.CONTRAPTION, ACTOR_CREATE_DEPLOYER, "Create Deployer");
        this.createContraptionActorId = internActor(ActorKind.CONTRAPTION, ACTOR_CREATE_CONTRAPTION, "Create Contraption");
        this.worldEditActorId = internActor(ActorKind.SYSTEM, ACTOR_WORLDEDIT, "WorldEdit");

        flushPendingWrites();
    }

    private void loadExisting() throws IOException {
        for (CatalogDatabase.WorldRow w : catalogDb.loadWorlds()) {
            if (w.id() >= 0 && w.id() < MAX_WORLDS) {
                worldNameToId.put(w.name(), w.id());
                worldIdToName[w.id()] = w.name();
                nextWorldId = Math.max(nextWorldId, w.id() + 1);
            }
        }
        for (CatalogDatabase.ActorRow a : catalogDb.loadActors()) {
            ActorEntry entry = new ActorEntry(a.id(), a.kind(), a.actorKey(), a.displayName());
            actorKeyToEntry.put(a.actorKey(), entry);
            actorIdToEntry.put(a.id(), entry);
            nextActorId = Math.max(nextActorId, a.id() + 1);
        }
        for (CatalogDatabase.SubjectRow s : catalogDb.loadSubjects()) {
            subjectNameToId.put(s.name(), s.id());
            subjectIdToName.put(s.id(), s.name());
            setSubjectBypassFlag(s.id(), bypassPolicy.isBypassSubject(s.name()));
            nextSubjectId = Math.max(nextSubjectId, s.id() + 1);
        }
    }

    /**
     * Interns a world name into an ID in [0, 63]. Lock-free fast path once interned.
     */
    public int internWorld(String worldName) {
        String key = (worldName == null || worldName.isEmpty()) ? "world" : worldName;
        Integer existing = worldNameToId.get(key);
        if (existing != null) {
            return existing;
        }
        synchronized (allocLock) {
            existing = worldNameToId.get(key);
            if (existing != null) {
                return existing;
            }
            if (nextWorldId >= MAX_WORLDS) {
                throw new IllegalStateException("Exceeded maximum of " + MAX_WORLDS + " worlds in ForensicDictionary");
            }
            int id = nextWorldId++;
            worldIdToName[id] = key;
            worldNameToId.put(key, id);
            pendingWorlds.add(new CatalogDatabase.WorldRow(id, key));
            return id;
        }
    }

    public int lookupWorldId(String worldName) {
        if (worldName == null || worldName.isEmpty()) {
            return -1;
        }
        Integer id = worldNameToId.get(worldName);
        return id != null ? id : -1;
    }

    public String worldName(int worldId) {
        if (worldId < 0 || worldId >= MAX_WORLDS) {
            return "world";
        }
        String name = worldIdToName[worldId];
        return name != null ? name : ("world#" + worldId);
    }

    /**
     * Interns an actor by canonical key (UUID or system tag). Lock-free fast path once interned.
     * Preserves higher-specificity actor kinds (e.g., {@code ADMIN} / {@code CONSOLE} are never
     * downgraded to {@code PLAYER} on subsequent block events).
     */
    public int internActor(ActorKind kind, String uuidOrKey, String displayName) {
        ActorKind effectiveKind = kind != null ? kind : ActorKind.SYSTEM;
        boolean hasExplicitName = displayName != null && !displayName.isEmpty();
        String key = (uuidOrKey == null || uuidOrKey.isEmpty())
                ? (hasExplicitName ? displayName : "#unknown")
                : uuidOrKey;
        String name = hasExplicitName ? displayName : key;

        ActorEntry existing = actorKeyToEntry.get(key);
        if (existing != null) {
            ActorKind mergedKind = mergeActorKind(existing.kind(), effectiveKind);
            String targetName = hasExplicitName ? name : existing.displayName();
            if (existing.displayName().equals(targetName) && existing.kind() == mergedKind) {
                return existing.id();
            }
            synchronized (allocLock) {
                existing = actorKeyToEntry.get(key);
                if (existing != null) {
                    return updateExistingActorLocked(existing, effectiveKind, hasExplicitName ? name : existing.displayName());
                }
            }
        }

        synchronized (allocLock) {
            existing = actorKeyToEntry.get(key);
            if (existing != null) {
                return updateExistingActorLocked(existing, effectiveKind, hasExplicitName ? name : existing.displayName());
            }
            int id = nextActorId++;
            ActorEntry entry = new ActorEntry(id, effectiveKind, key, name);
            actorKeyToEntry.put(key, entry);
            actorIdToEntry.put(id, entry);
            pendingActors.add(new CatalogDatabase.ActorRow(id, effectiveKind, key, name));
            return id;
        }
    }

    private int updateExistingActorLocked(ActorEntry existing, ActorKind incomingKind, String targetName) {
        ActorKind mergedKind = mergeActorKind(existing.kind(), incomingKind);
        if (!existing.displayName().equals(targetName) || existing.kind() != mergedKind) {
            ActorEntry updated = new ActorEntry(existing.id(), mergedKind, existing.key(), targetName);
            actorKeyToEntry.put(existing.key(), updated);
            actorIdToEntry.put(existing.id(), updated);
            pendingActors.add(new CatalogDatabase.ActorRow(existing.id(), mergedKind, existing.key(), targetName));
        }
        return existing.id();
    }

    static ActorKind mergeActorKind(ActorKind existing, ActorKind incoming) {
        if (existing == null) {
            return incoming != null ? incoming : ActorKind.SYSTEM;
        }
        if (incoming == null || existing == incoming) {
            return existing;
        }
        return actorKindSpecificity(incoming) > actorKindSpecificity(existing) ? incoming : existing;
    }

    private static int actorKindSpecificity(ActorKind kind) {
        return switch (kind) {
            case SYSTEM -> 0;
            case PLAYER -> 1;
            case FAKE_PLAYER -> 2;
            case CONTRAPTION -> 3;
            case ADMIN -> 4;
            case CONSOLE -> 5;
        };
    }

    public ActorEntry actor(int actorId) {
        return actorId <= 0 ? null : actorIdToEntry.get(actorId);
    }

    public int lookupActorId(String uuidOrKey) {
        if (uuidOrKey == null || uuidOrKey.isEmpty()) {
            return 0;
        }
        ActorEntry entry = actorKeyToEntry.get(uuidOrKey);
        return entry != null ? entry.id() : 0;
    }

    /**
     * Resolves all interned actor IDs matching a user-supplied filter (UUID/key or display name, case-insensitive).
     */
    public int[] findActorIdsByFilter(String actorFilter) {
        if (actorFilter == null || actorFilter.isEmpty()) {
            return new int[0];
        }
        String needle = actorFilter.toLowerCase(Locale.ROOT);
        int[] buf = new int[8];
        int count = 0;
        for (ActorEntry entry : actorIdToEntry.values()) {
            if (entry.key().equalsIgnoreCase(actorFilter)
                    || entry.displayName().equalsIgnoreCase(actorFilter)
                    || entry.key().toLowerCase(Locale.ROOT).equals(needle)
                    || entry.displayName().toLowerCase(Locale.ROOT).equals(needle)) {
                if (count == buf.length) {
                    buf = Arrays.copyOf(buf, buf.length * 2);
                }
                buf[count++] = entry.id();
            }
        }
        return count == buf.length ? buf : Arrays.copyOf(buf, count);
    }

    /**
     * Interns a material/entity/command subject string. Lock-free fast path once interned.
     */
    public int internSubject(String subjectKey) {
        if (subjectKey == null || subjectKey.isEmpty()) {
            return 0;
        }
        Integer existing = subjectNameToId.get(subjectKey);
        if (existing != null) {
            return existing;
        }
        synchronized (allocLock) {
            existing = subjectNameToId.get(subjectKey);
            if (existing != null) {
                return existing;
            }
            int id = nextSubjectId++;
            setSubjectBypassFlag(id, bypassPolicy.isBypassSubject(subjectKey));
            subjectIdToName.put(id, subjectKey);
            subjectNameToId.put(subjectKey, id);
            pendingSubjects.add(new CatalogDatabase.SubjectRow(id, subjectKey));
            return id;
        }
    }

    public String subject(int subjectId) {
        if (subjectId <= 0) {
            return "";
        }
        String s = subjectIdToName.get(subjectId);
        return s != null ? s : "";
    }

    /**
     * O(1) zero-allocation check whether an interned subject is a protected container or high-value block.
     */
    public boolean isSubjectBypass(int subjectId) {
        if (subjectId <= 0) {
            return false;
        }
        boolean[] flags = this.subjectBypassFlags;
        return subjectId < flags.length && flags[subjectId];
    }

    private void setSubjectBypassFlag(int id, boolean bypass) {
        boolean[] flags = this.subjectBypassFlags;
        if (id >= flags.length) {
            int newLen = Math.max(flags.length * 2, id + 256);
            flags = Arrays.copyOf(flags, newLen);
            flags[id] = bypass;
            this.subjectBypassFlags = flags;
        } else {
            flags[id] = bypass;
        }
    }

    /**
     * Flushes all newly interned worlds, actors, and subjects into SQLite catalog.db in a single transaction.
     */
    public void flushPendingWrites() throws IOException {
        List<CatalogDatabase.WorldRow> worlds = drainQueue(pendingWorlds);
        List<CatalogDatabase.ActorRow> actors = drainQueue(pendingActors);
        List<CatalogDatabase.SubjectRow> subjects = drainQueue(pendingSubjects);
        if (!worlds.isEmpty() || !actors.isEmpty() || !subjects.isEmpty()) {
            catalogDb.upsertDictionaryBatch(worlds, actors, subjects);
        }
    }

    private static <T> List<T> drainQueue(ConcurrentLinkedQueue<T> queue) {
        List<T> list = new ArrayList<>();
        T item;
        while ((item = queue.poll()) != null) {
            list.add(item);
        }
        return list;
    }

    public int tntActorId() {
        return tntActorId;
    }

    public int explosionActorId() {
        return explosionActorId;
    }

    public int pistonActorId() {
        return pistonActorId;
    }

    public int dispenserActorId() {
        return dispenserActorId;
    }

    public int createDeployerActorId() {
        return createDeployerActorId;
    }

    public int createContraptionActorId() {
        return createContraptionActorId;
    }

    public int worldEditActorId() {
        return worldEditActorId;
    }
}
