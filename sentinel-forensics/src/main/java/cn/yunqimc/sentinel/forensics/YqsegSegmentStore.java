package cn.yunqimc.sentinel.forensics;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;

/**
 * Manages immutable {@code .yqseg} segments ({@code segments/YYYY/MM/DD/seg_<epoch>_<id>.yqseg}),
 * in-memory routing (time + 1024-bit Bloom + 64-bit actionMask + cached 48-byte BlockEntry directory),
 * SQLite {@code catalog.db} segment registry, and O(1) instant retention purge.
 */
public final class YqsegSegmentStore {
    public record SegmentMeta(
            long segmentId,
            String relPath,
            Path absolutePath,
            long baseEpochSec,
            long minEpochSec,
            long maxEpochSec,
            int recordCount,
            long logicalEventCount,
            int blockCount,
            long fileSizeBytes,
            long actionMask,
            byte[] actorBloom1024,
            YqsegCodec.SegmentIndex cachedIndex
    ) {}

    private static final Logger LOG = LoggerFactory.getLogger(YqsegSegmentStore.class);

    private static final class SegmentHandle {
        final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();
        volatile boolean purged = false;
    }

    private final Path dataDir;
    private final CatalogDatabase catalogDb;
    private final AtomicLong nextSegmentId;

    // Per-segment RWLock synchronizing concurrent scanSegment readers against purgeOlderThan file deletion
    private final ConcurrentHashMap<Long, SegmentHandle> segmentHandles = new ConcurrentHashMap<>();

    // Guarded by synchronized(this); sorted by maxEpochSec DESC, segmentId DESC
    private final List<SegmentMeta> segments = new ArrayList<>();

    YqsegSegmentStore(Path dataDir, CatalogDatabase catalogDb) throws IOException {
        this.dataDir = dataDir;
        this.catalogDb = catalogDb;
        Files.createDirectories(dataDir.resolve("segments"));

        long maxId = catalogDb.maxSegmentId();
        this.nextSegmentId = new AtomicLong(maxId + 1L);

        for (CatalogDatabase.SegmentRow row : catalogDb.loadSegments()) {
            Path absPath = dataDir.resolve(row.relPath());
            if (!Files.exists(absPath)) {
                LOG.warn("Skipping missing historical .yqseg segment {} ({})", row.segmentId(), absPath);
                continue;
            }
            YqsegCodec.SegmentIndex idx;
            try {
                idx = YqsegCodec.readIndex(absPath);
            } catch (IOException | RuntimeException e) {
                LOG.warn("Skipping corrupt historical .yqseg segment {} ({}): {}",
                        row.segmentId(), absPath, e.getMessage());
                continue;
            }
            segmentHandles.put(row.segmentId(), new SegmentHandle());
            segments.add(new SegmentMeta(
                    row.segmentId(),
                    row.relPath(),
                    absPath,
                    row.baseEpochSec(),
                    row.minEpochSec(),
                    row.maxEpochSec(),
                    row.recordCount(),
                    row.logicalEventCount(),
                    row.blockCount(),
                    row.fileSizeBytes(),
                    row.actionMask(),
                    ForensicBloom.copyOf(row.actorBloom1024()),
                    idx
            ));
        }
        sortSegmentsDesc();
    }

    /**
     * Partitions records by UTC day and writes one immutable {@code .yqseg} file per day,
     * registering all created segments and checkpointing {@code walId} atomically in {@code catalog.db}.
     */
    List<SegmentMeta> sealRecords(List<MemRecord> records, long walId) throws IOException {
        if (records == null || records.isEmpty()) {
            if (walId >= 0L) {
                catalogDb.insertSegmentsAndCheckpoint(List.of(), walId);
            }
            return List.of();
        }

        // Partition by UTC day so O(1) retention purge drops expired days cleanly without rewriting
        TreeMap<Long, List<MemRecord>> byUtcDay = new TreeMap<>();
        for (MemRecord r : records) {
            byUtcDay.computeIfAbsent(r.utcDay(), k -> new ArrayList<>()).add(r);
        }

        List<SegmentMeta> created = new ArrayList<>(byUtcDay.size());
        List<CatalogDatabase.SegmentRow> catalogRows = new ArrayList<>(byUtcDay.size());

        for (Map.Entry<Long, List<MemRecord>> entry : byUtcDay.entrySet()) {
            List<MemRecord> dayRecords = entry.getValue();
            long minEpoch = Long.MAX_VALUE;
            for (MemRecord r : dayRecords) {
                if (r.epochSec < minEpoch) minEpoch = r.epochSec;
            }

            long segId = nextSegmentId.getAndIncrement();
            String relPath = buildRelativePath(minEpoch, segId);
            Path absPath = dataDir.resolve(relPath);

            YqsegCodec.WrittenSegment written = YqsegCodec.writeSegment(absPath, segId, dayRecords);
            SegmentMeta meta = new SegmentMeta(
                    written.segmentId(),
                    relPath,
                    absPath,
                    written.baseEpochSec(),
                    written.minEpochSec(),
                    written.maxEpochSec(),
                    written.recordCount(),
                    written.logicalEventCount(),
                    written.blockCount(),
                    written.fileSizeBytes(),
                    written.actionMask(),
                    written.actorBloom1024(),
                    written.index()
            );
            created.add(meta);
            catalogRows.add(new CatalogDatabase.SegmentRow(
                    written.segmentId(),
                    relPath,
                    written.baseEpochSec(),
                    written.minEpochSec(),
                    written.maxEpochSec(),
                    written.recordCount(),
                    written.logicalEventCount(),
                    written.blockCount(),
                    written.fileSizeBytes(),
                    written.actionMask(),
                    written.actorBloom1024()
            ));
        }

        catalogDb.insertSegmentsAndCheckpoint(catalogRows, walId);

        for (SegmentMeta meta : created) {
            segmentHandles.put(meta.segmentId(), new SegmentHandle());
        }
        synchronized (this) {
            segments.addAll(created);
            sortSegmentsDesc();
        }
        return created;
    }

    /**
     * O(1) instant retention purge: removes expired segments from RAM router, SQLite catalog
     * (zero VACUUM!), and deletes immutable {@code .yqseg} files directly.
     *
     * @return number of segments deleted
     */
    public int purgeOlderThan(int retentionDays, long nowEpochSec) throws IOException {
        if (retentionDays <= 0) {
            return 0;
        }
        long cutoffEpochSec = nowEpochSec - (long) retentionDays * 86_400L;
        List<SegmentMeta> expired = new ArrayList<>();
        synchronized (this) {
            for (int i = segments.size() - 1; i >= 0; i--) {
                SegmentMeta meta = segments.get(i);
                if (meta.maxEpochSec() < cutoffEpochSec) {
                    expired.add(meta);
                    segments.remove(i);
                }
            }
        }
        if (expired.isEmpty()) {
            return 0;
        }

        List<Long> expiredIds = new ArrayList<>(expired.size());
        for (SegmentMeta meta : expired) {
            expiredIds.add(meta.segmentId());
        }
        catalogDb.deleteSegments(expiredIds);

        for (SegmentMeta meta : expired) {
            SegmentHandle handle = segmentHandles.get(meta.segmentId());
            if (handle != null) {
                handle.rwLock.writeLock().lock();
                try {
                    handle.purged = true;
                    Files.deleteIfExists(meta.absolutePath());
                } finally {
                    handle.rwLock.writeLock().unlock();
                    segmentHandles.remove(meta.segmentId(), handle);
                }
            } else {
                Files.deleteIfExists(meta.absolutePath());
            }
            cleanupEmptyDateDirs(meta.absolutePath());
        }
        return expired.size();
    }

    /**
     * Returns an immutable snapshot of all active segment metadata sorted newest-first.
     */
    public synchronized List<SegmentMeta> snapshotSegments() {
        return List.copyOf(segments);
    }

    /**
     * Scans a single segment using time, SuperChunk binary search, 64-bit Actor Bloom,
     * and 64-bit actionMask pruning, emitting matching raw {@link MemRecord}s.
     */
    void scanSegment(
            SegmentMeta meta,
            int worldIdFilter,
            boolean hasSpatial,
            int minScX,
            int maxScX,
            int minScZ,
            int maxScZ,
            int[] actorIdFilters,
            long actionMaskFilter,
            long sinceEpochSec,
            long untilEpochSec,
            Consumer<MemRecord> out
    ) throws IOException {
        // Segment-level pruning
        if (meta.maxEpochSec() < sinceEpochSec || meta.minEpochSec() > untilEpochSec) {
            return;
        }
        if (actionMaskFilter != 0L && (meta.actionMask() & actionMaskFilter) == 0L) {
            return;
        }
        if (actorIdFilters != null && actorIdFilters.length > 0
                && !ForensicBloom.segmentMayContainAny(meta.actorBloom1024(), actorIdFilters)) {
            return;
        }

        YqsegCodec.SegmentIndex index = meta.cachedIndex();
        YqsegCodec.BlockEntry[] blocks = index.blocks();
        if (blocks.length == 0) {
            return;
        }

        // Select candidate blocks via sorted BlockEntry binary search + block-level Bloom/Mask/Time pruning
        List<YqsegCodec.BlockEntry> candidates = new ArrayList<>();
        if (worldIdFilter >= 0 && hasSpatial) {
            // Binary search exact SuperChunk range (minScX..maxScX, minScZ..maxScZ)
            int start = YqsegCodec.lowerBound(blocks, worldIdFilter, minScX, minScZ);
            for (int i = start; i < blocks.length; i++) {
                YqsegCodec.BlockEntry b = blocks[i];
                if (b.worldId() != worldIdFilter || b.scX() > maxScX) {
                    break;
                }
                if (b.scZ() < minScZ || b.scZ() > maxScZ) {
                    continue;
                }
                if (blockMatchesFilters(meta.baseEpochSec(), b, actorIdFilters, actionMaskFilter, sinceEpochSec, untilEpochSec)) {
                    candidates.add(b);
                }
            }
            // If this segment contains any wide bursts extending across SuperChunks, check those blocks too
            if (index.hasWideBursts()) {
                int wStart = YqsegCodec.lowerBound(blocks, worldIdFilter, Integer.MIN_VALUE, Integer.MIN_VALUE);
                for (int i = wStart; i < blocks.length; i++) {
                    YqsegCodec.BlockEntry b = blocks[i];
                    if (b.worldId() != worldIdFilter) {
                        break;
                    }
                    if (!b.hasWideBurst()) {
                        continue;
                    }
                    if (b.scX() >= minScX && b.scX() <= maxScX && b.scZ() >= minScZ && b.scZ() <= maxScZ) {
                        continue; // already added above
                    }
                    if (blockMatchesFilters(meta.baseEpochSec(), b, actorIdFilters, actionMaskFilter, sinceEpochSec, untilEpochSec)) {
                        candidates.add(b);
                    }
                }
            }
        } else if (worldIdFilter >= 0) {
            int start = YqsegCodec.lowerBound(blocks, worldIdFilter, Integer.MIN_VALUE, Integer.MIN_VALUE);
            for (int i = start; i < blocks.length; i++) {
                YqsegCodec.BlockEntry b = blocks[i];
                if (b.worldId() != worldIdFilter) {
                    break;
                }
                if (blockMatchesFilters(meta.baseEpochSec(), b, actorIdFilters, actionMaskFilter, sinceEpochSec, untilEpochSec)) {
                    candidates.add(b);
                }
            }
        } else {
            for (YqsegCodec.BlockEntry b : blocks) {
                if (blockMatchesFilters(meta.baseEpochSec(), b, actorIdFilters, actionMaskFilter, sinceEpochSec, untilEpochSec)) {
                    candidates.add(b);
                }
            }
        }

        if (candidates.isEmpty()) {
            return;
        }

        // Hold per-segment read lock while opening & scanning so purgeOlderThan cannot delete an open file
        SegmentHandle handle = segmentHandles.get(meta.segmentId());
        if (handle == null) {
            return;
        }
        handle.rwLock.readLock().lock();
        try {
            if (handle.purged) {
                return;
            }
            try (FileChannel ch = FileChannel.open(meta.absolutePath(), StandardOpenOption.READ)) {
                YqsegCodec.PayloadLoader payloadLoader = new YqsegCodec.PayloadLoader(ch, index.footer());
                for (YqsegCodec.BlockEntry block : candidates) {
                    List<MemRecord> decoded = YqsegCodec.readBlock(ch, meta.baseEpochSec(), block, payloadLoader);
                    for (MemRecord r : decoded) {
                        out.accept(r);
                    }
                }
            } catch (NoSuchFileException ignored) {
                // Segment was concurrently purged or externally removed
            }
        } finally {
            handle.rwLock.readLock().unlock();
        }
    }

    /**
     * Removes empty {@code segments/YYYY/MM/DD} date directories after deleting expired segments,
     * stopping at the first non-empty ancestor and never deleting {@code segments/} itself.
     */
    private void cleanupEmptyDateDirs(Path segmentFile) {
        Path segmentsRoot = dataDir.resolve("segments").toAbsolutePath().normalize();
        Path current = segmentFile.toAbsolutePath().normalize().getParent();
        for (int depth = 0; depth < 3 && current != null && !current.equals(segmentsRoot); depth++) {
            if (!current.startsWith(segmentsRoot)) {
                break;
            }
            try {
                Files.delete(current);
            } catch (DirectoryNotEmptyException | NoSuchFileException e) {
                break;
            } catch (IOException e) {
                LOG.debug("Skipping cleanup of segment date directory {}: {}", current, e.getMessage());
                break;
            }
            current = current.getParent();
        }
    }

    private static boolean blockMatchesFilters(
            long baseEpochSec,
            YqsegCodec.BlockEntry b,
            int[] actorIdFilters,
            long actionMaskFilter,
            long sinceEpochSec,
            long untilEpochSec
    ) {
        long blockMin = baseEpochSec + b.minDeltaSec();
        long blockMax = baseEpochSec + b.maxDeltaSec();
        if (blockMax < sinceEpochSec || blockMin > untilEpochSec) {
            return false;
        }
        if (actionMaskFilter != 0L && (b.actionMask64() & actionMaskFilter) == 0L) {
            return false;
        }
        if (actorIdFilters != null && actorIdFilters.length > 0
                && !ForensicBloom.blockMayContainAny(b.actorBloom64(), actorIdFilters)) {
            return false;
        }
        return true;
    }

    private void sortSegmentsDesc() {
        segments.sort(Comparator
                .comparingLong(SegmentMeta::maxEpochSec).reversed()
                .thenComparing(Comparator.comparingLong(SegmentMeta::segmentId).reversed()));
    }

    private static String buildRelativePath(long baseEpochSec, long segmentId) {
        ZonedDateTime utc = Instant.ofEpochSecond(baseEpochSec).atZone(ZoneOffset.UTC);
        return String.format(
                Locale.ROOT,
                "segments/%04d/%02d/%02d/seg_%d_%d.yqseg",
                utc.getYear(),
                utc.getMonthValue(),
                utc.getDayOfMonth(),
                baseEpochSec,
                segmentId
        );
    }

    public synchronized int segmentCount() {
        return segments.size();
    }

    public synchronized long totalSegmentDiskBytes() {
        long sum = 0L;
        for (SegmentMeta m : segments) {
            sum += m.fileSizeBytes();
        }
        return sum;
    }

    public synchronized long totalSegmentRecordCount() {
        long sum = 0L;
        for (SegmentMeta m : segments) {
            sum += m.recordCount();
        }
        return sum;
    }

    public synchronized long totalSegmentLogicalEvents() {
        long sum = 0L;
        for (SegmentMeta m : segments) {
            sum += m.logicalEventCount();
        }
        return sum;
    }
}
