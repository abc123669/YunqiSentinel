package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import com.github.luben.zstd.Zstd;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.*;

class ForensicsHardeningRegressionTest {

    @Test
    void concurrentQueryAndPurgeNeverFailsAndCleansEmptyDateDirectories(@TempDir Path tmp) throws Exception {
        // Choose 2026-01-16T12:00:00Z so segments 16..35 days ago live in segments/2025/12/12..31
        // and segments 0..15 days ago live in segments/2026/01/01..16.
        long now = Instant.parse("2026-01-16T12:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withRetentionDays(30)
                .withClock(Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            for (int daysAgo = 35; daysAgo >= 0; daysAgo--) {
                long epoch = now - (long) daysAgo * 86_400L + 3600L;
                for (int j = 0; j < 20; j++) {
                    engine.recordContainer(
                            epoch + j, "world", 100 + (j % 8), 64, 100 + (j / 8),
                            "uuid-player-" + (j % 3), "Player" + (j % 3), ActorKind.PLAYER,
                            ForensicAction.CONTAINER_TAKE, "minecraft:diamond", j + 1, true, "item-" + daysAgo + "-" + j
                    );
                }
            }
            engine.flushNow();
            assertEquals(36, engine.stats().segmentCount());
            assertTrue(Files.isDirectory(tmp.resolve("segments").resolve("2025").resolve("12")));
            assertTrue(Files.isDirectory(tmp.resolve("segments").resolve("2026").resolve("01")));

            // Capture a stale snapshot containing segments that are about to be purged
            List<YqsegSegmentStore.SegmentMeta> staleSnapshot = engine.segmentStore().snapshotSegments();

            AtomicBoolean keepReading = new AtomicBoolean(true);
            AtomicInteger queriesCompleted = new AtomicInteger(0);
            List<Throwable> errors = new CopyOnWriteArrayList<>();
            CountDownLatch readersActive = new CountDownLatch(4);

            ExecutorService pool = Executors.newFixedThreadPool(4);
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                futures.add(pool.submit(() -> {
                    try {
                        ForensicQuery q = new ForensicQuery(
                                "world", 104, 64, 101, 16, null, Set.of(ForensicAction.CONTAINER_TAKE),
                                0L, now + 86_400L, 500, true
                        );
                        for (int iter = 0; iter < 5; iter++) {
                            engine.query(q);
                            queriesCompleted.incrementAndGet();
                        }
                        readersActive.countDown();
                        while (keepReading.get()) {
                            engine.query(q);
                            engine.findNearbySuspects("world", 104, 64, 101, 16, 40, 5);
                            queriesCompleted.incrementAndGet();
                        }
                    } catch (Throwable err) {
                        errors.add(err);
                    }
                }));
            }

            assertTrue(readersActive.await(10, TimeUnit.SECONDS), "Reader threads did not warm up in time");

            // Concurrently purge in waves while 4 reader threads hammer open .yqseg files!
            int purgedTotal = 0;
            purgedTotal += engine.purgeOlderThan(30);
            // Partial-month cleanup: 2025/12/12 is empty & removed, while 2025/12 still has newer December days
            assertFalse(Files.exists(tmp.resolve("segments").resolve("2025").resolve("12").resolve("12")));
            assertTrue(Files.isDirectory(tmp.resolve("segments").resolve("2025").resolve("12")));
            purgedTotal += engine.purgeOlderThan(25);
            purgedTotal += engine.purgeOlderThan(20);
            purgedTotal += engine.purgeOlderThan(15);

            keepReading.set(false);
            for (Future<?> f : futures) {
                f.get(15, TimeUnit.SECONDS);
            }
            pool.shutdownNow();

            assertTrue(errors.isEmpty(), "Concurrent query + purge threw errors: " + errors);
            assertTrue(queriesCompleted.get() >= 20);
            assertEquals(20, purgedTotal, "Days 35..16 ago (20 days) must be purged");
            assertEquals(16, engine.stats().segmentCount(), "Days 15..0 ago (16 days) must remain");

            // Empty segments/2025/12/DD, segments/2025/12, and segments/2025 directories must all be removed,
            // while segments/ root and segments/2026/01 remain intact!
            assertFalse(Files.exists(tmp.resolve("segments").resolve("2025")),
                    "Empty 2025 year/month/day date directories must be cleaned up after purge");
            assertTrue(Files.isDirectory(tmp.resolve("segments")),
                    "Top-level segments/ root directory must never be deleted");
            assertTrue(Files.isDirectory(tmp.resolve("segments").resolve("2026").resolve("01")));

            // Scanning a stale SegmentMeta from before the purge must gracefully skip without NoSuchFileException
            YqsegSegmentStore.SegmentMeta oldestPurged = staleSnapshot.get(staleSnapshot.size() - 1);
            assertFalse(Files.exists(oldestPurged.absolutePath()));
            List<MemRecord> staleScanOut = new ArrayList<>();
            assertDoesNotThrow(() -> engine.segmentStore().scanSegment(
                    oldestPurged, -1, false, 0, 0, 0, 0, null, 0L, 0L, Long.MAX_VALUE, staleScanOut::add
            ));
            assertTrue(staleScanOut.isEmpty());

            // Remaining 2026 segments must still return complete results
            List<ForensicRecord> remaining = engine.query(new ForensicQuery(
                    "world", 104, 64, 101, 16, null, Set.of(ForensicAction.CONTAINER_TAKE),
                    0L, now + 86_400L, 1000, true
            ));
            assertEquals(16 * 20, remaining.size());
        }
    }

    @Test
    void corruptHistoricalSegmentIsSkippedGracefullyOnStartup(@TempDir Path tmp) throws Exception {
        long day1 = Instant.parse("2026-12-20T12:00:00Z").getEpochSecond();
        long day2 = Instant.parse("2026-12-21T12:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(day2 + 60), ZoneOffset.UTC));

        Path day1SegPath;
        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            engine.recordContainer(day1, "world", 10, 64, 10,
                    "uuid-alice", "Alice", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                    "minecraft:gold_ingot", 4, true, "day1");
            engine.recordContainer(day2, "world", 10, 64, 10,
                    "uuid-bob", "Bob", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                    "minecraft:diamond", 8, true, "day2");
            engine.flushNow();

            List<YqsegSegmentStore.SegmentMeta> segs = engine.segmentStore().snapshotSegments();
            assertEquals(2, segs.size());
            day1SegPath = segs.get(1).absolutePath(); // sorted newest-first -> index 1 is day1
            assertTrue(Files.exists(day1SegPath));
        }

        // Corrupt the historical day1 .yqseg file on disk
        Files.write(day1SegPath, new byte[]{0x01, 0x02, 0x03, 0x04, 0x05},
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);

        // Startup must NOT abort; corrupt historical segment is logged and skipped while day2 remains queryable!
        try (ForensicEngine restarted = new ForensicEngine(tmp, cfg)) {
            assertEquals(1, restarted.stats().segmentCount());
            List<ForensicRecord> recs = restarted.query(new ForensicQuery(
                    "world", 10, 64, 10, 4, null, null, 0L, day2 + 120, 50, true
            ));
            assertEquals(1, recs.size());
            assertEquals("Bob", recs.get(0).actorName());
            assertEquals("day2", recs.get(0).payload());
        }
    }

    @Test
    void catalogDatabaseUsesFullSynchronousAndDictionaryNeverDowngradesAdminOrConsole(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_700_000L;
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 60), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // Verify PRAGMA synchronous = FULL (2) on live SQLite connection
            assertEquals(2, engine.catalogDb().synchronousMode(),
                    "CatalogDatabase must use PRAGMA synchronous = FULL (2) for power-loss durability");

            ForensicDictionary dict = engine.dictionary();

            // 1. PLAYER -> ADMIN upgrade is allowed; subsequent PLAYER / SYSTEM events MUST NOT downgrade ADMIN!
            int opId = dict.internActor(ActorKind.PLAYER, "uuid-op-1", "StaffOp");
            assertEquals(ActorKind.PLAYER, dict.actor(opId).kind());

            engine.recordAdminCommand(t0, "world", 0, 70, 0,
                    "uuid-op-1", "StaffOp", ActorKind.ADMIN, "/ys inspect Alice");
            assertEquals(ActorKind.ADMIN, dict.actor(opId).kind(),
                    "PLAYER must upgrade to ADMIN on privileged action");

            // Subsequent normal block break + explosion (SYSTEM) + null displayName must NOT downgrade ADMIN!
            engine.recordBlock(t0 + 1, "world", 10, 64, 10,
                    "uuid-op-1", "StaffOp", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_BREAK, "minecraft:stone", 0, false, null);
            engine.recordExplosion(t0 + 2, "world", 11, 64, 10, 0,
                    "uuid-op-1", null, "minecraft:dirt", false);

            assertEquals(ActorKind.ADMIN, dict.actor(opId).kind(),
                    "ADMIN must NEVER be downgraded to PLAYER or SYSTEM");
            assertEquals("StaffOp", dict.actor(opId).displayName(),
                    "Existing displayName must not be clobbered by null displayName");

            // 2. CONSOLE must NEVER be downgraded to ADMIN, PLAYER, or SYSTEM
            int consoleId = dict.internActor(ActorKind.CONSOLE, "#console", "CONSOLE");
            dict.internActor(ActorKind.ADMIN, "#console", "CONSOLE");
            dict.internActor(ActorKind.PLAYER, "#console", "CONSOLE");
            dict.internActor(ActorKind.SYSTEM, "#console", "CONSOLE");
            assertEquals(ActorKind.CONSOLE, dict.actor(consoleId).kind());

            // 3. CONTRAPTION must NEVER be downgraded to PLAYER or FAKE_PLAYER
            int contraptionId = dict.internActor(ActorKind.CONTRAPTION, "create-drill-9", "[Create]");
            dict.internActor(ActorKind.PLAYER, "create-drill-9", "[Create]");
            dict.internActor(ActorKind.FAKE_PLAYER, "create-drill-9", "[Create]");
            assertEquals(ActorKind.CONTRAPTION, dict.actor(contraptionId).kind());

            engine.flushNow();
        }

        // Reopen engine -> verify ADMIN/CONSOLE persisted durably in catalog.db and still resist downgrade!
        try (ForensicEngine reopened = new ForensicEngine(tmp, cfg)) {
            assertEquals(2, reopened.catalogDb().synchronousMode());
            int opId = reopened.dictionary().lookupActorId("uuid-op-1");
            assertTrue(opId > 0);
            assertEquals(ActorKind.ADMIN, reopened.dictionary().actor(opId).kind());

            reopened.recordBlock(t0 + 10, "world", 12, 64, 10,
                    "uuid-op-1", "StaffOp", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_PLACE, "minecraft:oak_planks", 0, false, null);
            assertEquals(ActorKind.ADMIN, reopened.dictionary().actor(opId).kind(),
                    "Persisted ADMIN must remain ADMIN after restart + normal block event");

            int consoleId = reopened.dictionary().lookupActorId("#console");
            assertEquals(ActorKind.CONSOLE, reopened.dictionary().actor(consoleId).kind());
        }
    }

    @Test
    void walRecoveryTruncatesCleanlyAtLastValidEndOffsetPreservingIntactPrefix(@TempDir Path tmp) throws Exception {
        Path walPath = tmp.resolve("wal").resolve("active.yqwal");
        long t0 = 1_760_800_000L;

        List<MemRecord> batch1 = List.of(
                MemRecord.individual(t0, 0, 1, 64, 2, 10, 0, ForensicAction.CONTAINER_TAKE.id(), 3, 16,
                        PosPacking.FLAG_BYPASS_COALESCE, "diamond-1"),
                MemRecord.individual(t0 + 1, 0, 2, 64, 2, 10, 0, ForensicAction.BLOCK_BREAK.id(), 4, 0,
                        PosPacking.FLAG_NONE, null)
        );
        List<MemRecord> batch2 = List.of(
                MemRecord.burst(t0 + 5, 0, 0, 60, 0, 10, 70, 10, 11, 10, ForensicAction.CONTRAPTION_BURST.id(), 5, 0,
                        PosPacking.FLAG_BURST, 42, "burst-summary")
        );

        long initialWalId;
        try (ForensicWal wal = new ForensicWal(walPath)) {
            ForensicWal.ReplayResult init = wal.openAndReplay(0L);
            assertFalse(init.hadCorruptTail());
            assertTrue(init.records().isEmpty());
            initialWalId = init.walId();

            wal.appendBatch(batch1, true);
            wal.appendBatch(batch2, true);
        }

        // Snapshot exact intact valid prefix bytes before appending corrupt tail
        byte[] intactPrefix = Files.readAllBytes(walPath);
        assertTrue(intactPrefix.length > 16);

        // Append simulated partial/corrupt crash tail bytes (bogus length + invalid CRC)
        byte[] corruptTail = new byte[]{0x00, 0x00, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, (byte) 0xDE, (byte) 0xAD};
        Files.write(walPath, corruptTail, StandardOpenOption.APPEND);
        assertEquals(intactPrefix.length + corruptTail.length, Files.size(walPath));

        // Recover WAL -> must truncate strictly at lastValidEndOffset (preserving intact prefix byte-for-byte!)
        List<MemRecord> batch3 = List.of(
                MemRecord.individual(t0 + 10, 0, 9, 64, 9, 12, 0, ForensicAction.ADMIN_COMMAND.id(), 6, 0,
                        PosPacking.FLAG_BYPASS_COALESCE, "/ys status")
        );
        try (ForensicWal recovered = new ForensicWal(walPath)) {
            ForensicWal.ReplayResult res = recovered.openAndReplay(0L);
            assertTrue(res.hadCorruptTail());
            assertEquals(initialWalId, res.walId());
            assertEquals(3, res.records().size());
            assertEquals("diamond-1", res.records().get(0).payload);
            assertEquals(42, res.records().get(2).burstCount);

            // Intact prefix on disk MUST remain byte-for-byte identical (no truncate(0) rewrite!)
            byte[] afterTruncate = Files.readAllBytes(walPath);
            assertEquals(intactPrefix.length, afterTruncate.length);
            assertArrayEquals(intactPrefix, afterTruncate,
                    "WAL recovery must preserve the exact intact prefix on disk by truncating at lastValidEndOffset");

            // Subsequent appends must align cleanly right after lastValidEndOffset
            recovered.appendBatch(batch3, true);
        }

        // Second reopen must cleanly recover ALL 4 records with hadCorruptTail == false
        try (ForensicWal second = new ForensicWal(walPath)) {
            ForensicWal.ReplayResult res = second.openAndReplay(0L);
            assertFalse(res.hadCorruptTail());
            assertEquals(4, res.records().size());
            assertEquals("/ys status", res.records().get(3).payload);

            // rotateAfterSeal atomically creates fresh 16-byte WAL header with next generation ID
            long rotatedId = second.rotateAfterSeal();
            assertEquals(initialWalId + 1L, rotatedId);
            assertEquals(16L, Files.size(walPath));
        }
    }

    @Test
    void craftedCorruptVarintsAndBlockCountOverflowAreRejectedWithoutOom(@TempDir Path tmp) throws Exception {
        // 1. 32-bit int overflow in footerBlockCount * BLOCK_ENTRY_SIZE:
        //    268,435,456 * 48 = 12,884,901,888 = 3 * 2^32, which wraps to 0 in 32-bit int!
        int overflowBlockCount = 268_435_456;
        assertEquals(0, overflowBlockCount * YqsegCodec.BLOCK_ENTRY_SIZE, "Sanity check: overflows 32-bit int to 0");
        Path overflowSeg = tmp.resolve("overflow_blocks.yqseg");
        writeCraftedSegment(overflowSeg, 1, overflowBlockCount, 0, new byte[0], new byte[0], new byte[0]);
        assertThrows(YqsegCodec.YqsegCorruptionException.class, () -> YqsegCodec.readIndex(overflowSeg),
                "32-bit int overflow in footerBlockCount * BLOCK_ENTRY_SIZE must throw YqsegCorruptionException");

        // 2. Huge eventCount (n = Integer.MAX_VALUE) inside valid-CRC Zstd block -> must reject BEFORE allocation!
        assertCraftedBlockRejected(tmp.resolve("huge_event_count.yqseg"), out -> {
            PosPacking.writeUVarInt(out, Integer.MAX_VALUE); // n
            PosPacking.writeUVarInt(out, 0);                 // m
            PosPacking.writeUVarInt(out, 1);                 // actorPaletteLen
            PosPacking.writeUVarInt(out, 1);                 // actorPalette[0]
            PosPacking.writeUVarInt(out, 1);                 // subjectPaletteLen
            PosPacking.writeUVarInt(out, 1);                 // subjectPalette[0]
        });

        // 3. Huge burstCount (m = Integer.MAX_VALUE) inside valid-CRC Zstd block -> must reject BEFORE allocation!
        assertCraftedBlockRejected(tmp.resolve("huge_burst_count.yqseg"), out -> {
            PosPacking.writeUVarInt(out, 0);                 // n
            PosPacking.writeUVarInt(out, Integer.MAX_VALUE); // m
            PosPacking.writeUVarInt(out, 1);                 // actorPaletteLen
            PosPacking.writeUVarInt(out, 1);
            PosPacking.writeUVarInt(out, 1);                 // subjectPaletteLen
            PosPacking.writeUVarInt(out, 1);
        });

        // 4. Huge actorPaletteLen = Integer.MAX_VALUE -> must reject BEFORE new int[actorPaletteLen]!
        assertCraftedBlockRejected(tmp.resolve("huge_actor_palette.yqseg"), out -> {
            PosPacking.writeUVarInt(out, 0);                 // n
            PosPacking.writeUVarInt(out, 0);                 // m
            PosPacking.writeUVarInt(out, Integer.MAX_VALUE); // actorPaletteLen
            PosPacking.writeUVarInt(out, 0);                 // subjectPaletteLen
        });

        // 5. Huge subjectPaletteLen = Integer.MAX_VALUE -> must reject BEFORE new int[subjectPaletteLen]!
        assertCraftedBlockRejected(tmp.resolve("huge_subject_palette.yqseg"), out -> {
            PosPacking.writeUVarInt(out, 0);                 // n
            PosPacking.writeUVarInt(out, 0);                 // m
            PosPacking.writeUVarInt(out, 1);                 // actorPaletteLen
            PosPacking.writeUVarInt(out, 7);
            PosPacking.writeUVarInt(out, Integer.MAX_VALUE); // subjectPaletteLen
        });

        // 6. Malformed >5-byte varint -> must throw YqsegCorruptionException (not IllegalArgumentException)
        assertCraftedBlockRejected(tmp.resolve("malformed_varint.yqseg"), out -> {
            out.write(0x80);
            out.write(0x80);
            out.write(0x80);
            out.write(0x80);
            out.write(0x80);
            out.write(0x01);
        });

        // 7. Crafted payload table with payloadCount = Integer.MAX_VALUE -> must reject BEFORE new String[count]!
        ByteArrayOutputStream hugePayloadCount = new ByteArrayOutputStream();
        PosPacking.writeUVarInt(hugePayloadCount, Integer.MAX_VALUE);
        assertThrows(YqsegCodec.YqsegCorruptionException.class,
                () -> YqsegCodec.decodePayloadTable(hugePayloadCount.toByteArray()),
                "Crafted payloadCount exceeding remaining bytes must throw YqsegCorruptionException");

        // 8. Crafted payload table with string byte length = Integer.MAX_VALUE -> must reject BEFORE new byte[len]!
        ByteArrayOutputStream hugeStringLen = new ByteArrayOutputStream();
        PosPacking.writeUVarInt(hugeStringLen, 1);
        PosPacking.writeUVarInt(hugeStringLen, Integer.MAX_VALUE);
        hugeStringLen.write('A');
        assertThrows(YqsegCodec.YqsegCorruptionException.class,
                () -> YqsegCodec.decodePayloadTable(hugeStringLen.toByteArray()),
                "Crafted payload string length exceeding remaining bytes must throw YqsegCorruptionException");

        // 9. Huge header.totalEventCount with 0 blocks -> must NOT OOM on ArrayList pre-sizing!
        Path hugeHeaderCount = tmp.resolve("huge_header_events.yqseg");
        writeCraftedSegment(hugeHeaderCount, Integer.MAX_VALUE, 0, 0, new byte[0], new byte[0], new byte[0]);
        List<MemRecord> emptyDecoded = YqsegCodec.readAllRecords(hugeHeaderCount);
        assertTrue(emptyDecoded.isEmpty());
    }

    @Test
    void ringBufferSideChannelFlagsAndDrainAllPublishedStayConsistentUnderSaturation() {
        ForensicRingBuffer ring = new ForensicRingBuffer(1024);
        short wafWithStaleBits = PosPacking.packWorldActionFlags(
                0, ForensicAction.CONTAINER_TAKE.id(),
                PosPacking.FLAG_BYPASS_COALESCE | PosPacking.FLAG_HAS_PAYLOAD | PosPacking.FLAG_BURST
        );

        // Offer slots with null payload/burstSpec despite stale flag bits -> side-channel flags must be cleared cleanly
        for (int i = 0; i < 64; i++) {
            assertTrue(ring.tryOffer(1_760_000_000 + i, PosPacking.packPos(i, 64, 0),
                    1, 0, 2, i, wafWithStaleBits, (short) 0, null, null));
        }

        // Saturate payload side-channel beyond MAX_SIDE_CHANNEL_ENTRIES and verify drainAllPublished finishes cleanly
        int offeredPayloads = ForensicRingBuffer.MAX_SIDE_CHANNEL_ENTRIES + 32;
        for (int i = 0; i < offeredPayloads; i++) {
            assertTrue(ring.tryOffer(1_760_000_100 + i, PosPacking.packPos(i, 65, 0),
                    1, 0, 2, i, PosPacking.packWorldActionFlags(0, ForensicAction.SIGN_EDIT.id(), PosPacking.FLAG_BYPASS_COALESCE),
                    (short) 0, "payload-" + i, null));
        }

        AtomicInteger drainedCount = new AtomicInteger();
        AtomicInteger nonNullPayloads = new AtomicInteger();
        int total = ring.drainAllPublished((seq, epoch, pos, actor, cause, subj, aux, waf, subTick, payload, burst) -> {
            drainedCount.incrementAndGet();
            if (PosPacking.hasPayloadFlag(waf)) {
                assertNotNull(payload, "FLAG_HAS_PAYLOAD must only be set when payload exists in side-channel");
                nonNullPayloads.incrementAndGet();
            } else {
                assertNull(payload);
            }
            assertFalse(PosPacking.isBurstFlagged(waf));
            assertNull(burst);
        });

        assertEquals(64 + offeredPayloads, total);
        assertEquals(total, drainedCount.get());
        assertEquals(ForensicRingBuffer.MAX_SIDE_CHANNEL_ENTRIES, nonNullPayloads.get());
        assertEquals(0, ring.size());
    }

    @FunctionalInterface
    private interface ByteWriter {
        void write(ByteArrayOutputStream out);
    }

    private static void assertCraftedBlockRejected(Path target, ByteWriter rawBlockWriter) throws Exception {
        ByteArrayOutputStream rawOut = new ByteArrayOutputStream();
        rawBlockWriter.write(rawOut);
        byte[] compressedBlock = Zstd.compress(rawOut.toByteArray(), YqsegCodec.ZSTD_LEVEL);

        CRC32C blkCrc = new CRC32C();
        blkCrc.update(compressedBlock, 0, compressedBlock.length);

        ByteBuffer dirBuf = ByteBuffer.allocate(YqsegCodec.BLOCK_ENTRY_SIZE).order(ByteOrder.BIG_ENDIAN);
        dirBuf.putInt(0);                        // worldId=0, minDeltaSec=0
        dirBuf.putInt(0);                        // blockFlags=0, maxDeltaSec=0
        dirBuf.putInt(1);                        // eventCount=1
        dirBuf.putInt(0);                        // scX=0
        dirBuf.putInt(0);                        // scZ=0
        dirBuf.putInt(YqsegCodec.HEADER_SIZE);   // fileOffset=32
        dirBuf.putInt(compressedBlock.length);   // compressedLen
        dirBuf.putLong(-1L);                     // actorBloom64
        dirBuf.putLong(-1L);                     // actionMask64
        dirBuf.putInt((int) blkCrc.getValue());  // valid block CRC32C!

        writeCraftedSegment(target, 1, 1, 1, compressedBlock, new byte[0], dirBuf.array());
        assertThrows(YqsegCodec.YqsegCorruptionException.class, () -> YqsegCodec.readAllRecords(target),
                "Crafted corrupt block at " + target.getFileName() + " must throw YqsegCorruptionException");
    }

    private static void writeCraftedSegment(
            Path target,
            int totalEventCount,
            int headerBlockCount,
            int footerBlockCountOverride,
            byte[] blockBytes,
            byte[] payloadBytes,
            byte[] dirBytes
    ) throws Exception {
        int footerBlockCount = footerBlockCountOverride == 0 ? headerBlockCount : footerBlockCountOverride;
        ByteBuffer hdr = ByteBuffer.allocate(YqsegCodec.HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        hdr.putInt(YqsegCodec.HEADER_MAGIC);
        hdr.putShort((short) YqsegCodec.FORMAT_VERSION);
        hdr.putShort((short) YqsegCodec.CODEC_ZSTD_3);
        hdr.putInt(1);
        hdr.putLong(1_760_000_000L);
        hdr.putInt(0);
        hdr.putInt(totalEventCount);
        hdr.putInt(headerBlockCount);
        byte[] headerBytes = hdr.array();

        int payloadOffset = YqsegCodec.HEADER_SIZE + blockBytes.length;
        int dirOffset = payloadOffset + payloadBytes.length;

        CRC32C pCrc = new CRC32C();
        pCrc.update(payloadBytes, 0, payloadBytes.length);

        ByteBuffer ftr = ByteBuffer.allocate(YqsegCodec.FOOTER_SIZE).order(ByteOrder.BIG_ENDIAN);
        ftr.putInt(dirOffset);
        ftr.putInt(dirBytes.length);
        ftr.putInt(footerBlockCount);
        ftr.putInt(payloadOffset);
        ftr.putInt(payloadBytes.length);
        ftr.putInt(payloadBytes.length > 0 ? (int) pCrc.getValue() : 0);

        CRC32C fCrc = new CRC32C();
        fCrc.update(headerBytes, 0, YqsegCodec.HEADER_SIZE);
        fCrc.update(dirBytes, 0, dirBytes.length);
        fCrc.update(ftr.array(), 0, 24);
        ftr.putInt((int) fCrc.getValue());
        ftr.putInt(YqsegCodec.FOOTER_MAGIC);

        ByteArrayOutputStream full = new ByteArrayOutputStream();
        full.writeBytes(headerBytes);
        full.writeBytes(blockBytes);
        full.writeBytes(payloadBytes);
        full.writeBytes(dirBytes);
        full.writeBytes(ftr.array());
        Files.write(target, full.toByteArray());
    }
}
