package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SpatialQueryAndRetentionTest {

    @Test
    void supports15DayAnd30DayNearbySuspectsAndInstantRetentionPurge(@TempDir Path tmp) throws Exception {
        // Fixed "now" = 2026-12-27T12:00:00Z
        long now = Instant.parse("2026-12-27T12:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withRetentionDays(30)
                .withClock(Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // Populate 35 distinct UTC days of data: daysAgo = 34 down to 0
            for (int daysAgo = 34; daysAgo >= 0; daysAgo--) {
                // +3600s -> 13:00 UTC of that day so day 30 ago is strictly AFTER (now - 30d) cutoff,
                // while days 31..34 ago are strictly BEFORE cutoff.
                long dayEpoch = now - (long) daysAgo * 86_400L + 3600L;
                // Background activity in distant SuperChunk (x=5000, z=5000)
                engine.recordBlock(dayEpoch, "world", 5000 + (daysAgo % 10), 64, 5000,
                        "uuid-far", "FarBuilder", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_PLACE, "minecraft:stone", 0, false, null);
            }

            // 1. Incident 25 days ago at victim base (200, 64, -150): OldGriefer stole from chests (visible in 30d, NOT in 15d)
            long epoch25d = now - 25L * 86_400L;
            for (int i = 0; i < 6; i++) {
                engine.recordContainer(epoch25d + i, "world", 200 + i, 64, -150,
                        "uuid-oldgriefer", "OldGriefer", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                        "minecraft:netherite_ingot", 4, true, "stolen");
            }

            // 2. Incident 12 days ago at victim base (200, 64, -150): RecentBomber used TNT chain (visible in BOTH 15d & 30d!)
            long epoch12d = now - 12L * 86_400L;
            engine.recordTntPrime(epoch12d, "world", 202, 64, -148, 9001, 0,
                    "uuid-bomber", "RecentBomber", ActorKind.PLAYER, "flint");
            engine.recordTntPrime(epoch12d + 2, "world", 204, 64, -148, 9002, 9001,
                    ForensicDictionary.ACTOR_TNT, ForensicDictionary.ACTOR_TNT, ActorKind.SYSTEM, "chain");
            for (int i = 0; i < 8; i++) {
                engine.recordExplosion(epoch12d + 4, "world", 200 + i, 64, -149, 9002,
                        ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION, "minecraft:oak_planks", false);
            }

            // 3. Ancient incident 33 days ago at victim base (will be purged by purgeOlderThan(30)!)
            long epoch33d = now - 33L * 86_400L;
            engine.recordContainer(epoch33d, "world", 201, 64, -150,
                    "uuid-ancient", "AncientThief", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                    "minecraft:gold_ingot", 16, true, "ancient");

            // Seal -> creates 35 daily .yqseg files (one per UTC day)
            engine.flushNow();
            assertEquals(35, engine.stats().segmentCount(), "Expected 35 per-day .yqseg segments");

            // Query 15-day nearby suspects -> finds RecentBomber ONLY (not OldGriefer from 25d ago!)
            List<SuspectSummary> suspects15d = engine.findNearbySuspects("world", 200, 64, -150, 16, 15, 10);
            assertEquals(1, suspects15d.size());
            SuspectSummary bomber = suspects15d.get(0);
            assertEquals("RecentBomber", bomber.actorName());
            assertEquals(ActorKind.PLAYER, bomber.actorKind());
            assertEquals("RecentBomber", bomber.causeName());
            assertEquals(10, bomber.totalEvents(), "2 TNT primes + 8 explosions = 10 events");
            assertEquals(8, bomber.actionBreakdown().get(ForensicAction.EXPLOSION));
            assertFalse(bomber.sampleRecords().isEmpty());

            // Query 30-day nearby suspects -> finds BOTH RecentBomber (12d) and OldGriefer (25d), NOT AncientThief (33d)!
            List<SuspectSummary> suspects30d = engine.findNearbySuspects("world", 200, 64, -150, 16, 30, 10);
            assertEquals(2, suspects30d.size());
            assertEquals("RecentBomber", suspects30d.get(0).actorName());
            assertEquals("OldGriefer", suspects30d.get(1).actorName());
            assertEquals(6, suspects30d.get(1).totalEvents());

            // Snapshot paths of segments older than 30 days before purge
            long cutoff = now - 30L * 86_400L;
            List<Path> expiredPaths = engine.segmentStore().snapshotSegments().stream()
                    .filter(s -> s.maxEpochSec() < cutoff)
                    .map(YqsegSegmentStore.SegmentMeta::absolutePath)
                    .toList();
            assertEquals(4, expiredPaths.size(), "Days 34, 33, 32, 31 ago must be expired");
            for (Path p : expiredPaths) {
                assertTrue(Files.exists(p));
            }

            // O(1) Instant Retention Purge!
            long purgeStartNanos = System.nanoTime();
            int purged = engine.purgeOlderThan(30);
            double purgeMs = (System.nanoTime() - purgeStartNanos) / 1_000_000.0;

            assertEquals(4, purged);
            assertEquals(31, engine.stats().segmentCount());
            System.out.printf("O(1) retention purge deleted %d segments in %.3f ms%n", purged, purgeMs);
            assertTrue(purgeMs < 25.0, "O(1) purge should complete near-instantly (got " + purgeMs + " ms)");

            // Verify dictionary pre-interned actors & segment layout (segments/YYYY/MM/DD/seg_*.yqseg)
            for (YqsegSegmentStore.SegmentMeta seg : engine.segmentStore().snapshotSegments()) {
                assertTrue(seg.relPath().matches("segments/\\d{4}/\\d{2}/\\d{2}/seg_\\d+_\\d+\\.yqseg"),
                        "Unexpected segment path format: " + seg.relPath());
            }
            assertTrue(engine.dictionary().tntActorId() > 0);
            assertTrue(engine.dictionary().explosionActorId() > 0);
            assertTrue(engine.dictionary().pistonActorId() > 0);
            assertTrue(engine.dictionary().dispenserActorId() > 0);
            assertTrue(engine.dictionary().createDeployerActorId() > 0);
            assertTrue(engine.dictionary().createContraptionActorId() > 0);
            assertTrue(engine.dictionary().worldEditActorId() > 0);

            // Verify expired segment files are physically deleted on disk
            for (Path p : expiredPaths) {
                assertFalse(Files.exists(p), "Expired segment file should be deleted: " + p);
            }

            // Verify AncientThief is gone while 25d & 12d records remain 100% intact!
            List<ForensicRecord> ancientCheck = engine.query(new ForensicQuery(
                    "world", 200, 64, -150, 16, "AncientThief", Set.of(ForensicAction.CONTAINER_TAKE),
                    0L, now, 50, true
            ));
            assertTrue(ancientCheck.isEmpty(), "Purged segment records must no longer exist");

            List<ForensicRecord> stillIntact = engine.query(new ForensicQuery(
                    "world", 200, 64, -150, 16, "OldGriefer", Set.of(ForensicAction.CONTAINER_TAKE),
                    0L, now, 50, true
            ));
            assertEquals(6, stillIntact.size(), "Retained 25-day records must remain intact after purge");
        }
    }
}
