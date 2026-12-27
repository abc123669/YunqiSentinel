package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 500,000-event mixed workload benchmark:
 * - 300,000 Create contraption / drill / harvester / piston automation events
 * - 175,000 player building & mining events across 16 SuperChunks
 * -  20,000 container interactions (NEVER coalesced!)
 * -   4,500 TNT prime + explosion chain events (NEVER coalesced!)
 * -     500 admin commands, beacons & sign edits (NEVER coalesced!)
 *
 * Asserts:
 * - Zero dropped events
 * - < 5.0 bytes / logical event on disk
 * - < 50 ms spatial query latency
 */
class ForensicWorkloadBenchmarkTest {

    @Test
    void benchmark500kMixedWorkloadCompressionAndQueryLatency(@TempDir Path tmp) throws Exception {
        long t0 = Instant.parse("2026-12-27T00:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 18_000L), ZoneOffset.UTC));

        String[] buildMaterials = {
                "minecraft:stone", "minecraft:deepslate", "minecraft:cobblestone",
                "minecraft:oak_planks", "minecraft:spruce_log", "minecraft:glass"
        };
        String[] containerItems = {
                "minecraft:diamond", "minecraft:iron_ingot", "minecraft:gold_ingot", "minecraft:emerald"
        };

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            long ingestStart = System.nanoTime();
            int totalOffered = 0;

            // 1. 300,000 Create contraption & piston automation events across 4 factory SuperChunks
            for (int i = 0; i < 300_000; i++) {
                paceIfRingBusy(engine);
                int factory = i & 3;
                int baseX = 1000 + factory * 64;
                int baseZ = 1000 + factory * 64;
                long epoch = t0 + (i / 100); // ~100 events/sec -> 5s bursts of ~500 events each
                String deployerKey = "@create:deployer-" + factory;
                String ownerKey = "uuid-engineer-" + factory;
                String ownerName = "Engineer" + factory;
                String mat = buildMaterials[i % 3];

                assertTrue(engine.recordBlock(
                        epoch, "world",
                        baseX + (i % 32), 64 + ((i / 32) % 4), baseZ + ((i / 128) % 32),
                        deployerKey, "[Create]", ActorKind.CONTRAPTION,
                        "com.simibubi.create.content.kinetics.deployer.DeployerFakePlayer",
                        ownerKey, ownerName,
                        (i % 5 == 0) ? ForensicAction.PISTON_CYCLE : ForensicAction.BLOCK_BREAK,
                        mat, 0, false, null
                ));
                totalOffered++;
            }

            // 2. 175,000 human player building & mining events across 16 SuperChunks (12 players)
            for (int i = 0; i < 175_000; i++) {
                paceIfRingBusy(engine);
                int player = i % 12;
                int scIdx = i % 16;
                int scX = scIdx % 4;
                int scZ = scIdx / 4;
                int bx = scX * 64 + ((i / 16) % 48);
                int by = 64 + ((i / 768) % 12);
                int bz = scZ * 64 + ((i / 256) % 48);
                long epoch = t0 + 3600L + (i / 40); // realistic multi-hour timeline
                ForensicAction action = ((i & 1) == 0) ? ForensicAction.BLOCK_PLACE : ForensicAction.BLOCK_BREAK;
                String mat = buildMaterials[(i / 8) % buildMaterials.length];

                assertTrue(engine.recordBlock(
                        epoch, "world", bx, by, bz,
                        "uuid-player-" + player, "Player" + player, ActorKind.PLAYER,
                        null, null, null, action, mat, 0, false, null
                ));
                totalOffered++;
            }

            // 3. 20,000 container interactions (NEVER coalesced!) across bases
            for (int i = 0; i < 20_000; i++) {
                paceIfRingBusy(engine);
                int player = i % 12;
                int scIdx = i % 16;
                int bx = (scIdx % 4) * 64 + 10 + (i % 8);
                int bz = (scIdx / 4) * 64 + 10 + ((i / 8) % 8);
                long epoch = t0 + 7200L + (i / 10);
                ForensicAction action = switch (i % 3) {
                    case 0 -> ForensicAction.CONTAINER_OPEN;
                    case 1 -> ForensicAction.CONTAINER_TAKE;
                    default -> ForensicAction.CONTAINER_PUT;
                };
                assertTrue(engine.recordContainer(
                        epoch, "world", bx, 65, bz,
                        "uuid-player-" + player, "Player" + player, ActorKind.PLAYER,
                        action, containerItems[i % containerItems.length], (i % 64) + 1, false, null
                ));
                totalOffered++;
            }

            // 4. 4,500 TNT primes + chained explosions (NEVER coalesced!) in SuperChunk (1, 1) around (80, 64, 80)
            for (int g = 0; g < 150; g++) {
                paceIfRingBusy(engine);
                long epoch = t0 + 10_800L + g * 5L;
                int tntA = 50_000 + g * 2;
                int tntB = 50_001 + g * 2;
                assertTrue(engine.recordTntPrime(epoch, "world", 80, 64, 80, tntA, 0,
                        "uuid-bomber", "ClusterBomber", ActorKind.PLAYER, "flint"));
                assertTrue(engine.recordTntPrime(epoch + 1, "world", 82, 64, 80, tntB, tntA,
                        ForensicDictionary.ACTOR_TNT, ForensicDictionary.ACTOR_TNT, ActorKind.SYSTEM, "chain"));
                totalOffered += 2;
                for (int b = 0; b < 28; b++) {
                    assertTrue(engine.recordExplosion(epoch + 2, "world", 78 + (b % 7), 64, 78 + (b / 7),
                            tntB, ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION,
                            "minecraft:oak_planks", false));
                    totalOffered++;
                }
            }

            // 5. 500 admin commands & high-value beacons (NEVER coalesced!)
            for (int i = 0; i < 500; i++) {
                paceIfRingBusy(engine);
                long epoch = t0 + 14_000L + i;
                if (i % 2 == 0) {
                    assertTrue(engine.recordAdminCommand(epoch, "world", 0, 70, 0,
                            "uuid-admin", "ServerAdmin", ActorKind.ADMIN, "/ys inspect Player" + (i % 12)));
                } else {
                    assertTrue(engine.recordBlock(epoch, "world", 80 + (i % 5), 66, 80,
                            "uuid-player-0", "Player0", ActorKind.PLAYER, null, null, null,
                            ForensicAction.BLOCK_BREAK, "minecraft:beacon", 0, true, null));
                }
                totalOffered++;
            }

            assertEquals(500_000, totalOffered);
            engine.flushNow();
            double ingestMs = (System.nanoTime() - ingestStart) / 1_000_000.0;

            ForensicStats stats = engine.stats();
            assertEquals(0L, stats.droppedEvents(), "Benchmark must have zero dropped events");
            assertEquals(500_000L, stats.totalLogicalEvents(), "Exact 500,000 logical events must be preserved");
            assertTrue(stats.segmentCount() >= 1);

            System.out.printf(
                    "500k Benchmark: logical=%d, physical=%d, segments=%d, diskBytes=%d (%.2f KiB), bytes/logical=%.3f, ingest+seal=%.1f ms%n",
                    stats.totalLogicalEvents(),
                    stats.totalEventsLogged(),
                    stats.segmentCount(),
                    stats.totalDiskBytes(),
                    stats.totalDiskBytes() / 1024.0,
                    stats.bytesPerLogicalEvent(),
                    ingestMs
            );

            assertTrue(stats.bytesPerLogicalEvent() < 5.0,
                    "Expected < 5.0 bytes/logical-event on disk, got " + stats.bytesPerLogicalEvent());

            // Warm-up query (JIT & OS page cache)
            ForensicQuery spatialQuery = new ForensicQuery(
                    "world", 80, 64, 80, 24, null,
                    Set.of(ForensicAction.EXPLOSION, ForensicAction.CONTAINER_TAKE, ForensicAction.BLOCK_BREAK),
                    t0, t0 + 20_000L, 200, true
            );
            List<ForensicRecord> warm = engine.query(spatialQuery);
            assertFalse(warm.isEmpty());

            // Measure 20 spatial queries across the 500,000-event dataset
            double maxQueryMs = 0.0;
            double sumQueryMs = 0.0;
            for (int q = 0; q < 20; q++) {
                long qStart = System.nanoTime();
                List<ForensicRecord> res = engine.query(spatialQuery);
                double qMs = (System.nanoTime() - qStart) / 1_000_000.0;
                assertEquals(200, res.size());
                sumQueryMs += qMs;
                if (qMs > maxQueryMs) maxQueryMs = qMs;
            }
            double avgQueryMs = sumQueryMs / 20.0;

            // Measure nearby suspect investigation around the TNT grief site
            long susStart = System.nanoTime();
            List<SuspectSummary> suspects = engine.findNearbySuspects("world", 80, 64, 80, 16, 1, 5);
            double susMs = (System.nanoTime() - susStart) / 1_000_000.0;

            assertFalse(suspects.isEmpty());
            assertEquals("ClusterBomber", suspects.get(0).actorName());

            System.out.printf(
                    "500k Spatial Query Latency: avg=%.3f ms, max=%.3f ms, findNearbySuspects=%.3f ms%n",
                    avgQueryMs, maxQueryMs, susMs
            );

            boolean isCi = System.getenv("CI") != null;
            double avgBudgetMs = isCi ? 100.0 : 50.0;
            double maxBudgetMs = isCi ? 250.0 : 120.0;
            double susBudgetMs = isCi ? 150.0 : 50.0;

            assertTrue(avgQueryMs < avgBudgetMs, "Expected avg spatial query < " + avgBudgetMs + " ms, got " + avgQueryMs + " ms");
            assertTrue(maxQueryMs < maxBudgetMs, "Expected max spatial query < " + maxBudgetMs + " ms, got " + maxQueryMs + " ms");
            assertTrue(susMs < susBudgetMs, "Expected findNearbySuspects < " + susBudgetMs + " ms, got " + susMs + " ms");
        }
    }

    private static void paceIfRingBusy(ForensicEngine engine) {
        while (engine.ringBuffer().size() >= 48_000) {
            LockSupport.parkNanos(100_000L); // 0.1 ms backpressure yield in synthetic tight benchmark loop
        }
    }
}
