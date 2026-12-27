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
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Independent pre-release audit verifying:
 * 1. Zero evidence loss across all high-value/grief event categories through .yqseg Zstd-3 seal -> reload -> query.
 * 2. Realistic player house grief (20 mixed blocks in 4s) stays 100% lossless while extreme/automation bursts
 *    retain exact actor, resolved owner causeName, AABB, burstCount, top-3 material mix, and timestamp.
 * 3. 15-day & 30-day findNearbySuspects + query() accurately catch overlapping bursts even when the burst's
 *    center/anchor is outside radius AND in a different SuperChunk, with zero false positives.
 * 4. Paper two-step TNT chain (TNTPrimeEvent -> EntitySpawnEvent) reaches full depth 16 without double-counting.
 */
class ForensicFidelityAndEdgeCaseAuditTest {

    @Test
    void zeroEvidenceLossAcrossAllHighValueAndGriefEventsAfterSealAndReload(@TempDir Path tmp) throws Exception {
        long t0 = Instant.parse("2026-12-20T12:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 120), ZoneOffset.UTC));

        String[] highValueBlocks = {
                "minecraft:chest",
                "minecraft:barrel",
                "minecraft:red_shulker_box",
                "minecraft:hopper",
                "minecraft:trapped_chest",
                "minecraft:ender_chest",
                "create:item_vault",
                "minecraft:blast_furnace",
                "minecraft:crafter",
                "minecraft:beacon",
                "minecraft:spawner",
                "minecraft:dragon_egg",
                "minecraft:diamond_block",
                "minecraft:diamond_ore",
                "minecraft:deepslate_diamond_ore",
                "minecraft:netherite_block",
                "minecraft:ancient_debris",
                "minecraft:tnt",
                "minecraft:player_head",
                "minecraft:oak_wall_sign"
        };
        String signText = "警告：请勿偷盗 | Owner: 云栖小站 | Line3 & Line4";

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // 1. All 20 high-value / container blocks broken rapidly in 2 seconds inside SAME SuperChunk -> MUST ALL survive individually!
            for (int i = 0; i < highValueBlocks.length; i++) {
                assertTrue(engine.recordBlock(
                        t0 + (i / 10), "world", 10 + i, 64 + (i % 3), 20,
                        "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, highValueBlocks[i], i, false, "hv-" + i
                ));
            }

            // 2. Container take with exact item count & container payload
            assertTrue(engine.recordContainer(
                    t0 + 5, "world", 10, 64, 20,
                    "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER,
                    ForensicAction.CONTAINER_TAKE, "minecraft:netherite_ingot", 32, false, "minecraft:chest"
            ));

            // 3. Sign edit with full multi-line Unicode/CJK text
            assertTrue(engine.recordEvent(
                    t0 + 6, "world", 15, 65, 22,
                    "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER, null, null,
                    ForensicAction.SIGN_EDIT, "minecraft:oak_sign", 0, false, signText
            ));

            // 4. TNT prime + chained explosion attributed back to GrieferOne
            assertTrue(engine.recordTntPrime(
                    t0 + 7, "world", 16, 64, 25, 8100, 0,
                    "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER, "PLAYER"
            ));
            assertTrue(engine.recordExplosion(
                    t0 + 11, "world", 17, 64, 25, 8100,
                    ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION,
                    "minecraft:chest", true
            ));

            // 5. NPC / ArmorStand / Paper 1.21.9+ Mannequin spawns + Dispenser-attributed ArmorStand
            assertTrue(engine.recordNpcSpawn(
                    t0 + 12, "world", 18, 64, 25,
                    "mojang:admin-1", "RogueOp", ActorKind.ADMIN, "minecraft:mannequin", "COMMAND"
            ));
            // Dispenser placed by Bob at (19, 64, 25) spawns ArmorStand at (20, 64, 25) (adjacent block!)
            assertTrue(engine.recordBlock(
                    t0 + 10, "world", 19, 64, 25,
                    "mojang:bob-1", "Bob", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_PLACE, "minecraft:dispenser", 0, false, null
            ));
            assertTrue(engine.recordNpcSpawn(
                    t0 + 13, "world", 20, 64, 25,
                    "system:spawn", "#spawn", ActorKind.SYSTEM, "minecraft:armor_stand", "DISPENSE"
            ));

            // 6. Admin command & Permission change
            assertTrue(engine.recordAdminCommand(
                    t0 + 14, "world", 21, 64, 25,
                    "mojang:admin-1", "RogueOp", ActorKind.ADMIN, "give RogueOp minecraft:tnt 64"
            ));
            assertTrue(engine.recordPermissionChange(
                    t0 + 15, "world", 21, 64, 25,
                    "mojang:admin-1", "RogueOp", ActorKind.ADMIN, "lp user GrieferOne permission set * true"
            ));

            // 7. Fire & Lava placement
            assertTrue(engine.recordBlock(
                    t0 + 16, "world", 22, 64, 25,
                    "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER, null, null, null,
                    ForensicAction.FIRE_LAVA_PLACE, "minecraft:lava_bucket", 0, false, null
            ));

            // 8. 40 cross-claim ambient cobblestone breaks in 2s -> crossClaim flag MUST prevent coalescing ALL 40!
            for (int i = 0; i < 40; i++) {
                assertTrue(engine.recordBlock(
                        t0 + 20 + (i / 20), "world", 10 + (i % 10), 60 + (i / 10), 30,
                        "mojang:griefer-1", "GrieferOne", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:cobblestone", 0, true, null
                ));
            }

            engine.flushNow();
            assertEquals(1, engine.stats().segmentCount());
            assertEquals(0L, engine.stats().droppedEvents());
        }

        // Cold restart: reopen ForensicEngine strictly from sealed .yqseg + catalog.db!
        try (ForensicEngine reloaded = new ForensicEngine(tmp, cfg)) {
            assertEquals(1, reloaded.stats().segmentCount());
            assertEquals(0L, reloaded.stats().activeMemTableEvents(), "All records must come from sealed .yqseg on disk");

            List<ForensicRecord> all = reloaded.query(new ForensicQuery(
                    "world", 20, 64, 25, 32, null, null, t0 - 5, t0 + 120, 500, true
            ));

            // Every single record in this test must be lossless individual (burst == false)
            assertTrue(all.stream().noneMatch(ForensicRecord::burst),
                    "Zero high-value, container, sign, TNT, NPC, admin, fire/lava, or cross-claim events may coalesce");

            // 1. Verify all 20 high-value/container blocks survived with exact coords, epoch, auxData, payload
            Map<String, ForensicRecord> hvBySubject = all.stream()
                    .filter(r -> r.action() == ForensicAction.BLOCK_BREAK && !r.subject().equals("minecraft:cobblestone"))
                    .collect(Collectors.toMap(ForensicRecord::subject, r -> r));
            assertEquals(highValueBlocks.length, hvBySubject.size());
            for (int i = 0; i < highValueBlocks.length; i++) {
                ForensicRecord r = hvBySubject.get(highValueBlocks[i]);
                assertNotNull(r, "Missing high-value block after Zstd-3 reload: " + highValueBlocks[i]);
                assertEquals(t0 + (i / 10), r.epochSec());
                assertEquals(10 + i, r.x());
                assertEquals(64 + (i % 3), r.y());
                assertEquals(20, r.z());
                assertEquals("mojang:griefer-1", r.actorId());
                assertEquals("GrieferOne", r.actorName());
                assertEquals(i, r.auxData());
                assertEquals("hv-" + i, r.payload());
            }

            // 2. Container take
            ForensicRecord take = all.stream().filter(r -> r.action() == ForensicAction.CONTAINER_TAKE).findFirst().orElseThrow();
            assertEquals(t0 + 5, take.epochSec());
            assertEquals(10, take.x());
            assertEquals(64, take.y());
            assertEquals(20, take.z());
            assertEquals("minecraft:netherite_ingot", take.subject());
            assertEquals(32, take.auxData());
            assertEquals("minecraft:chest", take.payload());

            // 3. Sign full UTF-8 text
            ForensicRecord sign = all.stream().filter(r -> r.action() == ForensicAction.SIGN_EDIT).findFirst().orElseThrow();
            assertEquals(signText, sign.payload());
            assertEquals(15, sign.x());
            assertEquals(65, sign.y());
            assertEquals(22, sign.z());

            // 4. TNT prime & explosion causal attribution
            ForensicRecord prime = all.stream().filter(r -> r.action() == ForensicAction.TNT_PRIME).findFirst().orElseThrow();
            assertEquals("GrieferOne", prime.actorName());
            assertEquals("PLAYER", prime.payload());

            ForensicRecord expl = all.stream().filter(r -> r.action() == ForensicAction.EXPLOSION).findFirst().orElseThrow();
            assertEquals(17, expl.x());
            assertEquals("minecraft:chest", expl.subject());
            assertEquals("GrieferOne", expl.causeName());
            assertEquals("mojang:griefer-1", expl.causeId());

            // 5. Native Mannequin + Dispenser-attributed ArmorStand
            List<ForensicRecord> npcs = all.stream().filter(r -> r.action() == ForensicAction.NPC_MANNEQUIN_SPAWN).toList();
            assertEquals(2, npcs.size());
            ForensicRecord mannequin = npcs.stream().filter(r -> r.subject().equals("minecraft:mannequin")).findFirst().orElseThrow();
            assertEquals("RogueOp", mannequin.actorName());
            assertEquals(ActorKind.ADMIN, mannequin.actorKind());
            assertEquals("COMMAND", mannequin.payload());

            ForensicRecord dispArmorStand = npcs.stream().filter(r -> r.subject().equals("minecraft:armor_stand")).findFirst().orElseThrow();
            assertEquals("Bob", dispArmorStand.causeName(), "Dispenser-spawned ArmorStand must attribute back to Bob via CausalTaintTracker!");
            assertEquals("Bob via #spawn", dispArmorStand.effectiveActorName());

            // 6. Admin command & Permission change
            ForensicRecord cmd = all.stream().filter(r -> r.action() == ForensicAction.ADMIN_COMMAND).findFirst().orElseThrow();
            assertEquals("give RogueOp minecraft:tnt 64", cmd.payload());
            ForensicRecord perm = all.stream().filter(r -> r.action() == ForensicAction.PERMISSION_CHANGE).findFirst().orElseThrow();
            assertEquals("lp user GrieferOne permission set * true", perm.payload());

            // 7. Fire/Lava placement
            ForensicRecord lava = all.stream().filter(r -> r.action() == ForensicAction.FIRE_LAVA_PLACE).findFirst().orElseThrow();
            assertEquals("minecraft:lava_bucket", lava.subject());
            assertEquals(22, lava.x());

            // 8. All 40 cross-claim cobblestone breaks stayed individual!
            long crossClaimCobble = all.stream()
                    .filter(r -> r.action() == ForensicAction.BLOCK_BREAK && r.subject().equals("minecraft:cobblestone"))
                    .count();
            assertEquals(40, crossClaimCobble);
        }
    }

    @Test
    void normalPlayer20BlockHouseGriefStaysLosslessWhileExtremeBurstAndDeployerRetainFullFidelity(@TempDir Path tmp) throws Exception {
        long t0 = Instant.parse("2026-12-12T10:00:00Z").getEpochSecond();
        long now = t0 + 15L * 86_400L - 3600L; // 15 days later!
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC));

        String[] houseMaterials = {
                "minecraft:oak_planks", "minecraft:oak_planks", "minecraft:oak_planks", "minecraft:oak_planks",
                "minecraft:oak_planks", "minecraft:oak_planks", "minecraft:oak_planks", "minecraft:oak_planks",
                "minecraft:stone_bricks", "minecraft:stone_bricks", "minecraft:stone_bricks",
                "minecraft:stone_bricks", "minecraft:stone_bricks", "minecraft:stone_bricks",
                "minecraft:glass", "minecraft:glass", "minecraft:glass", "minecraft:glass",
                "minecraft:spruce_stairs", "minecraft:spruce_stairs"
        };

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // 1. Realistic player house grief: 20 mixed blocks broken in 4 seconds (no cross-claim flag!)
            for (int i = 0; i < 20; i++) {
                engine.recordBlock(
                        t0 + (i / 5), "world", 100 + (i % 5), 64 + (i / 10), 100 + ((i / 5) % 4),
                        "mojang:house-griefer", "HouseGriefer", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, houseMaterials[i], 0, false, null
                );
            }

            // 2. Extreme instamine burst by FastMiner: 45 mixed blocks in 3 seconds (>= 32 threshold -> coalesces)
            for (int i = 0; i < 45; i++) {
                String mat = i < 20 ? "minecraft:stone" : (i < 35 ? "minecraft:deepslate" : (i < 42 ? "minecraft:oak_planks" : "minecraft:dirt"));
                engine.recordBlock(
                        t0 + 60 + (i / 15), "world", 200 + (i % 9), 60 + (i / 15), 200 + ((i / 9) % 5),
                        "mojang:fast-miner", "FastMiner", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, mat, 0, false, null
                );
            }

            // 3. Create Deployer placed by Carol at (300, 64, 300) breaks 50 blocks 1-2 blocks IN FRONT at (301..302, 64, 300)!
            engine.recordBlock(
                    t0 + 120, "world", 300, 64, 300,
                    "mojang:carol", "Carol", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_PLACE, "create:deployer", 0, false, null
            );
            for (int i = 0; i < 50; i++) {
                engine.recordBlock(
                        t0 + 122 + (i / 25), "world", 301 + (i % 2), 64, 300,
                        "9e2fcdc7-39b3-4c09-a696-173a4c52676c", "Deployer", ActorKind.PLAYER,
                        "com.simibubi.create.content.kinetics.deployer.DeployerFakePlayer",
                        null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:oak_log", 0, false, null
                );
            }

            engine.flushNow();
        }

        // Reopen 15 days later and investigate!
        try (ForensicEngine reloaded = new ForensicEngine(tmp, cfg)) {
            // 1. All 20 house grief blocks MUST be 100% lossless individual records!
            List<ForensicRecord> houseRecs = reloaded.query(new ForensicQuery(
                    "world", 102, 64, 102, 10, "HouseGriefer", Set.of(ForensicAction.BLOCK_BREAK),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertEquals(20, houseRecs.size(), "20-block house grief in 4s must stay 20 exact lossless records");
            assertTrue(houseRecs.stream().noneMatch(ForensicRecord::burst));
            assertEquals(2, houseRecs.stream().filter(r -> r.subject().equals("minecraft:spruce_stairs")).count());
            assertEquals(4, houseRecs.stream().filter(r -> r.subject().equals("minecraft:glass")).count());

            List<SuspectSummary> houseSuspects = reloaded.findNearbySuspects("world", 102, 64, 102, 16, 15, 5);
            assertEquals(1, houseSuspects.size());
            assertEquals("HouseGriefer", houseSuspects.get(0).actorName());
            assertEquals(20, houseSuspects.get(0).totalEvents());

            // 2. Extreme 45-block instamine coalesced into 1 burst preserving AABB, exact count, top subject, AND top-3 mix!
            List<ForensicRecord> mineRecs = reloaded.query(new ForensicQuery(
                    "world", 204, 61, 202, 12, "FastMiner", Set.of(ForensicAction.BLOCK_BREAK),
                    t0 + 50, t0 + 80, 100, true
            ));
            assertEquals(1, mineRecs.size());
            ForensicRecord mineBurst = mineRecs.get(0);
            assertTrue(mineBurst.burst());
            assertEquals(45, mineBurst.burstCount());
            assertEquals("minecraft:stone", mineBurst.subject());
            assertEquals(200, mineBurst.minX());
            assertEquals(208, mineBurst.maxX());
            assertEquals(60, mineBurst.minY());
            assertEquals(62, mineBurst.maxY());
            assertEquals(200, mineBurst.minZ());
            assertEquals(204, mineBurst.maxZ());
            assertNotNull(mineBurst.payload());
            assertTrue(mineBurst.payload().contains("mix=minecraft:stone:20,minecraft:deepslate:15,minecraft:oak_planks:7"),
                    "Burst summary must retain top-3 material mix, got: " + mineBurst.payload());

            // 3. Create Deployer operating 1-2 blocks in front of Carol's placed Deployer MUST attribute to Carol!
            List<ForensicRecord> deployerRecs = reloaded.query(new ForensicQuery(
                    "world", 301, 64, 300, 8, "Carol", Set.of(ForensicAction.BLOCK_BREAK),
                    t0 + 115, t0 + 140, 50, true
            ));
            assertEquals(1, deployerRecs.size());
            ForensicRecord depBurst = deployerRecs.get(0);
            assertTrue(depBurst.burst());
            assertEquals(50, depBurst.burstCount());
            assertEquals(ActorKind.CONTRAPTION, depBurst.actorKind());
            assertEquals("Carol", depBurst.causeName());
            assertEquals("Carol via Deployer", depBurst.effectiveActorName());
            assertEquals(301, depBurst.minX());
            assertEquals(302, depBurst.maxX());

            List<SuspectSummary> deployerSuspects = reloaded.findNearbySuspects("world", 302, 64, 300, 8, 15, 5);
            assertEquals(1, deployerSuspects.size());
            assertEquals("Carol", deployerSuspects.get(0).actorName());
            assertEquals("Carol", deployerSuspects.get(0).causeName());
            assertEquals(51, deployerSuspects.get(0).totalEvents(), "1 Deployer placement + 50 Deployer breaks = 51");
        }
    }

    @Test
    void findNearbySuspects15DayAnd30DayCatchesOverlappingBurstsWithCenterOutsideRadiusAndOtherSuperChunk(@TempDir Path tmp) throws Exception {
        long now = Instant.parse("2026-12-27T12:00:00Z").getEpochSecond();
        ForensicConfig cfg = ForensicConfig.defaults()
                .withClock(Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC));

        // Victim house at (40, 64, 40), radius=12 -> query box is X:[28..52], Y:[52..76], Z:[28..52]
        // Strictly inside SuperChunk (0, 0)! (28 >> 6 == 0, 52 >> 6 == 0)
        long epoch10d = now - 10L * 86_400L;
        long epoch22d = now - 22L * 86_400L;

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // A. 10d ago: Wide WorldEdit bulk edit [50..115, 60..70, 50..115] -> center (82, 65, 82) in SuperChunk (1, 1)!
            //    Center is 42 blocks away from (40, 64, 40) AND in another SuperChunk, yet AABB overlaps [50..52]!
            engine.recordBulkEdit(
                    epoch10d, "world", 50, 60, 50, 115, 70, 115,
                    "mojang:we-admin", "WeAdmin", ActorKind.ADMIN,
                    "minecraft:air", 48_000, "fill 50 60 50 115 70 115 minecraft:air"
            );

            // B. 10d ago: Same-SuperChunk burst [48..62, 62..68, 48..62] -> center (55, 65, 55) is OUTSIDE radius 12!
            //    Corner (48..52) overlaps query box!
            engine.recordContraptionBurst(
                    epoch10d + 10, "world", 48, 62, 48, 62, 68, 62,
                    "@create:bore-1", "TunnelBore", "mojang:bore-owner", "BoreOwner",
                    "minecraft:stone", 250, "tunnel-bore"
            );

            // C. 22d ago (visible in 30d, NOT 15d): Wide Create contraption burst [51..130, 58..66, 51..130] -> center (90, 62, 90) in SC (1, 1)!
            engine.recordContraptionBurst(
                    epoch22d, "world", 51, 58, 51, 130, 66, 130,
                    "@create:harvester-old", "OldHarvester", "mojang:old-eng", "OldEngineer",
                    "minecraft:oak_planks", 900, "old-contraption"
            );

            // D. 10d ago: Individual chest break inside house at (41, 64, 41)
            engine.recordBlock(
                    epoch10d + 20, "world", 41, 64, 41,
                    "mojang:chest-thief", "ChestThief", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_BREAK, "minecraft:chest", 0, false, null
            );

            // E. 10d ago: Non-overlapping wide burst [55..130, 60..70, 55..130] -> MUST NOT match query [28..52]!
            engine.recordBulkEdit(
                    epoch10d + 30, "world", 55, 60, 55, 130, 70, 130,
                    "mojang:innocent-far", "InnocentFar", ActorKind.ADMIN,
                    "minecraft:glass", 5000, "fill 55 60 55 130 70 130 minecraft:glass"
            );

            engine.flushNow();
            assertEquals(2, engine.stats().segmentCount(), "Two distinct UTC days -> 2 .yqseg segments");
        }

        // Cold restart from sealed .yqseg on disk!
        try (ForensicEngine reloaded = new ForensicEngine(tmp, cfg)) {
            // 15-day query at (40, 64, 40) radius 12 -> MUST find WeAdmin, BoreOwner, ChestThief; MUST NOT find OldEngineer or InnocentFar!
            List<SuspectSummary> suspects15d = reloaded.findNearbySuspects("world", 40, 64, 40, 12, 15, 10);
            Set<String> names15d = suspects15d.stream().map(SuspectSummary::actorName).collect(Collectors.toSet());
            assertEquals(Set.of("WeAdmin", "BoreOwner", "ChestThief"), names15d,
                    "15-day scan must catch cross-SuperChunk wide burst, off-center local burst, and individual chest break");

            // 30-day query at (40, 64, 40) radius 12 -> MUST ALSO catch OldEngineer from 22 days ago, still NOT InnocentFar!
            List<SuspectSummary> suspects30d = reloaded.findNearbySuspects("world", 40, 64, 40, 12, 30, 10);
            Set<String> names30d = suspects30d.stream().map(SuspectSummary::actorName).collect(Collectors.toSet());
            assertEquals(Set.of("WeAdmin", "BoreOwner", "ChestThief", "OldEngineer"), names30d,
                    "30-day scan must catch all 4 overlapping suspects and exclude non-overlapping InnocentFar");

            // Direct spatial query() must also return WeAdmin's wide burst even with actorFilter="WeAdmin"
            List<ForensicRecord> weQuery = reloaded.query(new ForensicQuery(
                    "world", 40, 64, 40, 12, "WeAdmin", Set.of(ForensicAction.BULK_EDIT),
                    now - 15L * 86_400L, now, 20, true
            ));
            assertEquals(1, weQuery.size());
            assertEquals(48_000, weQuery.get(0).burstCount());
            assertEquals(50, weQuery.get(0).minX());
            assertEquals(115, weQuery.get(0).maxX());
        }
    }

    @Test
    void paperTwoStepTntChainReachesFullDepth16AndStopsAt17() {
        CausalTaintTracker tracker = new CausalTaintTracker(16_384, 60);
        long t0 = 1_760_500_000L;
        int aliceId = 101;
        int worldId = 0;

        // Player primes TNT block 0 -> block tainted at depth 0, then EntitySpawnEvent attaches entity 2000 at depth 0
        tracker.taintBlock(worldId, 0, 64, 0, aliceId, t0);
        assertEquals(aliceId, tracker.attachBlockTaintToSpawnedEntity(worldId, 0, 64, 0, 2000, 0, t0));
        assertEquals(0, tracker.resolveEntityDepth(2000, t0));

        // Simulate 16 Paper TNT chain hops: TNTPrimeEvent(propagateEntityToBlock) -> EntitySpawnEvent(attachBlockTaintToSpawnedEntity)
        for (int hop = 1; hop <= CausalTaintTracker.MAX_CHAIN_DEPTH; hop++) {
            int srcEntity = 2000 + hop - 1;
            int nextEntity = 2000 + hop;
            assertEquals(aliceId, tracker.propagateEntityToBlock(srcEntity, worldId, hop * 3, 64, 0, t0 + hop),
                    "Hop " + hop + " block taint must propagate");
            assertEquals(aliceId, tracker.attachBlockTaintToSpawnedEntity(worldId, hop * 3, 64, 0, nextEntity, 0, t0 + hop),
                    "Hop " + hop + " spawned TNTPrimed must inherit block taint without double-depth increment");
            assertEquals(hop, tracker.resolveEntityDepth(nextEntity, t0 + hop));
        }

        // Hop 17 must stop cleanly at MAX_CHAIN_DEPTH = 16
        assertEquals(0, tracker.propagateEntityToBlock(2016, worldId, 51, 64, 0, t0 + 17));
        assertEquals(0, tracker.attachBlockTaintToSpawnedEntity(worldId, 51, 64, 0, 2017, 0, t0 + 17));
    }
}
