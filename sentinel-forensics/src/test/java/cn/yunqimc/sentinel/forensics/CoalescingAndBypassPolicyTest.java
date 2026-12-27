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

import static org.junit.jupiter.api.Assertions.*;

class CoalescingAndBypassPolicyTest {

    @Test
    void bypassPolicyProtectsContainersHighValueBlocksAndAllowsAmbient() {
        ForensicBypassPolicy policy = new ForensicBypassPolicy();

        String[] protectedSubjects = {
                "minecraft:chest",
                "minecraft:trapped_chest",
                "minecraft:ender_chest",
                "minecraft:barrel",
                "minecraft:red_shulker_box",
                "minecraft:hopper",
                "create:item_vault",
                "sophisticatedstorage:oak_crate",
                "minecraft:beacon",
                "minecraft:spawner",
                "minecraft:dragon_egg",
                "minecraft:diamond_block",
                "minecraft:netherite_block",
                "minecraft:ancient_debris",
                "minecraft:oak_wall_sign",
                "minecraft:player_head",
                "minecraft:wither_skeleton_skull"
        };
        for (String s : protectedSubjects) {
            assertTrue(policy.isBypassSubject(s), "Expected bypass for protected subject: " + s);
        }

        String[] ambientSubjects = {
                "minecraft:stone",
                "minecraft:cobblestone",
                "minecraft:oak_planks",
                "minecraft:dirt",
                "minecraft:wheat",
                "minecraft:piston_head"
        };
        for (String s : ambientSubjects) {
            assertFalse(policy.isBypassSubject(s), "Ambient subject must NOT bypass coalescing: " + s);
        }

        // Cross-claim flag forces bypass even on ambient blocks
        assertTrue(policy.shouldBypass(ForensicAction.BLOCK_BREAK, "minecraft:cobblestone", PosPacking.FLAG_CROSS_CLAIM));
    }

    @Test
    void createContraptionCoalescesWhileContainersBeaconsTntAndAdminNeverCoalesce(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_100_000L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 10), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // 1. Register real owner for Create Deployer and emit 200 rapid block breaks inside one SuperChunk
            int ownerId = engine.dictionary().internActor(ActorKind.PLAYER, "uuid-bob", "Bob");
            int deployerId = engine.dictionary().internActor(ActorKind.CONTRAPTION, "create-deployer-1", "[Create]");
            engine.taintTracker().registerAutomationOwner(deployerId, ownerId, t0);

            for (int i = 0; i < 200; i++) {
                engine.recordBlock(
                        t0 + (i / 50), "world", 10 + (i % 20), 64, 10 + (i / 20),
                        "create-deployer-1", "[Create]", ActorKind.PLAYER,
                        "com.simibubi.create.content.kinetics.deployer.DeployerFakePlayer",
                        null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:stone", 0, false, null
                );
            }

            // 2. Protected bypass events right in the same 5s window & SuperChunk -> MUST NEVER coalesce!
            for (int i = 0; i < 5; i++) {
                engine.recordBlock(t0 + 1, "world", 15 + i, 65, 15,
                        "uuid-griefer", "Griefer", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:chest", 0, false, null);
                engine.recordBlock(t0 + 1, "world", 15 + i, 66, 15,
                        "uuid-griefer", "Griefer", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:beacon", 0, false, null);
                engine.recordBlock(t0 + 1, "world", 15 + i, 67, 15,
                        "uuid-griefer", "Griefer", ActorKind.PLAYER, null, null, null,
                        ForensicAction.BLOCK_BREAK, "minecraft:cobblestone", 0, true, null); // cross-claim!
                engine.recordContainer(t0 + 1, "world", 15 + i, 65, 16,
                        "uuid-griefer", "Griefer", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                        "minecraft:diamond", 16, true, "stole diamonds");
                engine.recordTntPrime(t0 + 1, "world", 15 + i, 68, 15, 500 + i, 0,
                        "uuid-griefer", "Griefer", ActorKind.PLAYER, "flint");
                engine.recordAdminCommand(t0 + 1, "world", 15, 65, 15,
                        "uuid-badadmin", "BadAdmin", ActorKind.ADMIN, "/give Griefer minecraft:tnt 64");
            }

            engine.flushNow();

            // Verify Create Deployer 200 events coalesced into a compact Burst Record attributed to Bob!
            List<ForensicRecord> createRecs = engine.query(new ForensicQuery(
                    "world", 20, 64, 15, 32, "[Create]", Set.of(ForensicAction.BLOCK_BREAK),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertTrue(createRecs.size() <= 2, "200 Create events in 4s should coalesce to 1-2 bursts, got " + createRecs.size());
            int totalCreateLogical = createRecs.stream().mapToInt(r -> r.burst() ? r.burstCount() : 1).sum();
            assertEquals(200, totalCreateLogical);
            for (ForensicRecord r : createRecs) {
                assertTrue(r.burst(), "Expected burst record for Create contraption");
                assertEquals(ActorKind.CONTRAPTION, r.actorKind());
                assertEquals("Bob", r.causeName());
                assertEquals("minecraft:stone", r.subject());
                assertNotNull(r.payload());
            }

            // Verify every single Chest, Beacon, Cross-Claim Cobblestone, Container Take, TNT Prime & Admin Command stayed individual!
            List<ForensicRecord> grieferBreaks = engine.query(new ForensicQuery(
                    "world", 17, 66, 15, 10, "Griefer", Set.of(ForensicAction.BLOCK_BREAK),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertEquals(15, grieferBreaks.size(), "5 chests + 5 beacons + 5 cross-claim cobble must remain 15 individual records");
            assertTrue(grieferBreaks.stream().noneMatch(ForensicRecord::burst));

            List<ForensicRecord> containerTakes = engine.query(new ForensicQuery(
                    "world", 17, 65, 16, 10, "Griefer", Set.of(ForensicAction.CONTAINER_TAKE),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertEquals(5, containerTakes.size());
            assertTrue(containerTakes.stream().noneMatch(ForensicRecord::burst));

            List<ForensicRecord> tntPrimes = engine.query(new ForensicQuery(
                    "world", 17, 68, 15, 10, "Griefer", Set.of(ForensicAction.TNT_PRIME),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertEquals(5, tntPrimes.size());
            assertTrue(tntPrimes.stream().noneMatch(ForensicRecord::burst));

            List<ForensicRecord> adminCmds = engine.query(new ForensicQuery(
                    "world", 15, 65, 15, 10, "BadAdmin", Set.of(ForensicAction.ADMIN_COMMAND),
                    t0 - 10, t0 + 20, 100, true
            ));
            assertEquals(5, adminCmds.size());
            assertTrue(adminCmds.stream().noneMatch(ForensicRecord::burst));
        }
    }

    @Test
    void npcSpawnStormPreservesFirstTenIndividuallyAndCoalescesExcess(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_200_000L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 20), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // 60 ArmorStand/Mannequin spawns in 2 seconds inside the SAME chunk (chunk 0, 0)
            for (int i = 0; i < 60; i++) {
                engine.recordNpcSpawn(
                        t0 + (i / 30), "world", 5 + (i % 8), 64, 5 + ((i / 8) % 8),
                        "uuid-spammer", "Spammer", ActorKind.PLAYER, "minecraft:mannequin", "spam-" + i
                );
            }
            engine.flushNow();

            List<ForensicRecord> records = engine.query(new ForensicQuery(
                    "world", 8, 64, 8, 16, "Spammer", Set.of(ForensicAction.NPC_MANNEQUIN_SPAWN),
                    t0 - 5, t0 + 10, 100, true
            ));

            long individualCount = records.stream().filter(r -> !r.burst()).count();
            long burstRecords = records.stream().filter(ForensicRecord::burst).count();
            int totalLogical = records.stream().mapToInt(r -> r.burst() ? r.burstCount() : 1).sum();

            assertEquals(10, individualCount, "First 10 NPC/Mannequin spawns must remain verbatim individual proof");
            assertTrue(burstRecords >= 1 && burstRecords <= 2, "Storm excess (50 spawns) must fold into compact Burst Record(s)");
            assertEquals(60, totalLogical, "Logical spawn count must be exact 60");
        }
    }

    @Test
    void coalescerFlushesOnAabbSpanOver64IdleWindowAndMaxCount65535(@TempDir Path tmp) throws Exception {
        try (CatalogDatabase db = new CatalogDatabase(tmp.resolve("catalog.db"))) {
            ForensicBypassPolicy policy = new ForensicBypassPolicy();
            ForensicDictionary dict = new ForensicDictionary(db, policy);
            BurstCoalescer coalescer = new BurstCoalescer(dict, policy, 5, 16);

            int worldId = dict.internWorld("world");
            int actorId = dict.createContraptionActorId();
            int stoneId = dict.internSubject("minecraft:stone");
            long t0 = 1_760_250_000L;

            java.util.ArrayList<MemRecord> emitted = new java.util.ArrayList<>();

            // 1. AABB span > 64 on Y axis triggers immediate flush
            coalescer.accept(t0, worldId, 10, 0, 10, actorId, 0, ForensicAction.BLOCK_BREAK.id(), stoneId, 0, 0, null, null, emitted::add);
            coalescer.accept(t0, worldId, 11, 20, 10, actorId, 0, ForensicAction.BLOCK_BREAK.id(), stoneId, 0, 0, null, null, emitted::add);
            assertEquals(0, emitted.size(), "Within span <= 64 should stay open");

            coalescer.accept(t0, worldId, 12, 70, 10, actorId, 0, ForensicAction.BLOCK_BREAK.id(), stoneId, 0, 0, null, null, emitted::add);
            assertEquals(1, emitted.size(), "Span Y=70 > 64 must flush previous bucket");
            assertTrue(emitted.get(0).burst);
            assertEquals(2, emitted.get(0).burstCount);

            // 2. 5-second idle flush
            coalescer.flushExpired(t0 + 4, emitted::add);
            assertEquals(1, emitted.size(), "Bucket should stay open before 5s idle");
            coalescer.flushExpired(t0 + 5, emitted::add);
            assertEquals(2, emitted.size(), "Bucket must flush on 5s idle");

            // 3. Max count 65,535 triggers split flush
            emitted.clear();
            for (int i = 0; i < 65_540; i++) {
                coalescer.accept(t0 + 100, worldId, 5, 64, 5, actorId, 0,
                        ForensicAction.BLOCK_BREAK.id(), stoneId, 0, 0, null, null, emitted::add);
            }
            coalescer.flushAll(emitted::add);
            assertEquals(2, emitted.size(), "65,540 events must split into [65535, 5]");
            assertEquals(65_535, emitted.get(0).burstCount);
            assertEquals(5, emitted.get(1).burstCount);
        }
    }
}
