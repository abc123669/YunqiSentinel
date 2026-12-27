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
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class CausalTaintTrackerTest {

    @Test
    void tntChainIgnitionAttributesExplosionBackToRootPlayer(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_300_000L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 10), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // Player Alice primes TNT A (entity 1001) at (100, 64, 100)
            engine.recordTntPrime(t0, "world", 100, 64, 100, 1001, 0,
                    "uuid-alice", "Alice", ActorKind.PLAYER, "flint_and_steel");

            // TNT A (1001) chain-ignites TNT B (entity 1002) at (103, 64, 100)
            engine.recordTntPrime(t0 + 2, "world", 103, 64, 100, 1002, 1001,
                    ForensicDictionary.ACTOR_TNT, ForensicDictionary.ACTOR_TNT, ActorKind.SYSTEM, "explosion_chain");

            // TNT B (1002) explodes and destroys oak_planks & chest at (105, 64, 100)
            engine.recordExplosion(t0 + 5, "world", 105, 64, 100, 1002,
                    ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION, "minecraft:oak_planks", false);
            engine.recordExplosion(t0 + 5, "world", 106, 64, 100, 1002,
                    ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION, "minecraft:chest", true);

            engine.flushNow();

            // Query by actorFilter="Alice" MUST match the chained explosions caused by Alice!
            List<ForensicRecord> explosions = engine.query(new ForensicQuery(
                    "world", 105, 64, 100, 10, "Alice", Set.of(ForensicAction.EXPLOSION),
                    t0 - 5, t0 + 10, 50, true
            ));
            assertEquals(2, explosions.size());
            for (ForensicRecord r : explosions) {
                assertEquals("Alice", r.causeName());
                assertEquals("uuid-alice", r.causeId());
                assertEquals("Alice via #explosion", r.effectiveActorName());
            }

            // Nearby suspects must surface Alice as the root player suspect!
            List<SuspectSummary> suspects = engine.findNearbySuspects("world", 105, 64, 100, 16, 1, 5);
            assertEquals(1, suspects.size());
            assertEquals("Alice", suspects.get(0).actorName());
            assertEquals(ActorKind.PLAYER, suspects.get(0).actorKind());
            assertEquals("Alice", suspects.get(0).causeName());
            assertEquals(2, suspects.get(0).actionBreakdown().get(ForensicAction.EXPLOSION));
        }
    }

    @Test
    void tntChainPropagatesUpToDepth16AndStopsAt17() {
        CausalTaintTracker tracker = new CausalTaintTracker(16_384, 60);
        long t0 = 1_760_300_000L;
        int aliceId = 42;

        // Depth 0: player ignites entity 1000
        tracker.taintEntity(1000, aliceId, 0, t0);

        // Hops 1..16 MUST succeed
        for (int hop = 1; hop <= CausalTaintTracker.MAX_CHAIN_DEPTH; hop++) {
            int resolved = tracker.propagateEntityToEntity(1000 + hop - 1, 1000 + hop, t0 + hop);
            assertEquals(aliceId, resolved, "Expected propagation to succeed at depth " + hop);
            assertEquals(hop, tracker.resolveEntityDepth(1000 + hop, t0 + hop));
        }

        // Hop 17 MUST stop propagating
        int hop17 = tracker.propagateEntityToEntity(1016, 1017, t0 + 17);
        assertEquals(0, hop17, "Chain depth > 16 must stop propagating");
        assertEquals(0, tracker.resolveEntityCause(1017, t0 + 17));
    }

    @Test
    void ttlExpiresAfter60SecondsAndLruBoundsAt16384() {
        CausalTaintTracker tracker = new CausalTaintTracker(16_384, 60);
        long t0 = 1_760_400_000L;

        tracker.taintBlock(0, 10, 64, 10, 99, t0);
        assertEquals(99, tracker.resolveBlockCause(0, 10, 64, 10, t0 + 60));
        assertEquals(0, tracker.resolveBlockCause(0, 10, 64, 10, t0 + 61));

        for (int i = 0; i < 20_000; i++) {
            tracker.taintBlock(0, i, 64, 0, 7, t0);
        }
        assertTrue(tracker.blockTaintSize() <= 16_384, "LRU cache must stay bounded at 16,384 entries");
    }

    @Test
    void recognizesCreateModFakePlayersContraptionsAndNormalPlayers() {
        assertEquals(Optional.of(ActorKind.CONTRAPTION),
                CausalTaintTracker.isFakeOrAutomationActor("[Create]", "9e2fcdc7-39b3-4c09-a696-173a4c52676c", null));
        assertEquals(Optional.of(ActorKind.CONTRAPTION),
                CausalTaintTracker.isFakeOrAutomationActor("Deployer", "some-uuid",
                        "com.simibubi.create.content.kinetics.deployer.DeployerFakePlayer"));
        assertEquals(Optional.of(ActorKind.CONTRAPTION),
                CausalTaintTracker.isFakeOrAutomationActor("TunnelBore", "id-1", "ContraptionEntity"));

        assertEquals(Optional.of(ActorKind.FAKE_PLAYER),
                CausalTaintTracker.isFakeOrAutomationActor("[ComputerCraft]", "uuid-cc", "dan200.computercraft.TurtlePlayer"));
        assertEquals(Optional.of(ActorKind.FAKE_PLAYER),
                CausalTaintTracker.isFakeOrAutomationActor("[Mekanism]", "41c82c87-7afb-4024-ba57-13d2c99cae77", null));
        assertEquals(Optional.of(ActorKind.FAKE_PLAYER),
                CausalTaintTracker.isFakeOrAutomationActor("Bot1", "id-2", "net.neoforged.neoforge.common.util.FakePlayer"));

        assertEquals(Optional.empty(),
                CausalTaintTracker.isFakeOrAutomationActor("Steve", "069a79f4-44e9-4726-a5be-fca90e38aaf5",
                        "org.bukkit.craftbukkit.entity.CraftPlayer"));
    }

    @Test
    void placedTntBlockAndCreateDeployerAnchorPropagateOwnerAttribution(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_350_000L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 20), ZoneOffset.UTC));

        try (ForensicEngine engine = new ForensicEngine(tmp, cfg)) {
            // Bob places TNT block at (20, 64, 20); 10s later redstone primes it without Bob nearby!
            engine.recordBlock(t0, "world", 20, 64, 20,
                    "uuid-bob", "Bob", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_PLACE, "minecraft:tnt", 0, false, null);
            engine.recordTntPrime(t0 + 10, "world", 20, 64, 20, 7777, 0,
                    ForensicDictionary.ACTOR_TNT, ForensicDictionary.ACTOR_TNT, ActorKind.SYSTEM, "redstone");
            engine.recordExplosion(t0 + 14, "world", 21, 64, 20, 7777,
                    ForensicDictionary.ACTOR_EXPLOSION, ForensicDictionary.ACTOR_EXPLOSION, "minecraft:glass", false);

            // Carol places Create Deployer at (40, 64, 40); Deployer breaks blocks at that anchor!
            engine.recordBlock(t0, "world", 40, 64, 40,
                    "uuid-carol", "Carol", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_PLACE, "create:deployer", 0, false, null);
            engine.recordBlock(t0 + 5, "world", 40, 64, 40,
                    ForensicDictionary.ACTOR_CREATE_DEPLOYER, "[Create]", ActorKind.CONTRAPTION,
                    "com.simibubi.create.content.kinetics.deployer.DeployerFakePlayer",
                    null, null,
                    ForensicAction.BLOCK_BREAK, "minecraft:chest", 0, false, null);

            engine.flushNow();

            List<ForensicRecord> bobExplosions = engine.query(new ForensicQuery(
                    "world", 21, 64, 20, 4, "Bob", Set.of(ForensicAction.EXPLOSION),
                    t0, t0 + 30, 20, true
            ));
            assertEquals(1, bobExplosions.size());
            assertEquals("Bob", bobExplosions.get(0).causeName());

            List<ForensicRecord> carolDeployer = engine.query(new ForensicQuery(
                    "world", 40, 64, 40, 4, "Carol", Set.of(ForensicAction.BLOCK_BREAK),
                    t0, t0 + 30, 20, true
            ));
            assertEquals(1, carolDeployer.size());
            assertEquals(ActorKind.CONTRAPTION, carolDeployer.get(0).actorKind());
            assertEquals("Carol", carolDeployer.get(0).causeName());
        }
    }
}
