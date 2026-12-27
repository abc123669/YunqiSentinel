package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ForensicAction;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class PosPackingAndRingBufferTest {

    @Test
    void packedPosRoundTripsExtremeCoordinates() {
        int[][] cases = {
                {0, 0, 0},
                {30_000_000, 320, -30_000_000},
                {-30_000_000, -64, 30_000_000},
                {-1, -1, -1},
                {-65, -2048, -129},
                {33_554_431, 2047, -33_554_432},
                {12345, 72, -98765}
        };

        for (int[] c : cases) {
            long packed = PosPacking.packPos(c[0], c[1], c[2]);
            assertEquals(c[0], PosPacking.unpackX(packed), "X mismatch for " + c[0]);
            assertEquals(c[1], PosPacking.unpackY(packed), "Y mismatch for " + c[1]);
            assertEquals(c[2], PosPacking.unpackZ(packed), "Z mismatch for " + c[2]);

            int scX = PosPacking.superChunkX(c[0]);
            int scZ = PosPacking.superChunkZ(c[2]);
            int local = PosPacking.packLocalPos(c[0], c[1], c[2]);
            assertEquals(c[0], PosPacking.unpackLocalX(scX, local));
            assertEquals(c[1], PosPacking.unpackLocalY(local));
            assertEquals(c[2], PosPacking.unpackLocalZ(scZ, local));
        }
    }

    @Test
    void worldActionFlagsPackAndUnpackAllRanges() {
        for (int world = 0; world < 64; world += 7) {
            for (ForensicAction action : ForensicAction.values()) {
                for (int flags = 0; flags < 16; flags += 3) {
                    short waf = PosPacking.packWorldActionFlags(world, action.id(), flags);
                    assertEquals(world, PosPacking.unpackWorldId(waf));
                    assertEquals(action.id(), PosPacking.unpackActionId(waf));
                    assertEquals(flags, PosPacking.unpackFlags(waf));
                }
            }
        }
    }

    @Test
    void ringBufferDropsLowPriorityAmbientWhenSaturatedAndPreservesBypassHeadroom() {
        ForensicRingBuffer ring = new ForensicRingBuffer(1024);
        short ambientWaf = PosPacking.packWorldActionFlags(0, ForensicAction.BLOCK_BREAK.id(), PosPacking.FLAG_NONE);
        short bypassWaf = PosPacking.packWorldActionFlags(0, ForensicAction.CONTAINER_TAKE.id(), PosPacking.FLAG_BYPASS_COALESCE);

        int ambientAccepted = 0;
        for (int i = 0; i < ForensicRingBuffer.CAPACITY; i++) {
            if (ring.tryOffer(1_700_000_000, PosPacking.packPos(i, 64, 0), 1, 0, 1, i, ambientWaf, (short) 0)) {
                ambientAccepted++;
            }
        }

        assertEquals(ForensicRingBuffer.CAPACITY - 1024, ambientAccepted);
        assertEquals(1024L, ring.droppedEvents());

        // Bypass events MUST still be accepted into the 1024-slot reserved tail!
        int bypassAccepted = 0;
        for (int i = 0; i < 1024; i++) {
            assertTrue(ring.tryOffer(1_700_000_001, PosPacking.packPos(i, 64, 1), 2, 0, 5, i, bypassWaf, (short) 0));
            bypassAccepted++;
        }
        assertEquals(1024, bypassAccepted);

        // Once completely full (65,536 slots), even bypass returns false immediately without blocking
        assertFalse(ring.tryOffer(1_700_000_002, PosPacking.packPos(0, 64, 0), 2, 0, 5, 0, bypassWaf, (short) 0));
        assertEquals(1025L, ring.droppedEvents());
    }

    @Test
    void ringBufferMpscConcurrentProducersNeverCorruptOrLoseEvents() throws Exception {
        ForensicRingBuffer ring = new ForensicRingBuffer(0);
        int producers = 4;
        int perProducer = 30_000;
        int totalExpected = producers * perProducer;

        ExecutorService pool = Executors.newFixedThreadPool(producers);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch producersDone = new CountDownLatch(producers);
        AtomicLong consumerChecksum = new AtomicLong(0L);
        AtomicInteger consumedCount = new AtomicInteger(0);
        AtomicInteger payloadSeen = new AtomicInteger(0);

        Thread consumer = new Thread(() -> {
            while (consumedCount.get() < totalExpected) {
                int n = ring.drain((seq, epoch, pos, actor, cause, subj, aux, waf, subTick, payload, burst) -> {
                    consumedCount.incrementAndGet();
                    consumerChecksum.addAndGet(aux);
                    if (payload != null) {
                        assertEquals("p:" + aux, payload);
                        payloadSeen.incrementAndGet();
                    }
                }, 2048);
                if (n == 0) {
                    Thread.onSpinWait();
                }
            }
        });
        consumer.start();

        long expectedChecksum = 0L;
        for (int p = 0; p < producers; p++) {
            int producerId = p;
            for (int i = 0; i < perProducer; i++) {
                expectedChecksum += (producerId * 100_000 + i);
            }
            pool.submit(() -> {
                try {
                    startLatch.await();
                    short waf = PosPacking.packWorldActionFlags(producerId, ForensicAction.BLOCK_PLACE.id(), PosPacking.FLAG_NONE);
                    for (int i = 0; i < perProducer; i++) {
                        int aux = producerId * 100_000 + i;
                        String payload = (i % 500 == 0) ? ("p:" + aux) : null;
                        while (!ring.tryOffer(1_750_000_000 + (i % 60), PosPacking.packPos(i, 64, producerId),
                                producerId + 1, 0, 1, aux, waf, (short) 0, payload)) {
                            Thread.onSpinWait();
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    producersDone.countDown();
                }
            });
        }

        startLatch.countDown();
        assertTrue(producersDone.await(15, TimeUnit.SECONDS));
        consumer.join(15_000L);
        pool.shutdownNow();

        assertEquals(totalExpected, consumedCount.get());
        assertEquals(expectedChecksum, consumerChecksum.get());
        assertEquals(producers * (perProducer / 500), payloadSeen.get());
    }
}
