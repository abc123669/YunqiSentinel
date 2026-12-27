package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OfflineSpoolQueueTest {

    @Test
    void persistsFifoOrderDeduplicatesAndReloadsFromDisk(@TempDir Path tempDir) {
        OfflineSpoolQueue q1 = new OfflineSpoolQueue(tempDir, 10);

        assertTrue(q1.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "rep:1", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"id\":1}")));
        // Duplicate idempotencyKey must be ignored
        assertFalse(q1.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "rep:1", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"id\":1}")));
        assertTrue(q1.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "rep:2", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"id\":2}")));
        assertTrue(q1.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "pun:3", "POST", "/api/v1/punishments", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"id\":3}")));

        assertEquals(3, q1.size());
        assertTrue(Files.exists(q1.spoolFilePath()));

        // Reload in a brand-new instance (simulating server restart)
        OfflineSpoolQueue q2 = new OfflineSpoolQueue(tempDir, 10);
        assertEquals(3, q2.size());
        assertEquals(
                List.of("rep:1", "rep:2", "pun:3"),
                q2.peekAll().stream().map(OfflineSpoolQueue.SpoolItem::idempotencyKey).toList()
        );
    }

    @Test
    void enforcesMaxItemsBound(@TempDir Path tempDir) {
        OfflineSpoolQueue queue = new OfflineSpoolQueue(tempDir, 2);
        assertTrue(queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k1", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{}")));
        assertTrue(queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k2", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{}")));
        assertFalse(queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k3", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{}")));
        assertEquals(2, queue.size());
    }

    @Test
    void drainPreservesFifoOnTransientFailureAndAtomicallyRemovesDelivered(@TempDir Path tempDir) {
        OfflineSpoolQueue queue = new OfflineSpoolQueue(tempDir, 10);
        queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k1", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"n\":1}"));
        queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k2", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"n\":2}"));
        queue.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "k3", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"n\":3}"));

        // First drain: k1 succeeds, k2 fails transiently -> stop before k3
        List<String> firstPassOrder = new ArrayList<>();
        int delivered1 = queue.drain(item -> {
            firstPassOrder.add(item.idempotencyKey());
            if ("k1".equals(item.idempotencyKey())) {
                return OfflineSpoolQueue.DeliveryStatus.DELIVERED;
            }
            return OfflineSpoolQueue.DeliveryStatus.RETRY_LATER;
        });

        assertEquals(1, delivered1);
        assertEquals(List.of("k1", "k2"), firstPassOrder);
        assertEquals(2, queue.size());

        // Reload from disk to confirm k1 was atomically removed and k2 attempts incremented
        OfflineSpoolQueue reloaded = new OfflineSpoolQueue(tempDir, 10);
        assertEquals(2, reloaded.size());
        assertEquals("k2", reloaded.peekAll().get(0).idempotencyKey());
        assertEquals(1, reloaded.peekAll().get(0).attempts());
        assertEquals("k3", reloaded.peekAll().get(1).idempotencyKey());
        assertEquals(0, reloaded.peekAll().get(1).attempts());

        // Second drain: k2 permanently dropped (400), k3 succeeds
        int delivered2 = reloaded.drain(item -> {
            if ("k2".equals(item.idempotencyKey())) {
                return OfflineSpoolQueue.DeliveryStatus.DROP_PERMANENT;
            }
            return OfflineSpoolQueue.DeliveryStatus.DELIVERED;
        });

        assertEquals(1, delivered2);
        assertTrue(reloaded.isEmpty());

        OfflineSpoolQueue afterEmpty = new OfflineSpoolQueue(tempDir, 10);
        assertTrue(afterEmpty.isEmpty());
    }

    @Test
    void skipsCorruptedSpoolEntriesOnDisk(@TempDir Path tempDir) throws Exception {
        OfflineSpoolQueue initial = new OfflineSpoolQueue(tempDir, 10);
        initial.enqueue(OfflineSpoolQueue.SpoolItem.create(
                "valid", "POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE, "{\"ok\":true}"));

        // Tamper with a second appended JSONL line where bodySha256 does not match bodyJson
        String tamperedLine = "{\"idempotencyKey\":\"tampered\",\"method\":\"POST\",\"path\":\"/api/v1/reports\","
                + "\"requiredTier\":\"TIER_2_VERIFIED_EVIDENCE\",\"bodyJson\":\"{\\\"evil\\\":true}\","
                + "\"bodySha256\":\"" + "0".repeat(64) + "\",\"enqueuedAtEpochSec\":1700000000,\"attempts\":0,\"lastError\":\"\"}\n";
        Files.writeString(initial.spoolFilePath(),
                Files.readString(initial.spoolFilePath(), StandardCharsets.UTF_8) + tamperedLine,
                StandardCharsets.UTF_8);

        OfflineSpoolQueue reloaded = new OfflineSpoolQueue(tempDir, 10);
        assertEquals(1, reloaded.size());
        assertEquals("valid", reloaded.peekAll().get(0).idempotencyKey());
    }
}
