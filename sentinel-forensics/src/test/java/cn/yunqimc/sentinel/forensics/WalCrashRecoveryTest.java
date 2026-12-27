package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class WalCrashRecoveryTest {

    @Test
    void recoversAllUnsealedEventsAfterHarshCloseWithoutSealing(@TempDir Path tmp) throws Exception {
        long t0 = 1_760_500_000L;
        ForensicConfig cfg = ForensicConfig.defaults().withClock(Clock.fixed(Instant.ofEpochSecond(t0 + 30), ZoneOffset.UTC));

        // 1. Write 120 events (containers, TNT, admin commands, blocks, bulk edit) and flush ONLY to WAL (zero segments sealed!)
        ForensicEngine crashedEngine = new ForensicEngine(tmp, cfg);
        for (int i = 0; i < 40; i++) {
            crashedEngine.recordContainer(t0 + i, "world", 10 + i, 64, 20,
                    "uuid-thief", "Thief", ActorKind.PLAYER, ForensicAction.CONTAINER_TAKE,
                    "minecraft:diamond", i + 1, true, "diamond-" + i);
            crashedEngine.recordBlock(t0 + i, "world", 10 + i, 65, 20,
                    "uuid-thief", "Thief", ActorKind.PLAYER, null, null, null,
                    ForensicAction.BLOCK_BREAK, "minecraft:chest", 0, false, null);
        }
        for (int i = 0; i < 40; i++) {
            crashedEngine.recordAdminCommand(t0 + i, "world", 0, 70, 0,
                    "uuid-admin", "AdminOps", ActorKind.ADMIN, "/tp Thief " + i);
        }
        crashedEngine.recordBulkEdit(t0 + 45, "world", 0, 60, 0, 30, 70, 30,
                "uuid-admin", "AdminOps", ActorKind.ADMIN, "minecraft:stone", 2500, "//set stone");

        crashedEngine.flushWalNow();
        assertEquals(0, crashedEngine.stats().segmentCount(), "Must have ZERO sealed segments before crash");
        assertTrue(crashedEngine.stats().activeMemTableEvents() >= 121);

        // Harshly close without sealing .yqseg or truncating active.yqwal!
        crashedEngine.closeWithoutSealing();

        // Append partial/corrupt garbage bytes to the end of active.yqwal to simulate mid-write power loss
        Path walPath = tmp.resolve("wal").resolve("active.yqwal");
        assertTrue(Files.exists(walPath));
        Files.write(walPath, new byte[]{0x00, 0x00, 0x05, 0x10, 0x7F, (byte) 0xAA, 0x11}, StandardOpenOption.APPEND);

        // 2. Reopen fresh ForensicEngine -> must replay all 121 records from active.yqwal with ZERO loss!
        try (ForensicEngine recovered = new ForensicEngine(tmp, cfg)) {
            assertEquals(0, recovered.stats().segmentCount());
            List<ForensicRecord> all = recovered.query(new ForensicQuery(
                    "world", null, null, null, null, null, null,
                    t0 - 10, t0 + 100, 500, true
            ));
            assertEquals(121, all.size(), "All 121 unsealed WAL records must survive crash + corrupt tail");

            long containerCount = all.stream().filter(r -> r.action() == ForensicAction.CONTAINER_TAKE).count();
            long chestBreakCount = all.stream().filter(r -> r.action() == ForensicAction.BLOCK_BREAK).count();
            long adminCmdCount = all.stream().filter(r -> r.action() == ForensicAction.ADMIN_COMMAND).count();
            long bulkCount = all.stream().filter(r -> r.action() == ForensicAction.BULK_EDIT && r.burst() && r.burstCount() == 2500).count();

            assertEquals(40, containerCount);
            assertEquals(40, chestBreakCount);
            assertEquals(40, adminCmdCount);
            assertEquals(1, bulkCount);

            // 3. Seal now -> rotates WAL + checkpoints catalog.db
            recovered.flushNow();
            assertEquals(1, recovered.stats().segmentCount());
            assertEquals(0, recovered.stats().activeMemTableEvents());
        }

        // 4. Reopen again after clean seal -> verify ZERO duplicate records!
        try (ForensicEngine reopened = new ForensicEngine(tmp, cfg)) {
            List<ForensicRecord> all = reopened.query(new ForensicQuery(
                    "world", null, null, null, null, null, null,
                    t0 - 10, t0 + 100, 500, true
            ));
            assertEquals(121, all.size(), "Reopening after seal must NOT duplicate WAL records");
        }
    }
}
