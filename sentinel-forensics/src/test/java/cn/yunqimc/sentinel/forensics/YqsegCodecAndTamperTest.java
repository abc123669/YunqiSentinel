package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ForensicAction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class YqsegCodecAndTamperTest {

    @Test
    void roundTripIndividualAndBurstRecordsPreservesAllFields(@TempDir Path tmp) throws Exception {
        Path segFile = tmp.resolve("seg_roundtrip.yqseg");
        long baseEpoch = 1_760_000_000L;

        List<MemRecord> input = new ArrayList<>();
        // Individual records across negative & positive SuperChunks with payloads, causes, auxData, flags
        input.add(MemRecord.individual(baseEpoch + 1, 0, -129, -64, 255, 10, 0,
                ForensicAction.BLOCK_BREAK.id(), 3, 0, PosPacking.FLAG_NONE, null));
        input.add(MemRecord.individual(baseEpoch + 2, 0, -128, 319, 254, 10, 42,
                ForensicAction.EXPLOSION.id(), 4, 999, PosPacking.FLAG_BYPASS_COALESCE | PosPacking.FLAG_CROSS_CLAIM,
                "tnt-chain-depth-2"));
        input.add(MemRecord.individual(baseEpoch + 5, 1, 5000, 70, -4096, 12, 0,
                ForensicAction.SIGN_EDIT.id(), 9, 0, PosPacking.FLAG_BYPASS_COALESCE,
                "Line1|Line2|中文测试"));
        input.add(MemRecord.individual(baseEpoch + 9, 0, 12, 65, 18, 11, 0,
                ForensicAction.CONTAINER_TAKE.id(), 8, 64, PosPacking.FLAG_BYPASS_COALESCE,
                "diamond x64"));

        // Local coalesced burst inside single SuperChunk
        input.add(MemRecord.burst(baseEpoch + 15, 0, 0, 60, 0, 45, 70, 30,
                20, 42, ForensicAction.CONTRAPTION_BURST.id(), 5, 0, PosPacking.FLAG_BURST,
                340, "top=minecraft:stone;count=340;span=4s"));

        // Wide WorldEdit burst spanning multiple SuperChunks
        input.add(MemRecord.burst(baseEpoch + 20, 0, -100, 40, -100, 120, 90, 110,
                15, 0, ForensicAction.BULK_EDIT.id(), 6, 12000, PosPacking.FLAG_BURST | PosPacking.FLAG_BYPASS_COALESCE,
                12000, "//set quartz_block"));

        YqsegCodec.WrittenSegment written = YqsegCodec.writeSegment(segFile, 77L, input);
        assertEquals(77L, written.segmentId());
        assertEquals(input.size(), written.recordCount());
        assertEquals(4 + 340 + 12000, written.logicalEventCount());
        assertTrue(written.index().hasWideBursts());

        // Verify exact binary layout sizes: 32B Header, 48B BlockEntry, 32B Footer
        YqsegCodec.SegmentIndex idx = YqsegCodec.readIndex(segFile);
        assertEquals(YqsegCodec.FORMAT_VERSION, idx.header().version());
        assertEquals(YqsegCodec.CODEC_ZSTD_3, idx.header().codec());
        assertEquals(77L, idx.header().segmentId());
        assertEquals(idx.header().blockCount() * YqsegCodec.BLOCK_ENTRY_SIZE, idx.footer().dirLen());
        assertTrue(idx.footer().payloadLen() > 0);

        // Verify all blocks sorted by (worldId, scX, scZ)
        for (int i = 1; i < idx.blocks().length; i++) {
            YqsegCodec.BlockEntry prev = idx.blocks()[i - 1];
            YqsegCodec.BlockEntry cur = idx.blocks()[i];
            int cmp = Integer.compare(prev.worldId(), cur.worldId());
            if (cmp == 0) cmp = Integer.compare(prev.scX(), cur.scX());
            if (cmp == 0) cmp = Integer.compare(prev.scZ(), cur.scZ());
            assertTrue(cmp < 0, "Directory blocks must be strictly sorted by (worldId, scX, scZ)");
        }

        // Round-trip decode every record and verify field-by-field equality
        List<MemRecord> decoded = YqsegCodec.readAllRecords(segFile);
        assertEquals(input.size(), decoded.size());

        Comparator<MemRecord> sortByEpoch = Comparator
                .comparingLong((MemRecord r) -> r.epochSec)
                .thenComparingInt(r -> r.worldId)
                .thenComparingInt(r -> r.x);
        input.sort(sortByEpoch);
        decoded.sort(sortByEpoch);

        for (int i = 0; i < input.size(); i++) {
            MemRecord a = input.get(i);
            MemRecord b = decoded.get(i);
            assertEquals(a.epochSec, b.epochSec);
            assertEquals(a.worldId, b.worldId);
            assertEquals(a.x, b.x);
            assertEquals(a.y, b.y);
            assertEquals(a.z, b.z);
            assertEquals(a.actorId, b.actorId);
            assertEquals(a.causeId, b.causeId);
            assertEquals(a.actionId, b.actionId);
            assertEquals(a.subjectId, b.subjectId);
            assertEquals(a.auxData, b.auxData);
            assertEquals(a.flags, b.flags);
            assertEquals(a.burst, b.burst);
            assertEquals(a.burstCount, b.burstCount);
            assertEquals(a.minX, b.minX);
            assertEquals(a.minY, b.minY);
            assertEquals(a.minZ, b.minZ);
            assertEquals(a.maxX, b.maxX);
            assertEquals(a.maxY, b.maxY);
            assertEquals(a.maxZ, b.maxZ);
            assertEquals(a.payload, b.payload);
        }
    }

    @Test
    void crc32cDetectsTamperingInHeaderBlockPayloadDirectoryAndFooter(@TempDir Path tmp) throws Exception {
        Path original = tmp.resolve("orig.yqseg");
        long base = 1_760_000_000L;
        List<MemRecord> recs = List.of(
                MemRecord.individual(base, 0, 10, 64, 10, 5, 0, ForensicAction.ADMIN_COMMAND.id(), 2, 0,
                        PosPacking.FLAG_BYPASS_COALESCE, "/op Hacker"),
                MemRecord.individual(base + 1, 0, 11, 64, 10, 5, 0, ForensicAction.BLOCK_BREAK.id(), 3, 0,
                        PosPacking.FLAG_NONE, null)
        );

        YqsegCodec.WrittenSegment written = YqsegCodec.writeSegment(original, 1L, recs);
        byte[] raw = Files.readAllBytes(original);
        YqsegCodec.SegmentIndex idx = written.index();

        // 1. Tamper Header byte (durationSec byte inside 32B header)
        assertTamperFails(tmp.resolve("tamper_header.yqseg"), raw, 22);

        // 2. Tamper Compressed Data Block byte
        int blockMid = (int) idx.blocks()[0].fileOffset() + idx.blocks()[0].compressedLen() / 2;
        assertTamperFails(tmp.resolve("tamper_block.yqseg"), raw, blockMid);

        // 3. Tamper Payload Section byte
        int payloadMid = (int) idx.footer().payloadOffset() + idx.footer().payloadLen() / 2;
        assertTamperFails(tmp.resolve("tamper_payload.yqseg"), raw, payloadMid);

        // 4. Tamper Directory byte
        int dirMid = (int) idx.footer().dirOffset() + 10;
        assertTamperFails(tmp.resolve("tamper_dir.yqseg"), raw, dirMid);

        // 5. Tamper Footer CRC byte
        assertTamperFails(tmp.resolve("tamper_footer.yqseg"), raw, raw.length - 6);
    }

    private static void assertTamperFails(Path target, byte[] original, int byteIndex) throws Exception {
        byte[] mutated = original.clone();
        mutated[byteIndex] ^= 0x5A;
        Files.write(target, mutated);
        assertThrows(YqsegCodec.YqsegCorruptionException.class, () -> YqsegCodec.readAllRecords(target),
                "Expected CRC32C tamper detection at byte offset " + byteIndex);
    }
}
