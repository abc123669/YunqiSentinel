package cn.yunqimc.sentinel.forensics;

import com.github.luben.zstd.Zstd;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.CRC32C;

/**
 * Binary encoder/decoder for immutable {@code .yqseg} columnar Zstd-3 forensic segments.
 * <p>
 * Layout:
 * <ol>
 *   <li>32-byte Header: {@code YQS1}, version(u16), codec(u16), segmentId(u32), baseEpochSec(i64),
 *       durationSec(u32), totalEventCount(u32), blockCount(u32)</li>
 *   <li>Zstd-3 compressed 64x64 SuperChunk Data Blocks sorted by {@code (worldId, scX, scZ)}</li>
 *   <li>Optional Zstd-3 compressed Payload String Table</li>
 *   <li>Sorted 48-byte {@link BlockEntry} Directory</li>
 *   <li>32-byte Footer: dirOffset(u32), dirLen(u32), blockCount(u32), payloadOffset(u32),
 *       payloadLen(u32), payloadCrc32c(i32), footerCrc32c(i32), {@code 1SQY}</li>
 * </ol>
 */
public final class YqsegCodec {
    public static final int HEADER_MAGIC = 0x59515331; // "YQS1"
    public static final int FOOTER_MAGIC = 0x31535159; // "1SQY"
    public static final int FORMAT_VERSION = 1;
    public static final int CODEC_ZSTD_3 = 1;
    public static final int ZSTD_LEVEL = 3;

    public static final int HEADER_SIZE = 32;
    public static final int BLOCK_ENTRY_SIZE = 48;
    public static final int FOOTER_SIZE = 32;

    public static final int BLOCK_FLAG_WIDE_BURST = 1 << 0;

    private static final int MAX_DELTA_SEC_24BIT = 0xFFFFFF; // ~194 days
    private static final int MAX_BLOCK_COUNT = 1_000_000;    // 48 MiB directory cap
    private static final long MAX_UNCOMPRESSED_BLOCK_BYTES = 64L * 1024 * 1024;
    private static final int MIN_INDIVIDUAL_RECORD_BYTES = 7; // deltaSec + lx + ly + lz + action + actorIdx + subjectIdx
    private static final int MIN_BURST_RECORD_BYTES = 11;     // deltaSec + action + actorIdx + subjectIdx + count + min(3) + span(3)
    private static final int SPARSE_SECTION_HEADER_BYTES = 4; // 4 presence flag bytes (flags, cause, aux, payload)

    public static final class YqsegCorruptionException extends IOException {
        public YqsegCorruptionException(String message) {
            super(message);
        }

        public YqsegCorruptionException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public record SegmentHeader(
            int version,
            int codec,
            long segmentId,
            long baseEpochSec,
            int durationSec,
            int totalEventCount,
            int blockCount
    ) {}

    public record BlockEntry(
            int worldId,
            int blockFlags,
            int minDeltaSec,
            int maxDeltaSec,
            int eventCount,
            int scX,
            int scZ,
            long fileOffset,
            int compressedLen,
            long actorBloom64,
            long actionMask64,
            int crc32c
    ) {
        public boolean hasWideBurst() {
            return (blockFlags & BLOCK_FLAG_WIDE_BURST) != 0;
        }
    }

    public record SegmentFooter(
            long dirOffset,
            int dirLen,
            int blockCount,
            long payloadOffset,
            int payloadLen,
            int payloadCrc32c,
            int footerCrc32c
    ) {}

    public record SegmentIndex(
            SegmentHeader header,
            SegmentFooter footer,
            BlockEntry[] blocks,
            boolean hasWideBursts
    ) {}

    public record WrittenSegment(
            long segmentId,
            long baseEpochSec,
            long minEpochSec,
            long maxEpochSec,
            int recordCount,
            long logicalEventCount,
            int blockCount,
            long fileSizeBytes,
            long actionMask,
            byte[] actorBloom1024,
            SegmentIndex index
    ) {}

    private record SuperChunkKey(int worldId, int scX, int scZ) implements Comparable<SuperChunkKey> {
        @Override
        public int compareTo(SuperChunkKey o) {
            int c = Integer.compare(this.worldId, o.worldId);
            if (c != 0) return c;
            c = Integer.compare(this.scX, o.scX);
            if (c != 0) return c;
            return Integer.compare(this.scZ, o.scZ);
        }
    }

    private YqsegCodec() {
    }

    /**
     * Atomically encodes and writes a batch of {@link MemRecord}s into an immutable {@code .yqseg} file.
     */
    static WrittenSegment writeSegment(Path targetPath, long segmentId, List<MemRecord> records) throws IOException {
        if (records == null || records.isEmpty()) {
            throw new IllegalArgumentException("Cannot write empty .yqseg segment");
        }
        Path parent = targetPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        long minEpoch = Long.MAX_VALUE;
        long maxEpoch = Long.MIN_VALUE;
        long logicalEvents = 0L;
        long segActionMask = 0L;
        byte[] segBloom1024 = ForensicBloom.newSegmentBloom1024();

        // Group records into 64x64 SuperChunks sorted by (worldId, scX, scZ)
        TreeMap<SuperChunkKey, List<MemRecord>> grouped = new TreeMap<>();
        for (MemRecord r : records) {
            if (r.epochSec < minEpoch) minEpoch = r.epochSec;
            if (r.epochSec > maxEpoch) maxEpoch = r.epochSec;
            logicalEvents += r.burst ? r.burstCount : 1;
            segActionMask |= (1L << r.actionId);
            ForensicBloom.addSegmentActor1024(segBloom1024, r.actorId);
            if (r.causeId > 0) {
                ForensicBloom.addSegmentActor1024(segBloom1024, r.causeId);
            }
            SuperChunkKey key = new SuperChunkKey(r.worldId, r.superChunkX(), r.superChunkZ());
            grouped.computeIfAbsent(key, k -> new ArrayList<>()).add(r);
        }

        long baseEpochSec = minEpoch;
        long span = Math.max(0L, maxEpoch - baseEpochSec);
        if (span > MAX_DELTA_SEC_24BIT) {
            throw new IllegalArgumentException("Segment time span exceeds 24-bit delta limit: " + span + "s");
        }
        int durationSec = (int) span;
        int totalRecordCount = records.size();
        int blockCount = grouped.size();
        if (blockCount > MAX_BLOCK_COUNT) {
            throw new IllegalArgumentException("Segment blockCount exceeds maximum: " + blockCount);
        }

        // Deduplicated payload string table for this segment
        LinkedHashMap<String, Integer> payloadTable = new LinkedHashMap<>();

        // Encode Header (32 bytes)
        ByteBuffer headerBuf = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        headerBuf.putInt(HEADER_MAGIC);
        headerBuf.putShort((short) FORMAT_VERSION);
        headerBuf.putShort((short) CODEC_ZSTD_3);
        headerBuf.putInt((int) segmentId);
        headerBuf.putLong(baseEpochSec);
        headerBuf.putInt(durationSec);
        headerBuf.putInt(totalRecordCount);
        headerBuf.putInt(blockCount);
        byte[] headerBytes = headerBuf.array();

        // Encode & Zstd-3 compress each SuperChunk block
        BlockEntry[] entries = new BlockEntry[blockCount];
        List<byte[]> compressedBlocks = new ArrayList<>(blockCount);
        boolean anyWideBurst = false;
        long currentOffset = HEADER_SIZE;
        int blockIdx = 0;

        for (Map.Entry<SuperChunkKey, List<MemRecord>> e : grouped.entrySet()) {
            SuperChunkKey key = e.getKey();
            List<MemRecord> blockRecords = e.getValue();

            int blockMinDelta = Integer.MAX_VALUE;
            int blockMaxDelta = 0;
            long blockActorBloom = 0L;
            long blockActionMask = 0L;
            int blockFlags = 0;

            List<MemRecord> individuals = new ArrayList<>();
            List<MemRecord> bursts = new ArrayList<>();

            for (MemRecord r : blockRecords) {
                int delta = (int) (r.epochSec - baseEpochSec);
                if (delta < blockMinDelta) blockMinDelta = delta;
                if (delta > blockMaxDelta) blockMaxDelta = delta;
                blockActorBloom |= ForensicBloom.blockActorMask64(r.actorId);
                if (r.causeId > 0) {
                    blockActorBloom |= ForensicBloom.blockActorMask64(r.causeId);
                }
                blockActionMask |= (1L << r.actionId);
                if (r.burst) {
                    bursts.add(r);
                    if (r.isWideBurst()) {
                        blockFlags |= BLOCK_FLAG_WIDE_BURST;
                        anyWideBurst = true;
                    }
                } else {
                    individuals.add(r);
                }
            }

            byte[] uncompressed = encodeBlockColumnar(
                    key.scX(), key.scZ(), baseEpochSec, blockMinDelta, individuals, bursts, payloadTable
            );
            byte[] compressed = Zstd.compress(uncompressed, ZSTD_LEVEL);

            CRC32C blockCrc = new CRC32C();
            blockCrc.update(compressed, 0, compressed.length);

            entries[blockIdx++] = new BlockEntry(
                    key.worldId(),
                    blockFlags,
                    blockMinDelta,
                    blockMaxDelta,
                    blockRecords.size(),
                    key.scX(),
                    key.scZ(),
                    currentOffset,
                    compressed.length,
                    blockActorBloom,
                    blockActionMask,
                    (int) blockCrc.getValue()
            );
            compressedBlocks.add(compressed);
            currentOffset += compressed.length;
        }

        // Encode & compress Payload section if present
        long payloadOffset = currentOffset;
        byte[] compressedPayloads = new byte[0];
        int payloadCrc32c = 0;
        if (!payloadTable.isEmpty()) {
            byte[] rawPayloads = encodePayloadTable(payloadTable);
            compressedPayloads = Zstd.compress(rawPayloads, ZSTD_LEVEL);
            CRC32C pCrc = new CRC32C();
            pCrc.update(compressedPayloads, 0, compressedPayloads.length);
            payloadCrc32c = (int) pCrc.getValue();
            currentOffset += compressedPayloads.length;
        }

        // Encode sorted 48-byte BlockEntry directory
        long dirOffset = currentOffset;
        int dirLen = blockCount * BLOCK_ENTRY_SIZE;
        ByteBuffer dirBuf = ByteBuffer.allocate(dirLen).order(ByteOrder.BIG_ENDIAN);
        for (BlockEntry entry : entries) {
            int word0 = ((entry.worldId() & 0xFF) << 24) | (entry.minDeltaSec() & 0xFFFFFF);
            int word1 = ((entry.blockFlags() & 0xFF) << 24) | (entry.maxDeltaSec() & 0xFFFFFF);
            dirBuf.putInt(word0);
            dirBuf.putInt(word1);
            dirBuf.putInt(entry.eventCount());
            dirBuf.putInt(entry.scX());
            dirBuf.putInt(entry.scZ());
            dirBuf.putInt((int) entry.fileOffset());
            dirBuf.putInt(entry.compressedLen());
            dirBuf.putLong(entry.actorBloom64());
            dirBuf.putLong(entry.actionMask64());
            dirBuf.putInt(entry.crc32c());
        }
        byte[] dirBytes = dirBuf.array();
        currentOffset += dirLen;

        // Encode 32-byte Footer with CRC32C over Header + Directory + Footer[0..23]
        ByteBuffer footerBuf = ByteBuffer.allocate(FOOTER_SIZE).order(ByteOrder.BIG_ENDIAN);
        footerBuf.putInt((int) dirOffset);
        footerBuf.putInt(dirLen);
        footerBuf.putInt(blockCount);
        footerBuf.putInt((int) payloadOffset);
        footerBuf.putInt(compressedPayloads.length);
        footerBuf.putInt(payloadCrc32c);

        CRC32C footerCrc = new CRC32C();
        footerCrc.update(headerBytes, 0, HEADER_SIZE);
        footerCrc.update(dirBytes, 0, dirBytes.length);
        footerCrc.update(footerBuf.array(), 0, 24);
        int footerCrcVal = (int) footerCrc.getValue();

        footerBuf.putInt(footerCrcVal);
        footerBuf.putInt(FOOTER_MAGIC);
        byte[] footerBytes = footerBuf.array();
        currentOffset += FOOTER_SIZE;

        // Write atomically via temp file + fsync + atomic move
        Path tmpPath = targetPath.resolveSibling(targetPath.getFileName().toString() + ".tmp");
        try (FileChannel ch = FileChannel.open(tmpPath,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            writeFully(ch, ByteBuffer.wrap(headerBytes));
            for (byte[] blk : compressedBlocks) {
                writeFully(ch, ByteBuffer.wrap(blk));
            }
            if (compressedPayloads.length > 0) {
                writeFully(ch, ByteBuffer.wrap(compressedPayloads));
            }
            writeFully(ch, ByteBuffer.wrap(dirBytes));
            writeFully(ch, ByteBuffer.wrap(footerBytes));
            ch.force(true);
        }

        try {
            Files.move(tmpPath, targetPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException atomicUnsupported) {
            Files.move(tmpPath, targetPath, StandardCopyOption.REPLACE_EXISTING);
        }

        SegmentHeader header = new SegmentHeader(
                FORMAT_VERSION, CODEC_ZSTD_3, segmentId, baseEpochSec, durationSec, totalRecordCount, blockCount
        );
        SegmentFooter footer = new SegmentFooter(
                dirOffset, dirLen, blockCount, payloadOffset, compressedPayloads.length, payloadCrc32c, footerCrcVal
        );
        SegmentIndex index = new SegmentIndex(header, footer, entries, anyWideBurst);

        return new WrittenSegment(
                segmentId, baseEpochSec, minEpoch, maxEpoch, totalRecordCount, logicalEvents,
                blockCount, currentOffset, segActionMask, segBloom1024, index
        );
    }

    /**
     * Reads and CRC32C-verifies the Header, Footer, and sorted 48-byte BlockEntry Directory of a {@code .yqseg} file.
     */
    public static SegmentIndex readIndex(Path segmentPath) throws IOException {
        try (FileChannel ch = FileChannel.open(segmentPath, StandardOpenOption.READ)) {
            return readIndex(ch);
        }
    }

    static SegmentIndex readIndex(FileChannel ch) throws IOException {
        long fileSize = ch.size();
        if (fileSize < HEADER_SIZE + FOOTER_SIZE) {
            throw new YqsegCorruptionException("Segment file too small: " + fileSize + " bytes");
        }

        byte[] headerBytes = readExactAt(ch, 0L, HEADER_SIZE);
        ByteBuffer hBuf = ByteBuffer.wrap(headerBytes).order(ByteOrder.BIG_ENDIAN);
        int magic = hBuf.getInt();
        if (magic != HEADER_MAGIC) {
            throw new YqsegCorruptionException("Invalid .yqseg header magic: 0x" + Integer.toHexString(magic));
        }
        int version = Short.toUnsignedInt(hBuf.getShort());
        int codec = Short.toUnsignedInt(hBuf.getShort());
        if (version != FORMAT_VERSION || codec != CODEC_ZSTD_3) {
            throw new YqsegCorruptionException("Unsupported .yqseg version/codec: " + version + "/" + codec);
        }
        long segmentId = Integer.toUnsignedLong(hBuf.getInt());
        long baseEpochSec = hBuf.getLong();
        int durationSec = hBuf.getInt();
        int totalEventCount = hBuf.getInt();
        int headerBlockCount = hBuf.getInt();
        if (durationSec < 0 || totalEventCount < 0 || headerBlockCount < 0 || headerBlockCount > MAX_BLOCK_COUNT) {
            throw new YqsegCorruptionException("Corrupt .yqseg header counts/duration");
        }

        byte[] footerBytes = readExactAt(ch, fileSize - FOOTER_SIZE, FOOTER_SIZE);
        ByteBuffer fBuf = ByteBuffer.wrap(footerBytes).order(ByteOrder.BIG_ENDIAN);
        long dirOffset = Integer.toUnsignedLong(fBuf.getInt());
        int dirLen = fBuf.getInt();
        int footerBlockCount = fBuf.getInt();
        long payloadOffset = Integer.toUnsignedLong(fBuf.getInt());
        int payloadLen = fBuf.getInt();
        int payloadCrc32c = fBuf.getInt();
        int expectedFooterCrc = fBuf.getInt();
        int footerMagic = fBuf.getInt();

        if (footerMagic != FOOTER_MAGIC) {
            throw new YqsegCorruptionException("Invalid .yqseg footer magic: 0x" + Integer.toHexString(footerMagic));
        }
        long expectedDirLen = (long) footerBlockCount * BLOCK_ENTRY_SIZE;
        if (footerBlockCount != headerBlockCount
                || footerBlockCount < 0
                || footerBlockCount > MAX_BLOCK_COUNT
                || dirLen < 0
                || expectedDirLen != (long) dirLen) {
            throw new YqsegCorruptionException("Corrupt .yqseg directory length/blockCount mismatch");
        }
        if (dirOffset < HEADER_SIZE || dirOffset + expectedDirLen > fileSize - FOOTER_SIZE) {
            throw new YqsegCorruptionException("Corrupt .yqseg directory offset out of bounds");
        }
        if (payloadLen < 0
                || (long) payloadLen > MAX_UNCOMPRESSED_BLOCK_BYTES
                || payloadOffset < HEADER_SIZE
                || payloadOffset + (long) payloadLen > dirOffset) {
            throw new YqsegCorruptionException("Corrupt .yqseg payload offset out of bounds");
        }

        byte[] dirBytes = readExactAt(ch, dirOffset, dirLen);

        // Verify Footer CRC32C covering Header + Directory + Footer[0..23]
        CRC32C crc = new CRC32C();
        crc.update(headerBytes, 0, HEADER_SIZE);
        crc.update(dirBytes, 0, dirBytes.length);
        crc.update(footerBytes, 0, 24);
        if ((int) crc.getValue() != expectedFooterCrc) {
            throw new YqsegCorruptionException("Footer/Directory CRC32C mismatch");
        }

        BlockEntry[] blocks = new BlockEntry[footerBlockCount];
        boolean anyWideBurst = false;
        ByteBuffer dBuf = ByteBuffer.wrap(dirBytes).order(ByteOrder.BIG_ENDIAN);
        for (int i = 0; i < footerBlockCount; i++) {
            int word0 = dBuf.getInt();
            int word1 = dBuf.getInt();
            int worldId = (word0 >>> 24) & 0xFF;
            int minDeltaSec = word0 & 0xFFFFFF;
            int blockFlags = (word1 >>> 24) & 0xFF;
            int maxDeltaSec = word1 & 0xFFFFFF;
            int eventCount = dBuf.getInt();
            int scX = dBuf.getInt();
            int scZ = dBuf.getInt();
            long blockFileOffset = Integer.toUnsignedLong(dBuf.getInt());
            int compressedLen = dBuf.getInt();
            long actorBloom64 = dBuf.getLong();
            long actionMask64 = dBuf.getLong();
            int blockCrc = dBuf.getInt();

            if (eventCount < 0
                    || blockFileOffset < HEADER_SIZE
                    || compressedLen < 0
                    || blockFileOffset + (long) compressedLen > payloadOffset) {
                throw new YqsegCorruptionException("Corrupt BlockEntry offset/length at index " + i);
            }
            blocks[i] = new BlockEntry(
                    worldId, blockFlags, minDeltaSec, maxDeltaSec, eventCount,
                    scX, scZ, blockFileOffset, compressedLen, actorBloom64, actionMask64, blockCrc
            );
            if ((blockFlags & BLOCK_FLAG_WIDE_BURST) != 0) {
                anyWideBurst = true;
            }
        }

        SegmentHeader header = new SegmentHeader(
                version, codec, segmentId, baseEpochSec, durationSec, totalEventCount, headerBlockCount
        );
        SegmentFooter footer = new SegmentFooter(
                dirOffset, dirLen, footerBlockCount, payloadOffset, payloadLen, payloadCrc32c, expectedFooterCrc
        );
        return new SegmentIndex(header, footer, blocks, anyWideBurst);
    }

    /**
     * Reads, CRC32C-verifies, and Zstd-decompresses the optional segment Payload String Table.
     */
    static String[] readPayloadTable(FileChannel ch, SegmentFooter footer) throws IOException {
        if (footer.payloadLen() <= 0) {
            return new String[0];
        }
        byte[] compressed = readExactAt(ch, footer.payloadOffset(), footer.payloadLen());
        CRC32C crc = new CRC32C();
        crc.update(compressed, 0, compressed.length);
        if ((int) crc.getValue() != footer.payloadCrc32c()) {
            throw new YqsegCorruptionException("Payload section CRC32C mismatch");
        }
        byte[] raw = decompressChecked(compressed, "payload table");
        return decodePayloadTable(raw);
    }

    static String[] decodePayloadTable(byte[] raw) throws YqsegCorruptionException {
        ByteBuffer buf = ByteBuffer.wrap(raw);
        int count = readUVarIntChecked(buf, "payloadCount");
        if (count < 0 || count > buf.remaining()) {
            throw new YqsegCorruptionException("Corrupt payload table count: " + count);
        }
        String[] table = new String[count];
        for (int i = 0; i < count; i++) {
            int len = readUVarIntChecked(buf, "payloadStringLen");
            if (len < 0 || len > buf.remaining()) {
                throw new YqsegCorruptionException("Corrupt payload string length: " + len);
            }
            byte[] strBytes = new byte[len];
            buf.get(strBytes);
            table[i] = new String(strBytes, StandardCharsets.UTF_8);
        }
        return table;
    }

    /**
     * Reads, CRC32C-verifies, Zstd-decompresses, and columnar-decodes a single SuperChunk block.
     */
    static List<MemRecord> readBlock(
            FileChannel ch,
            long baseEpochSec,
            BlockEntry entry,
            PayloadLoader payloadLoader
    ) throws IOException {
        byte[] compressed = readExactAt(ch, entry.fileOffset(), entry.compressedLen());
        CRC32C crc = new CRC32C();
        crc.update(compressed, 0, compressed.length);
        if ((int) crc.getValue() != entry.crc32c()) {
            throw new YqsegCorruptionException(
                    "Block CRC32C mismatch for world=" + entry.worldId()
                            + " sc=(" + entry.scX() + "," + entry.scZ() + ")"
            );
        }
        byte[] raw = decompressChecked(compressed, "superchunk block");
        return decodeBlockColumnar(baseEpochSec, entry, raw, payloadLoader);
    }

    /**
     * Reads and decodes ALL records from a segment file (verifying every block and payload CRC32C).
     */
    static List<MemRecord> readAllRecords(Path segmentPath) throws IOException {
        try (FileChannel ch = FileChannel.open(segmentPath, StandardOpenOption.READ)) {
            SegmentIndex idx = readIndex(ch);
            PayloadLoader loader = new PayloadLoader(ch, idx.footer());
            int initialCap = Math.min(Math.max(0, idx.header().totalEventCount()), 65_536);
            List<MemRecord> all = new ArrayList<>(initialCap);
            for (BlockEntry entry : idx.blocks()) {
                all.addAll(readBlock(ch, idx.header().baseEpochSec(), entry, loader));
            }
            return all;
        }
    }

    /**
     * Binary-searches the sorted BlockEntry directory for the first block matching (worldId, minScX).
     */
    static int lowerBound(BlockEntry[] blocks, int worldId, int minScX, int minScZ) {
        int lo = 0;
        int hi = blocks.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            BlockEntry b = blocks[mid];
            int cmp = compareKey(b.worldId(), b.scX(), b.scZ(), worldId, minScX, minScZ);
            if (cmp < 0) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    private static int compareKey(int w1, int x1, int z1, int w2, int x2, int z2) {
        int c = Integer.compare(w1, w2);
        if (c != 0) return c;
        c = Integer.compare(x1, x2);
        if (c != 0) return c;
        return Integer.compare(z1, z2);
    }

    static final class PayloadLoader {
        private final FileChannel ch;
        private final SegmentFooter footer;
        private String[] loaded;

        PayloadLoader(FileChannel ch, SegmentFooter footer) {
            this.ch = ch;
            this.footer = footer;
        }

        String get(int index) throws IOException {
            if (loaded == null) {
                loaded = readPayloadTable(ch, footer);
            }
            if (index < 0 || index >= loaded.length) {
                throw new YqsegCorruptionException("Payload index out of bounds: " + index);
            }
            return loaded[index];
        }
    }

    // --- Columnar Encoding ---

    private static byte[] encodeBlockColumnar(
            int scX,
            int scZ,
            long baseEpochSec,
            int blockMinDeltaSec,
            List<MemRecord> individuals,
            List<MemRecord> bursts,
            LinkedHashMap<String, Integer> payloadTable
    ) {
        // Sort for maximum delta compression
        individuals.sort(Comparator
                .comparingLong((MemRecord r) -> r.epochSec)
                .thenComparingInt(r -> PosPacking.packLocalPos(r.x, r.y, r.z)));
        bursts.sort(Comparator.comparingLong(r -> r.epochSec));

        // Build frequency-ordered block-local Actor & Subject palettes
        HashMap<Integer, Integer> actorFreq = new HashMap<>();
        HashMap<Integer, Integer> subjectFreq = new HashMap<>();
        for (MemRecord r : individuals) {
            actorFreq.merge(r.actorId, 1, Integer::sum);
            if (r.causeId > 0) actorFreq.merge(r.causeId, 1, Integer::sum);
            subjectFreq.merge(r.subjectId, 1, Integer::sum);
        }
        for (MemRecord r : bursts) {
            actorFreq.merge(r.actorId, 1, Integer::sum);
            if (r.causeId > 0) actorFreq.merge(r.causeId, 1, Integer::sum);
            subjectFreq.merge(r.subjectId, 1, Integer::sum);
        }

        int[] actorPalette = buildPalette(actorFreq);
        Map<Integer, Integer> actorToIdx = invertPalette(actorPalette);
        int[] subjectPalette = buildPalette(subjectFreq);
        Map<Integer, Integer> subjectToIdx = invertPalette(subjectPalette);

        int n = individuals.size();
        int m = bursts.size();
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, n * 8 + m * 24));

        // Block header
        PosPacking.writeUVarInt(out, n);
        PosPacking.writeUVarInt(out, m);

        // Palettes
        PosPacking.writeUVarInt(out, actorPalette.length);
        for (int aid : actorPalette) {
            PosPacking.writeUVarInt(out, aid);
        }
        PosPacking.writeUVarInt(out, subjectPalette.length);
        for (int sid : subjectPalette) {
            PosPacking.writeUVarInt(out, sid);
        }

        boolean actorByteIdx = actorPalette.length <= 256;
        boolean subjectByteIdx = subjectPalette.length <= 256;

        // Individual records columnar section
        if (n > 0) {
            // Column 1: deltaSec differential varint from blockMinDeltaSec
            int prevDelta = blockMinDeltaSec;
            for (int i = 0; i < n; i++) {
                int delta = (int) (individuals.get(i).epochSec - baseEpochSec);
                PosPacking.writeUVarInt(out, delta - prevDelta);
                prevDelta = delta;
            }

            // Column 2a/2b/2c: 24-bit localPos split into columnar delta streams (localX u8, localY svarint, localZ u8)
            int prevX = 0;
            for (int i = 0; i < n; i++) {
                int lx = individuals.get(i).x & 0x3F;
                out.write((lx - prevX) & 0x3F);
                prevX = lx;
            }
            int prevY = 0;
            for (int i = 0; i < n; i++) {
                int ly = individuals.get(i).y;
                PosPacking.writeSVarInt(out, ly - prevY);
                prevY = ly;
            }
            int prevZ = 0;
            for (int i = 0; i < n; i++) {
                int lz = individuals.get(i).z & 0x3F;
                out.write((lz - prevZ) & 0x3F);
                prevZ = lz;
            }

            // Column 3: actionId (u8)
            for (int i = 0; i < n; i++) {
                out.write(individuals.get(i).actionId & 0xFF);
            }

            // Column 4: actorPaletteIdx
            for (int i = 0; i < n; i++) {
                writePaletteIndex(out, actorToIdx.get(individuals.get(i).actorId), actorByteIdx);
            }

            // Column 5: subjectPaletteIdx
            for (int i = 0; i < n; i++) {
                writePaletteIndex(out, subjectToIdx.get(individuals.get(i).subjectId), subjectByteIdx);
            }

            // Column 6: sparse flags
            writeSparseFlags(out, individuals);

            // Column 7: sparse causeIdx
            writeSparseCause(out, individuals, actorToIdx, actorByteIdx);

            // Column 8: sparse auxData
            writeSparseAux(out, individuals);

            // Column 9: sparse payloadIdx
            writeSparsePayloads(out, individuals, payloadTable);
        }

        // Dedicated Burst records columnar section
        if (m > 0) {
            int scOriginX = scX << 6;
            int scOriginZ = scZ << 6;

            int prevDelta = blockMinDeltaSec;
            for (int i = 0; i < m; i++) {
                int delta = (int) (bursts.get(i).epochSec - baseEpochSec);
                PosPacking.writeUVarInt(out, delta - prevDelta);
                prevDelta = delta;
            }
            for (int i = 0; i < m; i++) {
                out.write(bursts.get(i).actionId & 0xFF);
            }
            for (int i = 0; i < m; i++) {
                writePaletteIndex(out, actorToIdx.get(bursts.get(i).actorId), actorByteIdx);
            }
            for (int i = 0; i < m; i++) {
                writePaletteIndex(out, subjectToIdx.get(bursts.get(i).subjectId), subjectByteIdx);
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeUVarInt(out, bursts.get(i).burstCount);
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeSVarInt(out, bursts.get(i).minX - scOriginX);
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeSVarInt(out, bursts.get(i).minY);
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeSVarInt(out, bursts.get(i).minZ - scOriginZ);
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeUVarInt(out, Math.max(0, bursts.get(i).maxX - bursts.get(i).minX));
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeUVarInt(out, Math.max(0, bursts.get(i).maxY - bursts.get(i).minY));
            }
            for (int i = 0; i < m; i++) {
                PosPacking.writeUVarInt(out, Math.max(0, bursts.get(i).maxZ - bursts.get(i).minZ));
            }
            writeSparseFlags(out, bursts);
            writeSparseCause(out, bursts, actorToIdx, actorByteIdx);
            writeSparseAux(out, bursts);
            writeSparsePayloads(out, bursts, payloadTable);
        }

        return out.toByteArray();
    }

    static List<MemRecord> decodeBlockColumnar(
            long baseEpochSec,
            BlockEntry entry,
            byte[] raw,
            PayloadLoader payloadLoader
    ) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(raw);
        int n = readUVarIntChecked(buf, "eventCount");
        int m = readUVarIntChecked(buf, "burstCount");
        if (n < 0 || m < 0) {
            throw new YqsegCorruptionException("Negative block record counts: n=" + n + ", m=" + m);
        }
        long minIndividualBytes = n > 0 ? ((long) n * MIN_INDIVIDUAL_RECORD_BYTES + SPARSE_SECTION_HEADER_BYTES) : 0L;
        long minBurstBytes = m > 0 ? ((long) m * MIN_BURST_RECORD_BYTES + SPARSE_SECTION_HEADER_BYTES) : 0L;
        long minTotalRecordBytes = minIndividualBytes + minBurstBytes;
        if (minTotalRecordBytes > buf.remaining()) {
            throw new YqsegCorruptionException(
                    "Corrupt block record counts (n=" + n + ", m=" + m + ") exceed remaining bytes " + buf.remaining()
            );
        }

        int actorPaletteLen = readUVarIntChecked(buf, "actorPaletteLen");
        if (actorPaletteLen < 0 || actorPaletteLen > buf.remaining()) {
            throw new YqsegCorruptionException("Corrupt actorPaletteLen: " + actorPaletteLen);
        }
        if ((n > 0 || m > 0) && actorPaletteLen == 0) {
            throw new YqsegCorruptionException("Empty actor palette for non-empty block");
        }
        int[] actorPalette = new int[actorPaletteLen];
        for (int i = 0; i < actorPaletteLen; i++) {
            actorPalette[i] = readUVarIntChecked(buf, "actorPaletteEntry");
        }

        int subjectPaletteLen = readUVarIntChecked(buf, "subjectPaletteLen");
        if (subjectPaletteLen < 0 || subjectPaletteLen > buf.remaining()) {
            throw new YqsegCorruptionException("Corrupt subjectPaletteLen: " + subjectPaletteLen);
        }
        if ((n > 0 || m > 0) && subjectPaletteLen == 0) {
            throw new YqsegCorruptionException("Empty subject palette for non-empty block");
        }
        int[] subjectPalette = new int[subjectPaletteLen];
        for (int i = 0; i < subjectPaletteLen; i++) {
            subjectPalette[i] = readUVarIntChecked(buf, "subjectPaletteEntry");
        }

        if (minTotalRecordBytes > buf.remaining()) {
            throw new YqsegCorruptionException(
                    "Corrupt block payload truncated after palettes (need >= " + minTotalRecordBytes
                            + ", remaining=" + buf.remaining() + ")"
            );
        }

        boolean actorByteIdx = actorPaletteLen <= 256;
        boolean subjectByteIdx = subjectPaletteLen <= 256;
        int scOriginX = entry.scX() << 6;
        int scOriginZ = entry.scZ() << 6;

        List<MemRecord> result = new ArrayList<>(n + m);

        if (n > 0) {
            long[] epochs = new long[n];
            int curDelta = entry.minDeltaSec();
            for (int i = 0; i < n; i++) {
                curDelta += readUVarIntChecked(buf, "individualDeltaSec");
                epochs[i] = baseEpochSec + curDelta;
            }

            int[] xs = new int[n];
            int curX = 0;
            for (int i = 0; i < n; i++) {
                curX = (curX + (readByteChecked(buf, "localX") & 0x3F)) & 0x3F;
                xs[i] = scOriginX | curX;
            }

            int[] ys = new int[n];
            int curY = 0;
            for (int i = 0; i < n; i++) {
                curY += readSVarIntChecked(buf, "localY");
                ys[i] = curY;
            }

            int[] zs = new int[n];
            int curZ = 0;
            for (int i = 0; i < n; i++) {
                curZ = (curZ + (readByteChecked(buf, "localZ") & 0x3F)) & 0x3F;
                zs[i] = scOriginZ | curZ;
            }

            int[] actions = new int[n];
            for (int i = 0; i < n; i++) {
                actions[i] = readByteChecked(buf, "actionId") & 0xFF;
            }

            int[] actors = new int[n];
            for (int i = 0; i < n; i++) {
                actors[i] = actorPalette[readPaletteIndexChecked(buf, actorByteIdx, actorPaletteLen, "actorIdx")];
            }

            int[] subjects = new int[n];
            for (int i = 0; i < n; i++) {
                subjects[i] = subjectPalette[readPaletteIndexChecked(buf, subjectByteIdx, subjectPaletteLen, "subjectIdx")];
            }

            int[] flags = readSparseFlags(buf, n);
            int[] causes = readSparseCause(buf, n, actorPalette, actorByteIdx);
            int[] aux = readSparseAux(buf, n);
            String[] payloads = readSparsePayloads(buf, n, payloadLoader);

            for (int i = 0; i < n; i++) {
                result.add(MemRecord.individual(
                        epochs[i], entry.worldId(), xs[i], ys[i], zs[i],
                        actors[i], causes[i], actions[i], subjects[i], aux[i], flags[i], payloads[i]
                ));
            }
        }

        if (m > 0) {
            if (minBurstBytes > buf.remaining()) {
                throw new YqsegCorruptionException(
                        "Corrupt burst section truncated (need >= " + minBurstBytes + ", remaining=" + buf.remaining() + ")"
                );
            }
            long[] epochs = new long[m];
            int curDelta = entry.minDeltaSec();
            for (int i = 0; i < m; i++) {
                curDelta += readUVarIntChecked(buf, "burstDeltaSec");
                epochs[i] = baseEpochSec + curDelta;
            }

            int[] actions = new int[m];
            for (int i = 0; i < m; i++) {
                actions[i] = readByteChecked(buf, "burstActionId") & 0xFF;
            }
            int[] actors = new int[m];
            for (int i = 0; i < m; i++) {
                actors[i] = actorPalette[readPaletteIndexChecked(buf, actorByteIdx, actorPaletteLen, "burstActorIdx")];
            }
            int[] subjects = new int[m];
            for (int i = 0; i < m; i++) {
                subjects[i] = subjectPalette[readPaletteIndexChecked(buf, subjectByteIdx, subjectPaletteLen, "burstSubjectIdx")];
            }
            int[] counts = new int[m];
            for (int i = 0; i < m; i++) {
                counts[i] = readUVarIntChecked(buf, "burstEventCount");
            }
            int[] minXs = new int[m];
            for (int i = 0; i < m; i++) {
                minXs[i] = scOriginX + readSVarIntChecked(buf, "burstMinX");
            }
            int[] minYs = new int[m];
            for (int i = 0; i < m; i++) {
                minYs[i] = readSVarIntChecked(buf, "burstMinY");
            }
            int[] minZs = new int[m];
            for (int i = 0; i < m; i++) {
                minZs[i] = scOriginZ + readSVarIntChecked(buf, "burstMinZ");
            }
            int[] maxXs = new int[m];
            for (int i = 0; i < m; i++) {
                maxXs[i] = minXs[i] + readUVarIntChecked(buf, "burstSpanX");
            }
            int[] maxYs = new int[m];
            for (int i = 0; i < m; i++) {
                maxYs[i] = minYs[i] + readUVarIntChecked(buf, "burstSpanY");
            }
            int[] maxZs = new int[m];
            for (int i = 0; i < m; i++) {
                maxZs[i] = minZs[i] + readUVarIntChecked(buf, "burstSpanZ");
            }

            int[] flags = readSparseFlags(buf, m);
            int[] causes = readSparseCause(buf, m, actorPalette, actorByteIdx);
            int[] aux = readSparseAux(buf, m);
            String[] payloads = readSparsePayloads(buf, m, payloadLoader);

            for (int i = 0; i < m; i++) {
                result.add(MemRecord.burst(
                        epochs[i], entry.worldId(),
                        minXs[i], minYs[i], minZs[i],
                        maxXs[i], maxYs[i], maxZs[i],
                        actors[i], causes[i], actions[i], subjects[i], aux[i], flags[i], counts[i], payloads[i]
                ));
            }
        }

        return result;
    }

    // --- Sparse Column Helpers ---

    private static void writeSparseFlags(ByteArrayOutputStream out, List<MemRecord> recs) {
        boolean any = false;
        for (MemRecord r : recs) {
            if (r.flags != 0) {
                any = true;
                break;
            }
        }
        if (!any) {
            out.write(0);
            return;
        }
        out.write(1);
        int n = recs.size();
        byte[] bitset = new byte[(n + 7) >>> 3];
        for (int i = 0; i < n; i++) {
            if (recs.get(i).flags != 0) {
                bitset[i >>> 3] |= (byte) (1 << (i & 7));
            }
        }
        out.writeBytes(bitset);
        for (int i = 0; i < n; i++) {
            if (recs.get(i).flags != 0) {
                out.write(recs.get(i).flags & 0xFF);
            }
        }
    }

    private static int[] readSparseFlags(ByteBuffer buf, int n) throws YqsegCorruptionException {
        int[] out = new int[n];
        byte[] bitset = readSparseBitset(buf, n, "sparseFlags");
        if (bitset == null) {
            return out;
        }
        for (int i = 0; i < n; i++) {
            if ((bitset[i >>> 3] & (1 << (i & 7))) != 0) {
                out[i] = readByteChecked(buf, "sparseFlagVal") & 0xFF;
            }
        }
        return out;
    }

    private static void writeSparseCause(
            ByteArrayOutputStream out,
            List<MemRecord> recs,
            Map<Integer, Integer> actorToIdx,
            boolean byteIdx
    ) {
        boolean any = false;
        for (MemRecord r : recs) {
            if (r.causeId > 0) {
                any = true;
                break;
            }
        }
        if (!any) {
            out.write(0);
            return;
        }
        out.write(1);
        int n = recs.size();
        byte[] bitset = new byte[(n + 7) >>> 3];
        for (int i = 0; i < n; i++) {
            if (recs.get(i).causeId > 0) {
                bitset[i >>> 3] |= (byte) (1 << (i & 7));
            }
        }
        out.writeBytes(bitset);
        for (int i = 0; i < n; i++) {
            int cid = recs.get(i).causeId;
            if (cid > 0) {
                writePaletteIndex(out, actorToIdx.get(cid), byteIdx);
            }
        }
    }

    private static int[] readSparseCause(ByteBuffer buf, int n, int[] actorPalette, boolean byteIdx) throws YqsegCorruptionException {
        int[] out = new int[n];
        byte[] bitset = readSparseBitset(buf, n, "sparseCause");
        if (bitset == null) {
            return out;
        }
        for (int i = 0; i < n; i++) {
            if ((bitset[i >>> 3] & (1 << (i & 7))) != 0) {
                out[i] = actorPalette[readPaletteIndexChecked(buf, byteIdx, actorPalette.length, "sparseCauseIdx")];
            }
        }
        return out;
    }

    private static void writeSparseAux(ByteArrayOutputStream out, List<MemRecord> recs) {
        boolean any = false;
        for (MemRecord r : recs) {
            if (r.auxData != 0) {
                any = true;
                break;
            }
        }
        if (!any) {
            out.write(0);
            return;
        }
        out.write(1);
        int n = recs.size();
        byte[] bitset = new byte[(n + 7) >>> 3];
        for (int i = 0; i < n; i++) {
            if (recs.get(i).auxData != 0) {
                bitset[i >>> 3] |= (byte) (1 << (i & 7));
            }
        }
        out.writeBytes(bitset);
        for (int i = 0; i < n; i++) {
            if (recs.get(i).auxData != 0) {
                PosPacking.writeSVarInt(out, recs.get(i).auxData);
            }
        }
    }

    private static int[] readSparseAux(ByteBuffer buf, int n) throws YqsegCorruptionException {
        int[] out = new int[n];
        byte[] bitset = readSparseBitset(buf, n, "sparseAux");
        if (bitset == null) {
            return out;
        }
        for (int i = 0; i < n; i++) {
            if ((bitset[i >>> 3] & (1 << (i & 7))) != 0) {
                out[i] = readSVarIntChecked(buf, "sparseAuxVal");
            }
        }
        return out;
    }

    private static void writeSparsePayloads(
            ByteArrayOutputStream out,
            List<MemRecord> recs,
            LinkedHashMap<String, Integer> payloadTable
    ) {
        boolean any = false;
        for (MemRecord r : recs) {
            if (r.payload != null) {
                any = true;
                break;
            }
        }
        if (!any) {
            out.write(0);
            return;
        }
        out.write(1);
        int n = recs.size();
        byte[] bitset = new byte[(n + 7) >>> 3];
        for (int i = 0; i < n; i++) {
            if (recs.get(i).payload != null) {
                bitset[i >>> 3] |= (byte) (1 << (i & 7));
            }
        }
        out.writeBytes(bitset);
        for (int i = 0; i < n; i++) {
            String p = recs.get(i).payload;
            if (p != null) {
                int idx = payloadTable.computeIfAbsent(p, k -> payloadTable.size());
                PosPacking.writeUVarInt(out, idx);
            }
        }
    }

    private static String[] readSparsePayloads(ByteBuffer buf, int n, PayloadLoader loader) throws IOException {
        String[] out = new String[n];
        byte[] bitset = readSparseBitset(buf, n, "sparsePayloads");
        if (bitset == null) {
            return out;
        }
        for (int i = 0; i < n; i++) {
            if ((bitset[i >>> 3] & (1 << (i & 7))) != 0) {
                int payloadIdx = readUVarIntChecked(buf, "sparsePayloadIdx");
                out[i] = loader.get(payloadIdx);
            }
        }
        return out;
    }

    private static byte[] readSparseBitset(ByteBuffer buf, int n, String fieldName) throws YqsegCorruptionException {
        int present = readByteChecked(buf, fieldName + ".present") & 0xFF;
        if (present == 0) {
            return null;
        }
        if (present != 1) {
            throw new YqsegCorruptionException("Invalid sparse column presence flag " + present + " for " + fieldName);
        }
        int bitsetLen = (n + 7) >>> 3;
        if (bitsetLen > buf.remaining()) {
            throw new YqsegCorruptionException("Truncated sparse bitset for " + fieldName + ": need " + bitsetLen + ", remaining " + buf.remaining());
        }
        byte[] bitset = new byte[bitsetLen];
        buf.get(bitset);
        return bitset;
    }

    private static byte[] encodePayloadTable(LinkedHashMap<String, Integer> payloadTable) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(payloadTable.size() * 32 + 8);
        PosPacking.writeUVarInt(out, payloadTable.size());
        for (String s : payloadTable.keySet()) {
            byte[] utf8 = s.getBytes(StandardCharsets.UTF_8);
            PosPacking.writeUVarInt(out, utf8.length);
            out.writeBytes(utf8);
        }
        return out.toByteArray();
    }

    private static int[] buildPalette(HashMap<Integer, Integer> freq) {
        List<Map.Entry<Integer, Integer>> list = new ArrayList<>(freq.entrySet());
        list.sort((a, b) -> {
            int c = Integer.compare(b.getValue(), a.getValue());
            return c != 0 ? c : Integer.compare(a.getKey(), b.getKey());
        });
        int[] palette = new int[list.size()];
        for (int i = 0; i < list.size(); i++) {
            palette[i] = list.get(i).getKey();
        }
        return palette;
    }

    private static Map<Integer, Integer> invertPalette(int[] palette) {
        HashMap<Integer, Integer> map = new HashMap<>(palette.length * 2);
        for (int i = 0; i < palette.length; i++) {
            map.put(palette[i], i);
        }
        return map;
    }

    private static void writePaletteIndex(ByteArrayOutputStream out, int idx, boolean byteIdx) {
        if (byteIdx) {
            out.write(idx & 0xFF);
        } else {
            PosPacking.writeUVarInt(out, idx);
        }
    }

    private static int readPaletteIndexChecked(ByteBuffer buf, boolean byteIdx, int paletteLen, String fieldName)
            throws YqsegCorruptionException {
        int idx = byteIdx ? (readByteChecked(buf, fieldName) & 0xFF) : readUVarIntChecked(buf, fieldName);
        if (idx < 0 || idx >= paletteLen) {
            throw new YqsegCorruptionException(
                    "Palette index out of bounds for " + fieldName + ": " + idx + " (paletteLen=" + paletteLen + ")"
            );
        }
        return idx;
    }

    private static byte readByteChecked(ByteBuffer buf, String fieldName) throws YqsegCorruptionException {
        if (!buf.hasRemaining()) {
            throw new YqsegCorruptionException("Unexpected end of buffer reading " + fieldName);
        }
        return buf.get();
    }

    private static int readUVarIntChecked(ByteBuffer buf, String fieldName) throws YqsegCorruptionException {
        int result = 0;
        int shift = 0;
        while (shift < 35) {
            if (!buf.hasRemaining()) {
                throw new YqsegCorruptionException("Unexpected end of buffer reading " + fieldName);
            }
            int b = buf.get() & 0xFF;
            if (shift == 28 && (b & 0xF0) != 0) {
                throw new YqsegCorruptionException("Malformed 32-bit varint overflow reading " + fieldName);
            }
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        throw new YqsegCorruptionException("Malformed varint (>5 bytes) reading " + fieldName);
    }

    private static int readSVarIntChecked(ByteBuffer buf, String fieldName) throws YqsegCorruptionException {
        return PosPacking.decodeZigZag32(readUVarIntChecked(buf, fieldName));
    }

    private static byte[] decompressChecked(byte[] compressed, String label) throws IOException {
        long frameSize = Zstd.getFrameContentSize(compressed);
        if (Zstd.isError(frameSize) || frameSize < 0L || frameSize > MAX_UNCOMPRESSED_BLOCK_BYTES) {
            throw new YqsegCorruptionException("Invalid Zstd frame size (" + frameSize + ") in " + label);
        }
        try {
            byte[] out = new byte[(int) frameSize];
            long decompressed = Zstd.decompress(out, compressed);
            if (Zstd.isError(decompressed) || decompressed != frameSize) {
                throw new YqsegCorruptionException("Zstd decompression failed in " + label);
            }
            return out;
        } catch (RuntimeException e) {
            throw new YqsegCorruptionException("Zstd decompression threw error in " + label, e);
        }
    }

    private static byte[] readExactAt(FileChannel ch, long offset, int len) throws IOException {
        byte[] arr = new byte[len];
        ByteBuffer buf = ByteBuffer.wrap(arr);
        long pos = offset;
        while (buf.hasRemaining()) {
            int read = ch.read(buf, pos);
            if (read < 0) {
                throw new YqsegCorruptionException("Unexpected EOF reading .yqseg at offset " + pos);
            }
            pos += read;
        }
        return arr;
    }

    private static void writeFully(FileChannel ch, ByteBuffer buf) throws IOException {
        while (buf.hasRemaining()) {
            ch.write(buf);
        }
    }
}
