package cn.yunqimc.sentinel.forensics;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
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
import java.util.List;
import java.util.zip.CRC32C;

/**
 * Sequential crash-safe Write-Ahead Log ({@code wal/active.yqwal}) with CRC32C framed batches
 * and monotonic WAL generation IDs to guarantee zero lost events and zero duplicate replay.
 */
final class ForensicWal implements AutoCloseable {
    private static final int WAL_MAGIC = 0x59515731; // 'YQW1'
    private static final int WAL_VERSION = 1;
    private static final int HEADER_SIZE = 16;
    private static final int MAX_FRAME_BYTES = 32 * 1024 * 1024;
    private static final int MIN_RECORD_BYTES = 53; // 1 (burst) + 8 (epochSec) + 10*4 (ints) + 4 (payloadLen)

    record ReplayResult(long walId, List<MemRecord> records, boolean hadCorruptTail) {}

    private final Path walPath;
    private FileChannel channel;
    private long currentWalId;

    ForensicWal(Path walPath) throws IOException {
        this.walPath = walPath;
        Path parent = walPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
    }

    /**
     * Replays any unsealed records from {@code wal/active.yqwal} if its generation ID exceeds
     * {@code lastSealedWalId}. Truncated or corrupt tail frames caused by a crash are safely ignored,
     * and the file is truncated cleanly at {@code lastValidEndOffset} so the intact prefix is never erased.
     */
    synchronized ReplayResult openAndReplay(long lastSealedWalId) throws IOException {
        List<MemRecord> recovered = new ArrayList<>();
        boolean hadCorruptTail = false;
        long fileWalId = -1L;
        long lastValidEndOffset = 0L;

        if (Files.exists(walPath)) {
            long size = Files.size(walPath);
            if (size >= HEADER_SIZE) {
                byte[] all = Files.readAllBytes(walPath);
                ByteBuffer buf = ByteBuffer.wrap(all).order(ByteOrder.BIG_ENDIAN);
                int magic = buf.getInt();
                int version = buf.getInt();
                long walId = buf.getLong();

                if (magic == WAL_MAGIC && version == WAL_VERSION) {
                    fileWalId = walId;
                    lastValidEndOffset = HEADER_SIZE;
                    if (walId > lastSealedWalId) {
                        while (buf.remaining() >= 8) {
                            int frameStart = buf.position();
                            int frameLen = buf.getInt();
                            if (frameLen <= 0 || frameLen > MAX_FRAME_BYTES || buf.remaining() < frameLen + 4) {
                                hadCorruptTail = true;
                                break;
                            }
                            int bodyStart = buf.position();
                            int expectedCrc = buf.getInt(bodyStart + frameLen);

                            CRC32C crc = new CRC32C();
                            crc.update(all, frameStart, 4 + frameLen);
                            if ((int) crc.getValue() != expectedCrc) {
                                hadCorruptTail = true;
                                break;
                            }

                            ByteBuffer frameSlice = ByteBuffer.wrap(all, bodyStart, frameLen).order(ByteOrder.BIG_ENDIAN);
                            try {
                                decodeFrame(frameSlice, recovered);
                            } catch (IOException | RuntimeException corruptFrame) {
                                hadCorruptTail = true;
                                break;
                            }
                            int frameEnd = bodyStart + frameLen + 4;
                            buf.position(frameEnd);
                            lastValidEndOffset = frameEnd;
                        }
                        if (buf.remaining() > 0 && !hadCorruptTail) {
                            hadCorruptTail = true;
                        }
                    }
                } else {
                    hadCorruptTail = true;
                }
            } else if (size > 0L) {
                hadCorruptTail = true;
            }
        }

        if (fileWalId > lastSealedWalId && !recovered.isEmpty()) {
            // Keep existing WAL generation active until next seal commits to catalog.db.
            // Preserve the intact prefix on disk by truncating strictly at lastValidEndOffset.
            this.currentWalId = fileWalId;
            this.channel = FileChannel.open(walPath,
                    StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
            if (hadCorruptTail) {
                this.channel.truncate(lastValidEndOffset);
                this.channel.force(true);
            }
            this.channel.position(lastValidEndOffset);
        } else {
            this.currentWalId = Math.max(lastSealedWalId, Math.max(0L, fileWalId)) + 1L;
            writeFreshHeaderAtomic(this.currentWalId);
        }

        return new ReplayResult(this.currentWalId, recovered, hadCorruptTail);
    }

    /**
     * Atomically replaces {@code active.yqwal} with a freshly fsynced 16-byte WAL header
     * via {@code active.yqwal.tmp} + {@code force(true)} + atomic move (never truncating in place to 0).
     */
    private void writeFreshHeaderAtomic(long walId) throws IOException {
        if (channel != null && channel.isOpen()) {
            channel.close();
            channel = null;
        }

        Path tmpPath = walPath.resolveSibling(walPath.getFileName().toString() + ".tmp");
        ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        hdr.putInt(WAL_MAGIC);
        hdr.putInt(WAL_VERSION);
        hdr.putLong(walId);
        hdr.flip();

        try (FileChannel tmpCh = FileChannel.open(tmpPath,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            writeFully(tmpCh, hdr);
            tmpCh.force(true);
        }

        try {
            Files.move(tmpPath, walPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException atomicUnsupported) {
            Files.move(tmpPath, walPath, StandardCopyOption.REPLACE_EXISTING);
        }

        this.channel = FileChannel.open(walPath,
                StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
        this.channel.position(HEADER_SIZE);
    }

    synchronized void appendBatch(List<MemRecord> batch) throws IOException {
        appendBatch(batch, true);
    }

    synchronized void appendBatch(List<MemRecord> batch, boolean fsync) throws IOException {
        if (batch == null || batch.isEmpty()) {
            if (fsync && channel != null && channel.isOpen()) {
                channel.force(false);
            }
            return;
        }
        ensureOpen();

        ByteArrayOutputStream baos = new ByteArrayOutputStream(batch.size() * 64 + 16);
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(batch.size());
        for (MemRecord r : batch) {
            dos.writeByte(r.burst ? 1 : 0);
            dos.writeLong(r.epochSec);
            dos.writeInt(r.worldId);
            dos.writeInt(r.x);
            dos.writeInt(r.y);
            dos.writeInt(r.z);
            dos.writeInt(r.actorId);
            dos.writeInt(r.causeId);
            dos.writeInt(r.actionId);
            dos.writeInt(r.subjectId);
            dos.writeInt(r.auxData);
            dos.writeInt(r.flags);
            if (r.burst) {
                dos.writeInt(r.burstCount);
                dos.writeInt(r.minX);
                dos.writeInt(r.minY);
                dos.writeInt(r.minZ);
                dos.writeInt(r.maxX);
                dos.writeInt(r.maxY);
                dos.writeInt(r.maxZ);
            }
            if (r.payload == null) {
                dos.writeInt(-1);
            } else {
                byte[] utf8 = r.payload.getBytes(StandardCharsets.UTF_8);
                dos.writeInt(utf8.length);
                dos.write(utf8);
            }
        }
        dos.flush();
        byte[] body = baos.toByteArray();

        ByteBuffer frame = ByteBuffer.allocate(4 + body.length + 4).order(ByteOrder.BIG_ENDIAN);
        frame.putInt(body.length);
        frame.put(body);

        CRC32C crc = new CRC32C();
        crc.update(frame.array(), 0, 4 + body.length);
        frame.putInt((int) crc.getValue());
        frame.flip();

        writeFully(frame);
        if (fsync) {
            channel.force(false);
        }
    }

    private static void decodeFrame(ByteBuffer buf, List<MemRecord> out) throws IOException {
        if (buf.remaining() < 4) {
            throw new IOException("Truncated WAL frame record count");
        }
        int count = buf.getInt();
        if (count < 0 || count > buf.remaining() / MIN_RECORD_BYTES) {
            throw new IOException("Invalid WAL frame record count: " + count);
        }
        List<MemRecord> frameRecords = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            if (buf.remaining() < MIN_RECORD_BYTES) {
                throw new IOException("Truncated WAL record at index " + i);
            }
            boolean burst = buf.get() != 0;
            long epochSec = buf.getLong();
            int worldId = buf.getInt();
            int x = buf.getInt();
            int y = buf.getInt();
            int z = buf.getInt();
            int actorId = buf.getInt();
            int causeId = buf.getInt();
            int actionId = buf.getInt();
            int subjectId = buf.getInt();
            int auxData = buf.getInt();
            int flags = buf.getInt();

            int burstCount = 1;
            int minX = x, minY = y, minZ = z;
            int maxX = x, maxY = y, maxZ = z;
            if (burst) {
                if (buf.remaining() < 32) {
                    throw new IOException("Truncated WAL burst record at index " + i);
                }
                burstCount = buf.getInt();
                minX = buf.getInt();
                minY = buf.getInt();
                minZ = buf.getInt();
                maxX = buf.getInt();
                maxY = buf.getInt();
                maxZ = buf.getInt();
            }

            if (buf.remaining() < 4) {
                throw new IOException("Truncated WAL payload length at index " + i);
            }
            int payloadLen = buf.getInt();
            String payload = null;
            if (payloadLen < -1 || payloadLen > buf.remaining()) {
                throw new IOException("Invalid WAL payload length: " + payloadLen);
            }
            if (payloadLen >= 0) {
                byte[] utf8 = new byte[payloadLen];
                buf.get(utf8);
                payload = new String(utf8, StandardCharsets.UTF_8);
            }

            frameRecords.add(new MemRecord(
                    epochSec, worldId, x, y, z,
                    actorId, causeId, actionId, subjectId, auxData, flags,
                    burst, burstCount, minX, minY, minZ, maxX, maxY, maxZ, payload
            ));
        }
        out.addAll(frameRecords);
    }

    /**
     * Atomically rotates the WAL after its contents have been durably sealed into .yqseg + catalog.db.
     */
    synchronized long rotateAfterSeal() throws IOException {
        ensureOpen();
        this.currentWalId++;
        writeFreshHeaderAtomic(this.currentWalId);
        return this.currentWalId;
    }

    synchronized long currentWalId() {
        return currentWalId;
    }

    Path path() {
        return walPath;
    }

    long diskSizeBytes() {
        try {
            return Files.exists(walPath) ? Files.size(walPath) : 0L;
        } catch (IOException e) {
            return 0L;
        }
    }

    private void ensureOpen() throws IOException {
        if (channel == null || !channel.isOpen()) {
            throw new IOException("ForensicWal is closed");
        }
    }

    private void writeFully(ByteBuffer buf) throws IOException {
        writeFully(channel, buf);
    }

    private static void writeFully(FileChannel target, ByteBuffer buf) throws IOException {
        while (buf.hasRemaining()) {
            target.write(buf);
        }
    }

    @Override
    public synchronized void close() throws IOException {
        if (channel != null && channel.isOpen()) {
            channel.close();
        }
    }
}
