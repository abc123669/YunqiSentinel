package cn.yunqimc.sentinel.forensics;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

/**
 * Bit-packing utilities for coordinates, SuperChunks, world/action/flag headers, and varint codecs.
 */
public final class PosPacking {
    // 4-bit flags stored inside worldActionFlags (bits 0..3)
    public static final int FLAG_NONE = 0;
    public static final int FLAG_BYPASS_COALESCE = 1 << 0;
    public static final int FLAG_CROSS_CLAIM = 1 << 1;
    public static final int FLAG_HAS_PAYLOAD = 1 << 2;
    public static final int FLAG_BURST = 1 << 3;

    public static final int MIN_XZ = -(1 << 25);      // -33,554,432
    public static final int MAX_XZ = (1 << 25) - 1;   // +33,554,431
    public static final int MIN_Y = -(1 << 11);       // -2,048
    public static final int MAX_Y = (1 << 11) - 1;    // +2,047

    private PosPacking() {
    }

    /**
     * Packs (x, y, z) into a 64-bit long: 26-bit signed x | 12-bit signed y | 26-bit signed z.
     */
    public static long packPos(int x, int y, int z) {
        int cx = clamp(x, MIN_XZ, MAX_XZ);
        int cy = clamp(y, MIN_Y, MAX_Y);
        int cz = clamp(z, MIN_XZ, MAX_XZ);
        return (((long) cx & 0x3FFFFFFL) << 38)
                | (((long) cy & 0xFFFL) << 26)
                | ((long) cz & 0x3FFFFFFL);
    }

    public static int unpackX(long packedPos) {
        return (int) (packedPos >> 38);
    }

    public static int unpackY(long packedPos) {
        return (int) ((packedPos << 26) >> 52);
    }

    public static int unpackZ(long packedPos) {
        return (int) ((packedPos << 38) >> 38);
    }

    /**
     * SuperChunk X coordinate (64x64 blocks = chunkX >> 2 = x >> 6).
     */
    public static int superChunkX(int x) {
        return x >> 6;
    }

    /**
     * SuperChunk Z coordinate (64x64 blocks = chunkZ >> 2 = z >> 6).
     */
    public static int superChunkZ(int z) {
        return z >> 6;
    }

    /**
     * Packs block position within its SuperChunk into 24 bits: 6-bit localX | 12-bit localY | 6-bit localZ.
     */
    public static int packLocalPos(int x, int y, int z) {
        int cy = clamp(y, MIN_Y, MAX_Y);
        return ((x & 0x3F) << 18) | ((cy & 0xFFF) << 6) | (z & 0x3F);
    }

    public static int unpackLocalX(int scX, int localPos) {
        return (scX << 6) | ((localPos >>> 18) & 0x3F);
    }

    public static int unpackLocalY(int localPos) {
        return (localPos << 14) >> 20;
    }

    public static int unpackLocalZ(int scZ, int localPos) {
        return (scZ << 6) | (localPos & 0x3F);
    }

    /**
     * Packs worldId (6b) | actionId (6b) | flags (4b) into a 16-bit short.
     */
    public static short packWorldActionFlags(int worldId, int actionId, int flags) {
        return (short) (((worldId & 0x3F) << 10)
                | ((actionId & 0x3F) << 4)
                | (flags & 0x0F));
    }

    public static int unpackWorldId(short waf) {
        return (waf >>> 10) & 0x3F;
    }

    public static int unpackActionId(short waf) {
        return (waf >>> 4) & 0x3F;
    }

    public static int unpackFlags(short waf) {
        return waf & 0x0F;
    }

    public static boolean isBypassFlagged(short waf) {
        int flags = unpackFlags(waf);
        return (flags & (FLAG_BYPASS_COALESCE | FLAG_CROSS_CLAIM)) != 0;
    }

    public static boolean isBurstFlagged(short waf) {
        return (unpackFlags(waf) & FLAG_BURST) != 0;
    }

    public static boolean hasPayloadFlag(short waf) {
        return (unpackFlags(waf) & FLAG_HAS_PAYLOAD) != 0;
    }

    public static long unsignedEpoch(int epochSec) {
        return Integer.toUnsignedLong(epochSec);
    }

    public static int encodeZigZag32(int value) {
        return (value << 1) ^ (value >> 31);
    }

    public static int decodeZigZag32(int encoded) {
        return (encoded >>> 1) ^ -(encoded & 1);
    }

    public static void writeUVarInt(ByteArrayOutputStream out, int value) {
        int v = value;
        while ((v & ~0x7F) != 0) {
            out.write((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        out.write(v);
    }

    public static void writeSVarInt(ByteArrayOutputStream out, int value) {
        writeUVarInt(out, encodeZigZag32(value));
    }

    public static int readUVarInt(ByteBuffer buf) {
        int result = 0;
        int shift = 0;
        while (shift < 35) {
            int b = buf.get() & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        throw new IllegalArgumentException("Malformed varint: exceeded 5 bytes");
    }

    public static int readSVarInt(ByteBuffer buf) {
        return decodeZigZag32(readUVarInt(buf));
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
