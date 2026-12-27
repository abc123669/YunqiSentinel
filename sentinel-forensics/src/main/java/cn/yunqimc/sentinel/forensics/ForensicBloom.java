package cn.yunqimc.sentinel.forensics;

import java.util.Arrays;

/**
 * Lightweight 64-bit per-block and 1024-bit per-segment Bloom filters for actor/cause pruning.
 */
public final class ForensicBloom {
    public static final int SEGMENT_BLOOM_BYTES = 128; // 1024 bits
    public static final int SEGMENT_BLOOM_BITS = SEGMENT_BLOOM_BYTES * 8;

    private ForensicBloom() {
    }

    /**
     * Computes the 2-bit mask in a 64-bit block Bloom filter for a given interned actor ID.
     */
    public static long blockActorMask64(int actorId) {
        if (actorId <= 0) {
            return 0L;
        }
        int h1 = mix32(actorId);
        int h2 = mix32(h1 ^ 0x9E3779B9);
        return (1L << (h1 & 63)) | (1L << (h2 & 63));
    }

    public static boolean blockMayContain(long blockBloom64, int actorId) {
        long mask = blockActorMask64(actorId);
        return mask != 0L && (blockBloom64 & mask) == mask;
    }

    public static boolean blockMayContainAny(long blockBloom64, int[] actorIds) {
        for (int id : actorIds) {
            if (blockMayContain(blockBloom64, id)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Allocates a new zeroed 1024-bit segment Bloom filter.
     */
    public static byte[] newSegmentBloom1024() {
        return new byte[SEGMENT_BLOOM_BYTES];
    }

    /**
     * Inserts an interned actor ID into a 1024-bit segment Bloom filter (k = 4 probes).
     */
    public static void addSegmentActor1024(byte[] bloom128, int actorId) {
        if (actorId <= 0 || bloom128 == null || bloom128.length != SEGMENT_BLOOM_BYTES) {
            return;
        }
        int h1 = mix32(actorId);
        int h2 = mix32(h1 ^ 0x9E3779B9);
        int h3 = mix32(h2 ^ 0x85EBCA6B);
        int h4 = mix32(h3 ^ 0xC2B2AE35);
        setBit(bloom128, h1 & 1023);
        setBit(bloom128, h2 & 1023);
        setBit(bloom128, h3 & 1023);
        setBit(bloom128, h4 & 1023);
    }

    public static boolean segmentMayContain(byte[] bloom128, int actorId) {
        if (actorId <= 0 || bloom128 == null || bloom128.length != SEGMENT_BLOOM_BYTES) {
            return true;
        }
        int h1 = mix32(actorId);
        int h2 = mix32(h1 ^ 0x9E3779B9);
        int h3 = mix32(h2 ^ 0x85EBCA6B);
        int h4 = mix32(h3 ^ 0xC2B2AE35);
        return getBit(bloom128, h1 & 1023)
                && getBit(bloom128, h2 & 1023)
                && getBit(bloom128, h3 & 1023)
                && getBit(bloom128, h4 & 1023);
    }

    public static boolean segmentMayContainAny(byte[] bloom128, int[] actorIds) {
        for (int id : actorIds) {
            if (segmentMayContain(bloom128, id)) {
                return true;
            }
        }
        return false;
    }

    public static byte[] copyOf(byte[] bloom128) {
        return bloom128 == null ? new byte[SEGMENT_BLOOM_BYTES] : Arrays.copyOf(bloom128, SEGMENT_BLOOM_BYTES);
    }

    private static void setBit(byte[] bloom, int bitIndex) {
        bloom[bitIndex >>> 3] |= (byte) (1 << (bitIndex & 7));
    }

    private static boolean getBit(byte[] bloom, int bitIndex) {
        return (bloom[bitIndex >>> 3] & (1 << (bitIndex & 7))) != 0;
    }

    private static int mix32(int x) {
        x ^= (x >>> 16);
        x *= 0x85EBCA6B;
        x ^= (x >>> 13);
        x *= 0xC2B2AE35;
        x ^= (x >>> 16);
        return x;
    }
}
