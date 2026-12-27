package cn.yunqimc.sentinel.forensics;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Fixed 65,536-slot (1 << 16) lock-free MPSC/multi-region-safe primitive ring buffer.
 * <p>
 * Each logical slot uses exactly 32 bytes across parallel primitive arrays (2.0 MiB total),
 * ensuring zero main-thread object allocation on the hot path.
 * High-priority/bypass events receive reserved tail headroom so ambient block storms never
 * crowd out containers, TNT, explosions, or admin commands. Never stalls producers.
 */
public final class ForensicRingBuffer {
    public static final int CAPACITY = 1 << 16; // 65,536 slots
    public static final int MASK = CAPACITY - 1;
    public static final int DEFAULT_BYPASS_RESERVE = 1024;
    public static final int MAX_SIDE_CHANNEL_ENTRIES = 8192;

    /**
     * Optional metadata attached via sparse side-channel only for pre-coalesced bursts (e.g., WorldEdit/Contraption).
     */
    public record BurstSpec(
            int minX,
            int minY,
            int minZ,
            int maxX,
            int maxY,
            int maxZ,
            int burstCount
    ) {
    }

    @FunctionalInterface
    public interface SlotConsumer {
        void accept(
                long sequence,
                int epochSec,
                long packedPos,
                int actorId,
                int causeId,
                int subjectId,
                int auxData,
                short worldActionFlags,
                short subTickMeta,
                String payload,
                BurstSpec burstSpec
        );
    }

    private final int bypassReserve;

    // Vyukov bounded sequence array for lock-free MPSC visibility
    private final AtomicLongArray slotSequence = new AtomicLongArray(CAPACITY);
    private final AtomicLong writeCursor = new AtomicLong(0L);
    private final AtomicLong readCursor = new AtomicLong(0L);
    private final AtomicLong droppedEvents = new AtomicLong(0L);

    // 32 bytes per logical slot across parallel primitive arrays
    private final int[] epochSec = new int[CAPACITY];               // 4B
    private final long[] packedPos = new long[CAPACITY];            // 8B
    private final int[] actorId = new int[CAPACITY];                // 4B
    private final int[] causeId = new int[CAPACITY];                // 4B
    private final int[] subjectId = new int[CAPACITY];              // 4B
    private final int[] auxData = new int[CAPACITY];                // 4B
    private final short[] worldActionFlags = new short[CAPACITY];   // 2B
    private final short[] subTickMeta = new short[CAPACITY];        // 2B

    // Bounded sparse side-channels (zero overhead for normal block events)
    private final ConcurrentHashMap<Long, String> payloadSideChannel = new ConcurrentHashMap<>();
    private final AtomicInteger payloadCount = new AtomicInteger(0);
    private final ConcurrentHashMap<Long, BurstSpec> burstSideChannel = new ConcurrentHashMap<>();
    private final AtomicInteger burstCount = new AtomicInteger(0);

    public ForensicRingBuffer() {
        this(DEFAULT_BYPASS_RESERVE);
    }

    public ForensicRingBuffer(int bypassReserve) {
        if (bypassReserve < 0 || bypassReserve >= CAPACITY) {
            throw new IllegalArgumentException("bypassReserve must be in [0, CAPACITY)");
        }
        this.bypassReserve = bypassReserve;
        for (int i = 0; i < CAPACITY; i++) {
            slotSequence.set(i, i);
        }
    }

    /**
     * Zero-allocation fast path for normal events without string payloads or explicit burst bounds.
     */
    public boolean tryOffer(
            int epochSec,
            long packedPos,
            int actorId,
            int causeId,
            int subjectId,
            int auxData,
            short worldActionFlags,
            short subTickMeta
    ) {
        return tryOffer(epochSec, packedPos, actorId, causeId, subjectId, auxData, worldActionFlags, subTickMeta, null, null);
    }

    /**
     * Non-blocking offer with optional sparse string payload.
     */
    public boolean tryOffer(
            int epochSec,
            long packedPos,
            int actorId,
            int causeId,
            int subjectId,
            int auxData,
            short worldActionFlags,
            short subTickMeta,
            String payload
    ) {
        return tryOffer(epochSec, packedPos, actorId, causeId, subjectId, auxData, worldActionFlags, subTickMeta, payload, null);
    }

    /**
     * Non-blocking lock-free MPSC offer. Drops low-priority ambient events if ring buffer
     * reaches saturation reserve, and drops any event immediately if completely full.
     */
    public boolean tryOffer(
            int epochSec,
            long packedPos,
            int actorId,
            int causeId,
            int subjectId,
            int auxData,
            short worldActionFlags,
            short subTickMeta,
            String payload,
            BurstSpec burstSpec
    ) {
        final boolean bypass = PosPacking.isBypassFlagged(worldActionFlags) || burstSpec != null;
        final long softLimit = bypass ? CAPACITY : (CAPACITY - bypassReserve);

        while (true) {
            long pos = writeCursor.get();
            if ((pos - readCursor.get()) >= softLimit) {
                droppedEvents.incrementAndGet();
                return false;
            }
            int idx = (int) (pos & MASK);
            long seq = slotSequence.get(idx);
            long diff = seq - pos;
            if (diff == 0L) {
                if (writeCursor.compareAndSet(pos, pos + 1L)) {
                    boolean payloadTracked = false;
                    boolean burstTracked = false;
                    short baseWaf = (short) (worldActionFlags & ~(PosPacking.FLAG_HAS_PAYLOAD | PosPacking.FLAG_BURST));
                    try {
                        this.epochSec[idx] = epochSec;
                        this.packedPos[idx] = packedPos;
                        this.actorId[idx] = actorId;
                        this.causeId[idx] = causeId;
                        this.subjectId[idx] = subjectId;
                        this.auxData[idx] = auxData;
                        this.worldActionFlags[idx] = baseWaf;
                        this.subTickMeta[idx] = subTickMeta;

                        short waf = baseWaf;
                        if (payload != null && !payload.isEmpty()) {
                            if (payloadCount.incrementAndGet() <= MAX_SIDE_CHANNEL_ENTRIES) {
                                payloadTracked = true;
                                payloadSideChannel.put(pos, payload);
                                waf = (short) (waf | PosPacking.FLAG_HAS_PAYLOAD);
                            } else {
                                payloadCount.decrementAndGet();
                            }
                        }

                        if (burstSpec != null) {
                            if (burstCount.incrementAndGet() <= MAX_SIDE_CHANNEL_ENTRIES) {
                                burstTracked = true;
                                burstSideChannel.put(pos, burstSpec);
                                waf = (short) (waf | PosPacking.FLAG_BURST);
                            } else {
                                burstCount.decrementAndGet();
                            }
                        }

                        this.worldActionFlags[idx] = waf;
                    } catch (Throwable t) {
                        if (payloadTracked) {
                            payloadSideChannel.remove(pos);
                            payloadCount.decrementAndGet();
                        }
                        if (burstTracked) {
                            burstSideChannel.remove(pos);
                            burstCount.decrementAndGet();
                        }
                        this.worldActionFlags[idx] = baseWaf;
                        throw t;
                    } finally {
                        // Always release publish to single consumer so drainAllPublished can NEVER hang
                        slotSequence.set(idx, pos + 1L);
                    }
                    return true;
                }
            } else if (diff < 0L) {
                // Full
                droppedEvents.incrementAndGet();
                return false;
            } else {
                // Concurrent producer moved writeCursor past pos; retry immediately
                Thread.onSpinWait();
            }
        }
    }

    /**
     * Drains up to {@code maxItems} published slots on the single consumer thread.
     *
     * @return number of drained slots
     */
    public int drain(SlotConsumer consumer, int maxItems) {
        int drained = 0;
        long pos = readCursor.get();

        while (drained < maxItems) {
            int idx = (int) (pos & MASK);
            long seq = slotSequence.get(idx);
            long diff = seq - (pos + 1L);
            if (diff < 0L) {
                break; // Empty or producer still publishing this slot
            }

            int evEpoch = this.epochSec[idx];
            long evPos = this.packedPos[idx];
            int evActor = this.actorId[idx];
            int evCause = this.causeId[idx];
            int evSubject = this.subjectId[idx];
            int evAux = this.auxData[idx];
            short evWaf = this.worldActionFlags[idx];
            short evSubTick = this.subTickMeta[idx];

            String payload = null;
            if (PosPacking.hasPayloadFlag(evWaf)) {
                payload = payloadSideChannel.remove(pos);
                if (payload != null) {
                    payloadCount.decrementAndGet();
                }
            }

            BurstSpec burstSpec = null;
            if (PosPacking.isBurstFlagged(evWaf)) {
                burstSpec = burstSideChannel.remove(pos);
                if (burstSpec != null) {
                    burstCount.decrementAndGet();
                }
            }

            // Release slot back to producers BEFORE advancing readCursor visibility
            slotSequence.set(idx, pos + CAPACITY);
            pos++;
            readCursor.lazySet(pos);

            consumer.accept(pos - 1L, evEpoch, evPos, evActor, evCause, evSubject, evAux, evWaf, evSubTick, payload, burstSpec);
            drained++;
        }
        return drained;
    }

    /**
     * Drains all slots published up to the current writeCursor (waits briefly for any in-flight producers).
     */
    public int drainAllPublished(SlotConsumer consumer) {
        long target = writeCursor.get();
        int total = 0;
        while (readCursor.get() < target) {
            int n = drain(consumer, 4096);
            total += n;
            if (n == 0) {
                Thread.onSpinWait();
            }
        }
        return total;
    }

    public int size() {
        long diff = writeCursor.get() - readCursor.get();
        return (int) Math.max(0L, Math.min(CAPACITY, diff));
    }

    public long writeSequence() {
        return writeCursor.get();
    }

    public long readSequence() {
        return readCursor.get();
    }

    public long droppedEvents() {
        return droppedEvents.get();
    }

    public int bypassReserve() {
        return bypassReserve;
    }
}
