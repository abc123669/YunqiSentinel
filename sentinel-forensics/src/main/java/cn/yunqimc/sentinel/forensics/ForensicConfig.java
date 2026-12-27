package cn.yunqimc.sentinel.forensics;

import java.time.Clock;
import java.util.Objects;

/**
 * Configuration for {@link ForensicEngine}.
 */
public record ForensicConfig(
        int retentionDays,
        int sealIntervalSeconds,
        int sealRecordThreshold,
        int coalescerWindowSeconds,
        int playerBurstThreshold,
        int walFlushIntervalMillis,
        int walFlushBatchSize,
        int taintMaxEntries,
        int taintTtlSeconds,
        Clock clock
) {
    public ForensicConfig {
        if (retentionDays <= 0) throw new IllegalArgumentException("retentionDays must be > 0");
        if (sealIntervalSeconds <= 0) throw new IllegalArgumentException("sealIntervalSeconds must be > 0");
        if (sealRecordThreshold <= 0) throw new IllegalArgumentException("sealRecordThreshold must be > 0");
        if (coalescerWindowSeconds <= 0) throw new IllegalArgumentException("coalescerWindowSeconds must be > 0");
        if (playerBurstThreshold < 2) throw new IllegalArgumentException("playerBurstThreshold must be >= 2");
        if (walFlushIntervalMillis <= 0) throw new IllegalArgumentException("walFlushIntervalMillis must be > 0");
        if (walFlushBatchSize <= 0) throw new IllegalArgumentException("walFlushBatchSize must be > 0");
        if (taintMaxEntries <= 0) throw new IllegalArgumentException("taintMaxEntries must be > 0");
        if (taintTtlSeconds <= 0) throw new IllegalArgumentException("taintTtlSeconds must be > 0");
        Objects.requireNonNull(clock, "clock");
    }

    public static ForensicConfig defaults() {
        return new ForensicConfig(
                30,
                3600,
                250_000,
                BurstCoalescer.DEFAULT_WINDOW_SECONDS,
                BurstCoalescer.DEFAULT_PLAYER_BURST_THRESHOLD,
                250,
                512,
                CausalTaintTracker.DEFAULT_MAX_ENTRIES,
                CausalTaintTracker.DEFAULT_TTL_SECONDS,
                Clock.systemUTC()
        );
    }

    public ForensicConfig withRetentionDays(int days) {
        return new ForensicConfig(
                days, sealIntervalSeconds, sealRecordThreshold, coalescerWindowSeconds,
                playerBurstThreshold, walFlushIntervalMillis, walFlushBatchSize,
                taintMaxEntries, taintTtlSeconds, clock
        );
    }

    public ForensicConfig withClock(Clock customClock) {
        return new ForensicConfig(
                retentionDays, sealIntervalSeconds, sealRecordThreshold, coalescerWindowSeconds,
                playerBurstThreshold, walFlushIntervalMillis, walFlushBatchSize,
                taintMaxEntries, taintTtlSeconds, customClock
        );
    }

    public ForensicConfig withSealRecordThreshold(int threshold) {
        return new ForensicConfig(
                retentionDays, sealIntervalSeconds, threshold, coalescerWindowSeconds,
                playerBurstThreshold, walFlushIntervalMillis, walFlushBatchSize,
                taintMaxEntries, taintTtlSeconds, clock
        );
    }
}
