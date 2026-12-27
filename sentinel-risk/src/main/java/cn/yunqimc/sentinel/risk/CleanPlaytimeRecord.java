package cn.yunqimc.sentinel.risk;

import java.util.Objects;

/**
 * Clean playtime observation on a specific UTC epoch day for positive trust recovery.
 *
 * <p>Multiple records falling on the same {@code epochDay} are subject to a global
 * 2.0-hour daily cap so simultaneous logins or AFK farms cannot accelerate recovery.
 */
public record CleanPlaytimeRecord(
        String serverKeyId,
        long epochDay,
        double hoursPlayed,
        double serverCredibility
) {
    public static final long SECONDS_PER_DAY = 86_400L;

    public CleanPlaytimeRecord {
        Objects.requireNonNull(serverKeyId, "serverKeyId");
        serverKeyId = serverKeyId.trim();
        if (!Double.isFinite(hoursPlayed) || hoursPlayed < 0.0) {
            hoursPlayed = 0.0;
        }
        if (!Double.isFinite(serverCredibility)) {
            serverCredibility = 0.0;
        } else {
            serverCredibility = Math.max(0.0, Math.min(1.0, serverCredibility));
        }
    }

    /**
     * Creates a record using a Unix timestamp in seconds, floored to its UTC epoch day.
     */
    public static CleanPlaytimeRecord forEpochSec(
            String serverKeyId,
            long timestampEpochSec,
            double hoursPlayed,
            double serverCredibility
    ) {
        return new CleanPlaytimeRecord(
                serverKeyId,
                Math.floorDiv(timestampEpochSec, SECONDS_PER_DAY),
                hoursPlayed,
                serverCredibility
        );
    }
}
