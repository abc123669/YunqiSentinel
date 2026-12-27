package cn.yunqimc.sentinel.forensics;

/**
 * Operational statistics snapshot for {@link ForensicEngine}.
 */
public record ForensicStats(
        long totalEventsLogged,
        long totalLogicalEvents,
        long activeMemTableEvents,
        int segmentCount,
        long totalDiskBytes,
        double bytesPerLogicalEvent,
        long droppedEvents,
        int retentionDays
) {
}
