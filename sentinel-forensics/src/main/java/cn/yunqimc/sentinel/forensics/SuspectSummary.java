package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicRecord;

import java.util.List;
import java.util.Map;

/**
 * Aggregated nearby suspect summary powering the 15-30 day no-screenshot {@code /report here} flow.
 */
public record SuspectSummary(
        String actorId,
        String actorName,
        ActorKind actorKind,
        String causeName,
        int totalEvents,
        Map<ForensicAction, Integer> actionBreakdown,
        long firstEpochSec,
        long lastEpochSec,
        int sampleX,
        int sampleY,
        int sampleZ,
        List<ForensicRecord> sampleRecords
) {
}
