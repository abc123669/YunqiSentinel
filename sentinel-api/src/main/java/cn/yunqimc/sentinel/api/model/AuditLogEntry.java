package cn.yunqimc.sentinel.api.model;

public record AuditLogEntry(
        long seq,
        String prevEntryHash,
        String entryHash,
        String actorKeyId,
        String eventType,
        String subjectHash,
        String payloadJson,
        long timestampEpochSec,
        String actorSignature
) {}
