package cn.yunqimc.sentinel.api.model;

import java.util.List;

public record EvidenceArtifact(
        String id,
        String mediaType,
        String sha256Hex,
        long sizeBytes,
        List<String> redactedFields,
        String contentJson
) {}
