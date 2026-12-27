package cn.yunqimc.sentinel.api.model;

import java.util.Map;

public record SignedTreeHead(
        String origin,
        long treeSize,
        String rootHashHex,
        long timestampEpochSec,
        String hubSignature,
        Map<String, String> witnessSignatures
) {}
