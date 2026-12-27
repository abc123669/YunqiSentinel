package cn.yunqimc.sentinel.api.model;

import java.util.List;

/**
 * Public, pull-only, Ed25519-signed risk intelligence snapshot distributed by a YunqiSentinel Hub
 * ({@code GET /api/v1/intel/feed}).
 *
 * <p>Allows new servers to receive cryptographically authenticated risk intelligence out of the box
 * with zero invite codes, zero embedded secrets, and zero player or server data uploaded.
 */
public record SignedIntelFeed(
        int schemaVersion,
        String origin,
        String hubKeyId,
        String hubName,
        String hubPublicKeyBase64,
        long generatedAtEpochSec,
        long expiresAtEpochSec,
        long auditTreeSize,
        String auditRootHashHex,
        int entryCount,
        String entriesSha256,
        List<IntelFeedEntry> entries,
        String hubSignature
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public SignedIntelFeed {
        origin = (origin == null) ? "" : origin.trim();
        hubKeyId = (hubKeyId == null) ? "" : hubKeyId.trim();
        hubName = (hubName == null) ? "" : hubName.trim();
        hubPublicKeyBase64 = (hubPublicKeyBase64 == null) ? "" : hubPublicKeyBase64.trim();
        auditRootHashHex = (auditRootHashHex == null) ? "" : auditRootHashHex.trim().toLowerCase(java.util.Locale.ROOT);
        entriesSha256 = (entriesSha256 == null) ? "" : entriesSha256.trim().toLowerCase(java.util.Locale.ROOT);
        entries = (entries == null) ? List.of() : List.copyOf(entries);
        hubSignature = (hubSignature == null) ? "" : hubSignature.trim();
    }
}
