package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.IntelFeedEntry;
import cn.yunqimc.sentinel.api.model.SignedIntelFeed;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Cryptographic signing and strict verification for Hub-issued {@link SignedIntelFeed} snapshots
 * under domain separator {@value #INTEL_FEED_DOMAIN} and RFC 8785 JCS canonicalization.
 */
public final class IntelFeedCrypto {
    public static final String INTEL_FEED_DOMAIN = "YS-INTEL-FEED-V1";
    public static final long MAX_FUTURE_SKEW_SEC = 300L;

    private IntelFeedCrypto() {}

    public record VerificationResult(
            boolean valid,
            boolean expired,
            String reason,
            PublicKey verifiedHubPublicKey,
            String feedSha256
    ) {
        public static VerificationResult ok(PublicKey key, String feedSha256, boolean expired) {
            return new VerificationResult(true, expired, expired ? "EXPIRED_STALE" : "OK", key, feedSha256);
        }

        public static VerificationResult invalid(String reason, String feedSha256) {
            return new VerificationResult(false, false, reason, null, feedSha256);
        }
    }

    /**
     * Deterministically sorts federatable entries by {@code identity.canonicalKey()} and computes
     * the SHA-256 hex digest of their RFC 8785 canonical JSON array.
     */
    public static String computeEntriesSha256(List<IntelFeedEntry> entries) {
        List<IntelFeedEntry> safe = (entries == null) ? List.of() : entries;
        return CryptoUtils.sha256Hex(CanonicalJson.canonicalizeUtf8(safe));
    }

    /**
     * Creates and signs a {@link SignedIntelFeed} with the Hub's Ed25519 private key.
     * Filters out any non-federatable ({@code OFFLINE_LOCAL}) entries defensively and sorts
     * entries deterministically by canonical player key.
     */
    public static SignedIntelFeed signFeed(
            PrivateKey hubPrivateKey,
            PublicKey hubPublicKey,
            String origin,
            String hubKeyId,
            String hubName,
            long generatedAtEpochSec,
            long expiresAtEpochSec,
            long auditTreeSize,
            String auditRootHashHex,
            List<IntelFeedEntry> rawEntries
    ) {
        Objects.requireNonNull(hubPrivateKey, "hubPrivateKey");
        Objects.requireNonNull(hubPublicKey, "hubPublicKey");

        List<IntelFeedEntry> sorted = new ArrayList<>();
        if (rawEntries != null) {
            for (IntelFeedEntry e : rawEntries) {
                if (e != null && e.identity() != null && e.identity().isFederatable()) {
                    sorted.add(e);
                }
            }
        }
        sorted.sort(Comparator.comparing(e -> e.identity().canonicalKey()));

        String entriesSha = computeEntriesSha256(sorted);
        String pubB64 = Ed25519KeyManager.encodePublicKeyBase64(hubPublicKey);

        SignedIntelFeed unsigned = new SignedIntelFeed(
                SignedIntelFeed.CURRENT_SCHEMA_VERSION,
                origin,
                hubKeyId,
                hubName,
                pubB64,
                generatedAtEpochSec,
                Math.max(generatedAtEpochSec, expiresAtEpochSec),
                auditTreeSize,
                auditRootHashHex,
                sorted.size(),
                entriesSha,
                sorted,
                ""
        );

        byte[] signableBytes = canonicalSignableBytes(unsigned);
        String signature = Ed25519KeyManager.sign(hubPrivateKey, INTEL_FEED_DOMAIN, signableBytes);

        return new SignedIntelFeed(
                unsigned.schemaVersion(),
                unsigned.origin(),
                unsigned.hubKeyId(),
                unsigned.hubName(),
                unsigned.hubPublicKeyBase64(),
                unsigned.generatedAtEpochSec(),
                unsigned.expiresAtEpochSec(),
                unsigned.auditTreeSize(),
                unsigned.auditRootHashHex(),
                unsigned.entryCount(),
                unsigned.entriesSha256(),
                unsigned.entries(),
                signature
        );
    }

    /**
     * Verifies a {@link SignedIntelFeed} snapshot:
     * <ol>
     *   <li>Validates schema version, metadata bounds, and SHA-256 hex formats.</li>
     *   <li>Decodes {@code hubPublicKeyBase64}, checks {@code hubKeyId == deriveKeyId(pub, "hub")},
     *       and enforces exact match against {@code expectedHubPublicKey} if pinned.</li>
     *   <li>Enforces that every entry is federatable (never {@code OFFLINE_LOCAL}), checks
     *       {@code entryCount == entries.size()}, and verifies {@code entriesSha256}.</li>
     *   <li>Verifies Ed25519 {@code hubSignature} over RFC 8785 canonical JSON under
     *       {@value #INTEL_FEED_DOMAIN}.</li>
     *   <li>Checks freshness against {@code nowEpochSec} (rejects future timestamps beyond skew,
     *       and rejects expired feeds unless {@code allowExpiredCache} is {@code true}).</li>
     * </ol>
     */
    public static VerificationResult verifyFeed(
            SignedIntelFeed feed,
            PublicKey expectedHubPublicKey,
            long nowEpochSec,
            boolean allowExpiredCache
    ) {
        if (feed == null) {
            return VerificationResult.invalid("Feed is null", "");
        }
        String feedSha = computeFeedSha256(feed);

        if (feed.schemaVersion() != SignedIntelFeed.CURRENT_SCHEMA_VERSION) {
            return VerificationResult.invalid("Unsupported schemaVersion: " + feed.schemaVersion(), feedSha);
        }
        if (feed.origin().isEmpty() || feed.hubKeyId().isEmpty() || feed.hubPublicKeyBase64().isEmpty()) {
            return VerificationResult.invalid("Missing required Hub identity metadata in feed", feedSha);
        }
        if (feed.hubSignature().isEmpty()) {
            return VerificationResult.invalid("Missing hubSignature", feedSha);
        }
        if (feed.generatedAtEpochSec() <= 0L || feed.expiresAtEpochSec() < feed.generatedAtEpochSec()) {
            return VerificationResult.invalid("Invalid feed timestamps", feedSha);
        }
        if (feed.generatedAtEpochSec() > nowEpochSec + MAX_FUTURE_SKEW_SEC) {
            return VerificationResult.invalid("Feed generatedAtEpochSec is too far in the future", feedSha);
        }
        if (feed.auditTreeSize() < 0L || feed.auditRootHashHex().length() != 64) {
            return VerificationResult.invalid("Invalid audit tree metadata in feed", feedSha);
        }

        PublicKey embeddedPub;
        try {
            embeddedPub = Ed25519KeyManager.decodePublicKeyBase64(feed.hubPublicKeyBase64());
        } catch (RuntimeException e) {
            return VerificationResult.invalid("Invalid hubPublicKeyBase64: " + e.getMessage(), feedSha);
        }

        String derivedKeyId = Ed25519KeyManager.deriveKeyId(embeddedPub, "hub");
        if (!CryptoUtils.constantTimeEquals(derivedKeyId, feed.hubKeyId())) {
            return VerificationResult.invalid(
                    "hubKeyId does not match hubPublicKeyBase64 fingerprint (expected " + derivedKeyId + ")",
                    feedSha
            );
        }

        if (expectedHubPublicKey != null) {
            byte[] expectedRaw = Ed25519KeyManager.extractRawPublicKey(expectedHubPublicKey);
            byte[] embeddedRaw = Ed25519KeyManager.extractRawPublicKey(embeddedPub);
            if (!CryptoUtils.constantTimeEquals(expectedRaw, embeddedRaw)) {
                return VerificationResult.invalid("Hub public key mismatch against pinned trust anchor", feedSha);
            }
        }

        List<IntelFeedEntry> entries = feed.entries();
        if (feed.entryCount() != entries.size()) {
            return VerificationResult.invalid(
                    "entryCount mismatch (declared=" + feed.entryCount() + ", actual=" + entries.size() + ")",
                    feedSha
            );
        }
        for (int i = 0; i < entries.size(); i++) {
            IntelFeedEntry entry = entries.get(i);
            if (entry == null || entry.identity() == null || !entry.identity().isFederatable()) {
                return VerificationResult.invalid("Non-federatable or null entry at index " + i, feedSha);
            }
        }

        String recomputedEntriesSha = computeEntriesSha256(entries);
        if (!CryptoUtils.constantTimeEquals(recomputedEntriesSha, feed.entriesSha256().toLowerCase(Locale.ROOT))) {
            return VerificationResult.invalid("entriesSha256 digest mismatch", feedSha);
        }

        PublicKey verifyKey = (expectedHubPublicKey != null) ? expectedHubPublicKey : embeddedPub;
        byte[] signableBytes = canonicalSignableBytes(feed);
        if (!Ed25519KeyManager.verify(verifyKey, INTEL_FEED_DOMAIN, signableBytes, feed.hubSignature())) {
            return VerificationResult.invalid("Invalid Ed25519 hubSignature", feedSha);
        }

        boolean expired = nowEpochSec > feed.expiresAtEpochSec();
        if (expired && !allowExpiredCache) {
            return VerificationResult.invalid("Signed intel feed has expired", feedSha);
        }
        return VerificationResult.ok(verifyKey, feedSha, expired);
    }

    public static String computeFeedSha256(SignedIntelFeed feed) {
        Objects.requireNonNull(feed, "feed");
        return CryptoUtils.sha256Hex(CanonicalJson.canonicalizeUtf8(feed));
    }

    public static byte[] canonicalSignableBytes(SignedIntelFeed feed) {
        JsonElement tree = SentinelGson.compact().toJsonTree(feed);
        JsonObject obj = tree.getAsJsonObject();
        obj.remove("hubSignature");
        return CanonicalJson.canonicalizeElement(obj).getBytes(StandardCharsets.UTF_8);
    }
}
