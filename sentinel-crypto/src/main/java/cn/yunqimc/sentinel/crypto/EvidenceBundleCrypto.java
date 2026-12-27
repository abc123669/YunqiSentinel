package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Cryptographic creation, RFC 9162 Merkle-root binding, Ed25519 signing, and full tamper-detection
 * verification for {@link EvidenceBundle} and {@link EvidenceArtifact}.
 */
public final class EvidenceBundleCrypto {
    public static final String EVIDENCE_DOMAIN = "YS-EVIDENCE-V1";

    private EvidenceBundleCrypto() {}

    /**
     * Outcome of verifying an {@link EvidenceBundle}.
     */
    public record VerificationResult(
            boolean valid,
            String reason,
            String bundleSha256
    ) {
        public static VerificationResult ok(String bundleSha256) {
            return new VerificationResult(true, "OK", bundleSha256);
        }

        public static VerificationResult invalid(String reason, String bundleSha256) {
            return new VerificationResult(false, reason, bundleSha256);
        }
    }

    /**
     * Creates an {@link EvidenceArtifact} with computed SHA-256 hex digest and exact UTF-8 byte length.
     */
    public static EvidenceArtifact createArtifact(
            String id,
            String mediaType,
            List<String> redactedFields,
            String contentJson
    ) {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("Artifact id must not be blank");
        }
        if (mediaType == null || mediaType.isBlank()) {
            throw new IllegalArgumentException("Artifact mediaType must not be blank");
        }
        String safeContent = (contentJson == null) ? "" : contentJson;
        byte[] utf8 = safeContent.getBytes(StandardCharsets.UTF_8);
        String sha256Hex = CryptoUtils.sha256Hex(utf8);
        List<String> safeRedacted = (redactedFields == null) ? List.of() : List.copyOf(redactedFields);
        return new EvidenceArtifact(id, mediaType, sha256Hex, utf8.length, safeRedacted, safeContent);
    }

    /**
     * Computes the RFC 9162 domain-separated Merkle root over the artifacts' raw UTF-8 content bytes:
     * {@code 0x00} leaf hashes, {@code 0x01} interior nodes, and {@code SHA-256("")} for an empty list.
     */
    public static String computeArtifactMerkleRoot(List<EvidenceArtifact> artifacts) {
        if (artifacts == null || artifacts.isEmpty()) {
            return CryptoUtils.EMPTY_SHA256_HEX;
        }
        List<byte[]> leafHashes = new ArrayList<>(artifacts.size());
        for (EvidenceArtifact artifact : artifacts) {
            Objects.requireNonNull(artifact, "artifact");
            String content = (artifact.contentJson() == null) ? "" : artifact.contentJson();
            leafHashes.add(CryptoUtils.merkleLeaf(content.getBytes(StandardCharsets.UTF_8)));
        }
        return CryptoUtils.toHex(computeRfc9162Root(leafHashes, 0, leafHashes.size()));
    }

    /**
     * Computes {@code artifactMerkleRoot} and signs the canonical JCS representation of {@code unsigned}
     * (with {@code serverSignature} omitted) under domain {@value #EVIDENCE_DOMAIN}.
     */
    public static EvidenceBundle signBundle(PrivateKey serverPrivateKey, EvidenceBundle unsigned) {
        Objects.requireNonNull(serverPrivateKey, "serverPrivateKey");
        Objects.requireNonNull(unsigned, "unsigned");

        List<EvidenceArtifact> artifacts = (unsigned.artifacts() == null)
                ? List.of()
                : List.copyOf(unsigned.artifacts());

        // Guard against accidentally signing corrupt or unhashed artifacts.
        for (int i = 0; i < artifacts.size(); i++) {
            EvidenceArtifact artifact = artifacts.get(i);
            if (artifact == null) {
                throw new IllegalArgumentException("Artifact at index " + i + " is null");
            }
            String content = (artifact.contentJson() == null) ? "" : artifact.contentJson();
            byte[] utf8 = content.getBytes(StandardCharsets.UTF_8);
            if (artifact.sizeBytes() != utf8.length) {
                throw new IllegalArgumentException("Artifact sizeBytes mismatch for id=" + artifact.id());
            }
            String expectedSha = CryptoUtils.sha256Hex(utf8);
            if (artifact.sha256Hex() == null
                    || !CryptoUtils.constantTimeEquals(expectedSha, artifact.sha256Hex().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("Artifact sha256Hex mismatch for id=" + artifact.id());
            }
        }

        String merkleRoot = computeArtifactMerkleRoot(artifacts);
        String version = (unsigned.bundleVersion() == null || unsigned.bundleVersion().isBlank())
                ? EvidenceBundle.CURRENT_VERSION
                : unsigned.bundleVersion();

        EvidenceBundle toSign = new EvidenceBundle(
                version,
                unsigned.bundleId(),
                unsigned.serverKeyId(),
                unsigned.prevServerBundleSha256(),
                unsigned.createdAtEpochSec(),
                unsigned.subject(),
                unsigned.category(),
                unsigned.proposedSeverity(),
                unsigned.evidenceTier(),
                unsigned.windowStartEpochSec(),
                unsigned.windowEndEpochSec(),
                unsigned.targetIsPrivileged(),
                unsigned.summary(),
                artifacts,
                merkleRoot,
                null
        );

        byte[] signableBytes = canonicalSignableBytes(toSign);
        String signature = Ed25519KeyManager.sign(serverPrivateKey, EVIDENCE_DOMAIN, signableBytes);

        return new EvidenceBundle(
                toSign.bundleVersion(),
                toSign.bundleId(),
                toSign.serverKeyId(),
                toSign.prevServerBundleSha256(),
                toSign.createdAtEpochSec(),
                toSign.subject(),
                toSign.category(),
                toSign.proposedSeverity(),
                toSign.evidenceTier(),
                toSign.windowStartEpochSec(),
                toSign.windowEndEpochSec(),
                toSign.targetIsPrivileged(),
                toSign.summary(),
                toSign.artifacts(),
                toSign.artifactMerkleRoot(),
                signature
        );
    }

    /**
     * Verifies every artifact's size and SHA-256 digest, recomputes {@code artifactMerkleRoot},
     * and verifies the Ed25519 {@code serverSignature} over the canonical JCS body.
     */
    public static VerificationResult verifyBundle(EvidenceBundle bundle, PublicKey serverPublicKey) {
        if (bundle == null) {
            return VerificationResult.invalid("Bundle is null", "");
        }
        String bundleSha256 = computeBundleSha256(bundle);
        if (serverPublicKey == null) {
            return VerificationResult.invalid("Server public key is null", bundleSha256);
        }
        if (bundle.serverSignature() == null || bundle.serverSignature().isBlank()) {
            return VerificationResult.invalid("Missing serverSignature", bundleSha256);
        }
        if (bundle.artifactMerkleRoot() == null || bundle.artifactMerkleRoot().isBlank()) {
            return VerificationResult.invalid("Missing artifactMerkleRoot", bundleSha256);
        }

        List<EvidenceArtifact> artifacts = (bundle.artifacts() == null) ? List.of() : bundle.artifacts();
        for (int i = 0; i < artifacts.size(); i++) {
            EvidenceArtifact artifact = artifacts.get(i);
            if (artifact == null) {
                return VerificationResult.invalid("Null artifact at index " + i, bundleSha256);
            }
            if (artifact.contentJson() == null) {
                return VerificationResult.invalid("Null contentJson for artifact " + artifact.id(), bundleSha256);
            }
            byte[] utf8 = artifact.contentJson().getBytes(StandardCharsets.UTF_8);
            if (artifact.sizeBytes() != utf8.length) {
                return VerificationResult.invalid(
                        "Artifact byte length mismatch for id=" + artifact.id()
                                + " (declared=" + artifact.sizeBytes() + ", actual=" + utf8.length + ")",
                        bundleSha256
                );
            }
            String actualSha = CryptoUtils.sha256Hex(utf8);
            String declaredSha = (artifact.sha256Hex() == null) ? null : artifact.sha256Hex().toLowerCase(Locale.ROOT);
            if (!CryptoUtils.constantTimeEquals(actualSha, declaredSha)) {
                return VerificationResult.invalid("Artifact SHA-256 mismatch for id=" + artifact.id(), bundleSha256);
            }
        }

        String recomputedRoot = computeArtifactMerkleRoot(artifacts);
        if (!CryptoUtils.constantTimeEquals(recomputedRoot, bundle.artifactMerkleRoot().toLowerCase(Locale.ROOT))) {
            return VerificationResult.invalid("Artifact Merkle root mismatch", bundleSha256);
        }

        byte[] signableBytes = canonicalSignableBytes(bundle);
        boolean sigValid = Ed25519KeyManager.verify(
                serverPublicKey,
                EVIDENCE_DOMAIN,
                signableBytes,
                bundle.serverSignature()
        );
        if (!sigValid) {
            return VerificationResult.invalid("Invalid Ed25519 serverSignature", bundleSha256);
        }
        return VerificationResult.ok(bundleSha256);
    }

    /**
     * Computes the SHA-256 hex digest of the canonical RFC 8785 JCS representation of a signed {@link EvidenceBundle}.
     */
    public static String computeBundleSha256(EvidenceBundle bundle) {
        Objects.requireNonNull(bundle, "bundle");
        return CryptoUtils.sha256Hex(CanonicalJson.canonicalizeUtf8(bundle));
    }

    private static byte[] canonicalSignableBytes(EvidenceBundle bundle) {
        JsonElement tree = SentinelGson.compact().toJsonTree(bundle);
        JsonObject obj = tree.getAsJsonObject();
        obj.remove("serverSignature");
        return CanonicalJson.canonicalizeElement(obj).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] computeRfc9162Root(List<byte[]> leafHashes, int lo, int hi) {
        int n = hi - lo;
        if (n == 0) {
            return CryptoUtils.EMPTY_SHA256;
        }
        if (n == 1) {
            return leafHashes.get(lo);
        }
        int k = Integer.highestOneBit(n - 1);
        byte[] left = computeRfc9162Root(leafHashes, lo, lo + k);
        byte[] right = computeRfc9162Root(leafHashes, lo + k, hi);
        return CryptoUtils.merkleNode(left, right);
    }
}
