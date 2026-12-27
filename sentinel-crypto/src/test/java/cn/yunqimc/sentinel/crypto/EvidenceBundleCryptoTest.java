package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class EvidenceBundleCryptoTest {

    private static EvidenceBundle sampleUnsigned(String serverKeyId, List<EvidenceArtifact> artifacts) {
        return new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION,
                "bnd_20261227_001",
                serverKeyId,
                MerkleAuditLog.GENESIS_PREV_HASH,
                1_750_000_000L,
                PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Griefer01"),
                IncidentCategory.TNT_ABUSE,
                Severity.SEVERE,
                EvidenceTier.E1_TELEMETRY,
                1_749_999_400L,
                1_750_000_000L,
                false,
                "Placed and ignited 148 TNT blocks in spawn town",
                artifacts,
                "",
                ""
        );
    }

    @Test
    void artifactCreationAndRfc9162MerkleRootCalculation() {
        assertEquals(CryptoUtils.EMPTY_SHA256_HEX, EvidenceBundleCrypto.computeArtifactMerkleRoot(List.of()));

        String utf8Content = "{\"note\":\"云栖小站 TNT 破坏取证\",\"count\":148}";
        EvidenceArtifact a0 = EvidenceBundleCrypto.createArtifact("art-0", "application/json", List.of("ip"), utf8Content);
        EvidenceArtifact a1 = EvidenceBundleCrypto.createArtifact("art-1", "application/json", List.of(), "{\"events\":42}");
        EvidenceArtifact a2 = EvidenceBundleCrypto.createArtifact("art-2", "application/json", List.of(), "{\"tps\":14.2}");

        assertEquals(utf8Content.getBytes(StandardCharsets.UTF_8).length, a0.sizeBytes());
        assertEquals(CryptoUtils.sha256Hex(utf8Content), a0.sha256Hex());

        // Single artifact: MTH({a0}) = 0x00 || a0
        byte[] l0 = CryptoUtils.merkleLeaf(a0.contentJson().getBytes(StandardCharsets.UTF_8));
        byte[] l1 = CryptoUtils.merkleLeaf(a1.contentJson().getBytes(StandardCharsets.UTF_8));
        byte[] l2 = CryptoUtils.merkleLeaf(a2.contentJson().getBytes(StandardCharsets.UTF_8));

        assertEquals(CryptoUtils.toHex(l0), EvidenceBundleCrypto.computeArtifactMerkleRoot(List.of(a0)));

        // Three artifacts (RFC 9162 split k=2): node(node(l0, l1), l2)
        byte[] expectedRoot3 = CryptoUtils.merkleNode(CryptoUtils.merkleNode(l0, l1), l2);
        assertEquals(CryptoUtils.toHex(expectedRoot3), EvidenceBundleCrypto.computeArtifactMerkleRoot(List.of(a0, a1, a2)));
    }

    @Test
    void signVerifyRoundTripAndTamperDetection() {
        KeyPair serverKp = Ed25519KeyManager.generateKeyPair();
        KeyPair otherKp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(serverKp.getPublic(), "srv");

        EvidenceArtifact a0 = EvidenceBundleCrypto.createArtifact("forensic-slice", "application/json", List.of("chat"), "{\"tnt\":148}");
        EvidenceArtifact a1 = EvidenceBundleCrypto.createArtifact("tps-telemetry", "application/json", List.of(), "{\"tps\":12.5}");
        EvidenceBundle unsigned = sampleUnsigned(keyId, List.of(a0, a1));

        EvidenceBundle signed = EvidenceBundleCrypto.signBundle(serverKp.getPrivate(), unsigned);
        assertNotNull(signed.serverSignature());
        assertFalse(signed.serverSignature().isBlank());
        assertEquals(EvidenceBundleCrypto.computeArtifactMerkleRoot(List.of(a0, a1)), signed.artifactMerkleRoot());

        // Verify directly and after JSON round-trip
        EvidenceBundleCrypto.VerificationResult res = EvidenceBundleCrypto.verifyBundle(signed, serverKp.getPublic());
        assertTrue(res.valid(), res.reason());
        assertEquals(EvidenceBundleCrypto.computeBundleSha256(signed), res.bundleSha256());

        String serialized = SentinelGson.compact().toJson(signed);
        EvidenceBundle deserialized = SentinelGson.compact().fromJson(serialized, EvidenceBundle.class);
        EvidenceBundleCrypto.VerificationResult res2 = EvidenceBundleCrypto.verifyBundle(deserialized, serverKp.getPublic());
        assertTrue(res2.valid(), res2.reason());
        assertEquals(res.bundleSha256(), res2.bundleSha256());

        // Empty-artifact bundle also signs and verifies cleanly
        EvidenceBundle emptySigned = EvidenceBundleCrypto.signBundle(serverKp.getPrivate(), sampleUnsigned(keyId, List.of()));
        assertEquals(CryptoUtils.EMPTY_SHA256_HEX, emptySigned.artifactMerkleRoot());
        assertTrue(EvidenceBundleCrypto.verifyBundle(emptySigned, serverKp.getPublic()).valid());

        // Wrong public key fails
        assertFalse(EvidenceBundleCrypto.verifyBundle(signed, otherKp.getPublic()).valid());

        // Tamper 1: summary changed
        EvidenceBundle tamperedSummary = new EvidenceBundle(
                signed.bundleVersion(), signed.bundleId(), signed.serverKeyId(), signed.prevServerBundleSha256(),
                signed.createdAtEpochSec(), signed.subject(), signed.category(), signed.proposedSeverity(),
                signed.evidenceTier(), signed.windowStartEpochSec(), signed.windowEndEpochSec(),
                signed.targetIsPrivileged(), "Tampered summary", signed.artifacts(),
                signed.artifactMerkleRoot(), signed.serverSignature()
        );
        EvidenceBundleCrypto.VerificationResult rSummary = EvidenceBundleCrypto.verifyBundle(tamperedSummary, serverKp.getPublic());
        assertFalse(rSummary.valid());
        assertTrue(rSummary.reason().toLowerCase().contains("signature"), rSummary.reason());

        // Tamper 1b: missing serverSignature
        EvidenceBundle missingSig = new EvidenceBundle(
                signed.bundleVersion(), signed.bundleId(), signed.serverKeyId(), signed.prevServerBundleSha256(),
                signed.createdAtEpochSec(), signed.subject(), signed.category(), signed.proposedSeverity(),
                signed.evidenceTier(), signed.windowStartEpochSec(), signed.windowEndEpochSec(),
                signed.targetIsPrivileged(), signed.summary(), signed.artifacts(),
                signed.artifactMerkleRoot(), ""
        );
        assertFalse(EvidenceBundleCrypto.verifyBundle(missingSig, serverKp.getPublic()).valid());

        // Tamper 1c: wrong declared artifact sizeBytes
        EvidenceArtifact badSize = new EvidenceArtifact(a0.id(), a0.mediaType(), a0.sha256Hex(), a0.sizeBytes() + 1, a0.redactedFields(), a0.contentJson());
        EvidenceBundle tamperedSize = new EvidenceBundle(
                signed.bundleVersion(), signed.bundleId(), signed.serverKeyId(), signed.prevServerBundleSha256(),
                signed.createdAtEpochSec(), signed.subject(), signed.category(), signed.proposedSeverity(),
                signed.evidenceTier(), signed.windowStartEpochSec(), signed.windowEndEpochSec(),
                signed.targetIsPrivileged(), signed.summary(), List.of(badSize, a1),
                signed.artifactMerkleRoot(), signed.serverSignature()
        );
        EvidenceBundleCrypto.VerificationResult rSize = EvidenceBundleCrypto.verifyBundle(tamperedSize, serverKp.getPublic());
        assertFalse(rSize.valid());
        assertTrue(rSize.reason().toLowerCase().contains("length"), rSize.reason());

        // Tamper 2: artifact content modified (even with same byte length)
        EvidenceArtifact badContent = new EvidenceArtifact(a0.id(), a0.mediaType(), a0.sha256Hex(), a0.sizeBytes(), a0.redactedFields(), "{\"tnt\":999}");
        EvidenceBundle tamperedArt = new EvidenceBundle(
                signed.bundleVersion(), signed.bundleId(), signed.serverKeyId(), signed.prevServerBundleSha256(),
                signed.createdAtEpochSec(), signed.subject(), signed.category(), signed.proposedSeverity(),
                signed.evidenceTier(), signed.windowStartEpochSec(), signed.windowEndEpochSec(),
                signed.targetIsPrivileged(), signed.summary(), List.of(badContent, a1),
                signed.artifactMerkleRoot(), signed.serverSignature()
        );
        EvidenceBundleCrypto.VerificationResult rArt = EvidenceBundleCrypto.verifyBundle(tamperedArt, serverKp.getPublic());
        assertFalse(rArt.valid());
        assertTrue(rArt.reason().contains("SHA-256"));

        // Tamper 3: artifact replaced with newly hashed content without re-signing -> Merkle root mismatch
        EvidenceArtifact forgedArt = EvidenceBundleCrypto.createArtifact("forensic-slice", "application/json", List.of("chat"), "{\"tnt\":1}");
        EvidenceBundle tamperedRoot = new EvidenceBundle(
                signed.bundleVersion(), signed.bundleId(), signed.serverKeyId(), signed.prevServerBundleSha256(),
                signed.createdAtEpochSec(), signed.subject(), signed.category(), signed.proposedSeverity(),
                signed.evidenceTier(), signed.windowStartEpochSec(), signed.windowEndEpochSec(),
                signed.targetIsPrivileged(), signed.summary(), List.of(forgedArt, a1),
                signed.artifactMerkleRoot(), signed.serverSignature()
        );
        EvidenceBundleCrypto.VerificationResult rRoot = EvidenceBundleCrypto.verifyBundle(tamperedRoot, serverKp.getPublic());
        assertFalse(rRoot.valid());
        assertTrue(rRoot.reason().contains("Merkle"));

        // Refusing to sign a bundle with corrupted artifact digest
        EvidenceBundle badUnsigned = sampleUnsigned(keyId, List.of(badContent));
        assertThrows(IllegalArgumentException.class, () -> EvidenceBundleCrypto.signBundle(serverKp.getPrivate(), badUnsigned));
    }
}
