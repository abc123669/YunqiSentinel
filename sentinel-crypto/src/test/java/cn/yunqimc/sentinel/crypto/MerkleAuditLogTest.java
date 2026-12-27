package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.model.AuditLogEntry;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class MerkleAuditLogTest {

    @Test
    void exhaustiveInclusionAndConsistencyProofsForSizes1Through25() {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        KeyPair actorKp = Ed25519KeyManager.generateKeyPair();
        String actorId = Ed25519KeyManager.deriveKeyId(actorKp.getPublic(), "srv");

        MerkleAuditLog log = new MerkleAuditLog();
        assertEquals(0L, log.treeSize());
        assertEquals(CryptoUtils.EMPTY_SHA256_HEX, log.rootHashHex());

        List<String> historicalRoots = new ArrayList<>();
        historicalRoots.add(log.rootHashHex()); // size 0

        int maxN = 25;
        for (int size = 1; size <= maxN; size++) {
            AuditLogEntry entry = log.append(
                    actorId,
                    "REPORT_SUBMITTED",
                    CryptoUtils.sha256Hex("subject-" + size),
                    "{\"seq\":" + (size - 1) + ",\"detail\":\"incident-" + size + "\"}",
                    1_750_000_000L + size,
                    actorKp.getPrivate()
            );
            assertEquals(size - 1, entry.seq());
            assertEquals(size, log.treeSize());
            assertTrue(MerkleAuditLog.verifyEntrySignature(entry, actorKp.getPublic()));

            String currentRoot = log.rootHashHex();
            historicalRoots.add(currentRoot);

            // Verify STH at every tree size
            SignedTreeHead sth = log.issueSignedTreeHead("hub.yunqimc.cn/v1", hubKp.getPrivate(), 1_750_000_100L + size);
            assertEquals(size, sth.treeSize());
            assertEquals(currentRoot, sth.rootHashHex());
            assertTrue(MerkleAuditLog.verifySignedTreeHead(sth, hubKp.getPublic()));

            // Exhaustive inclusion proofs for EVERY leaf index 0..size-1 at current tree size
            for (int idx = 0; idx < size; idx++) {
                List<String> proof = log.generateInclusionProof(idx);
                byte[] leafHash = MerkleAuditLog.computeLeafHash(log.getEntry(idx));
                assertTrue(
                        MerkleAuditLog.verifyInclusionProof(leafHash, idx, size, proof, currentRoot),
                        "Inclusion proof failed for index=" + idx + ", treeSize=" + size
                );

                // Tampered leaf hash must fail
                byte[] badLeaf = leafHash.clone();
                badLeaf[0] ^= 0x01;
                assertFalse(MerkleAuditLog.verifyInclusionProof(badLeaf, idx, size, proof, currentRoot));

                // Wrong index must fail when treeSize > 1
                if (size > 1) {
                    int wrongIdx = (idx + 1) % size;
                    assertFalse(MerkleAuditLog.verifyInclusionProof(leafHash, wrongIdx, size, proof, currentRoot));
                }

                // Extra trailing hash in proof must fail
                List<String> extended = new ArrayList<>(proof);
                extended.add(CryptoUtils.EMPTY_SHA256_HEX);
                assertFalse(MerkleAuditLog.verifyInclusionProof(leafHash, idx, size, extended, currentRoot));

                // Truncated proof must fail
                if (!proof.isEmpty()) {
                    List<String> truncated = proof.subList(0, proof.size() - 1);
                    assertFalse(MerkleAuditLog.verifyInclusionProof(leafHash, idx, size, truncated, currentRoot));
                }
            }
        }

        // Exhaustive consistency proofs across EVERY pair 0 <= firstSize <= secondSize <= 25
        for (int first = 0; first <= maxN; first++) {
            assertEquals(historicalRoots.get(first), log.rootHashAt(first));
            for (int second = first; second <= maxN; second++) {
                List<String> cProof = log.generateConsistencyProof(first, second);
                assertTrue(
                        MerkleAuditLog.verifyConsistencyProof(
                                first,
                                historicalRoots.get(first),
                                second,
                                historicalRoots.get(second),
                                cProof
                        ),
                        "Consistency proof failed for (" + first + ", " + second + ")"
                );

                if (first > 0 && first < second) {
                    // Tampered firstRoot must fail
                    String fakeRoot = flipLastHexChar(historicalRoots.get(first));
                    assertFalse(MerkleAuditLog.verifyConsistencyProof(
                            first, fakeRoot, second, historicalRoots.get(second), cProof));

                    // Tampered secondRoot must fail
                    String fakeSecond = flipLastHexChar(historicalRoots.get(second));
                    assertFalse(MerkleAuditLog.verifyConsistencyProof(
                            first, historicalRoots.get(first), second, fakeSecond, cProof));

                    // Tampered proof element must fail
                    List<String> badProof = new ArrayList<>(cProof);
                    badProof.set(0, flipLastHexChar(badProof.get(0)));
                    assertFalse(MerkleAuditLog.verifyConsistencyProof(
                            first, historicalRoots.get(first), second, historicalRoots.get(second), badProof));

                    // Truncated proof must fail
                    assertFalse(MerkleAuditLog.verifyConsistencyProof(
                            first, historicalRoots.get(first), second, historicalRoots.get(second),
                            cProof.subList(0, cProof.size() - 1)));

                    // Extra trailing element must fail
                    List<String> extra = new ArrayList<>(cProof);
                    extra.add(CryptoUtils.EMPTY_SHA256_HEX);
                    assertFalse(MerkleAuditLog.verifyConsistencyProof(
                            first, historicalRoots.get(first), second, historicalRoots.get(second), extra));
                }
            }
        }

        // Verify load() reproduces identical root and full chain
        List<AuditLogEntry> persisted = log.entries();
        assertTrue(MerkleAuditLog.verifyFullChain(persisted));
        assertTrue(MerkleAuditLog.verifyFullChain(persisted, id -> id.equals(actorId) ? actorKp.getPublic() : null));

        MerkleAuditLog reloaded = MerkleAuditLog.load(persisted);
        assertEquals(log.treeSize(), reloaded.treeSize());
        assertEquals(log.rootHashHex(), reloaded.rootHashHex());
    }

    @Test
    void detectsSplitViewHistoryRewriteAndChainTampering() {
        KeyPair actorKp = Ed25519KeyManager.generateKeyPair();
        KeyPair wrongKp = Ed25519KeyManager.generateKeyPair();
        String actorId = Ed25519KeyManager.deriveKeyId(actorKp.getPublic(), "hub");

        MerkleAuditLog original = new MerkleAuditLog();
        MerkleAuditLog forked = new MerkleAuditLog();

        for (int i = 0; i < 6; i++) {
            original.append(actorId, "EVENT", "subj-" + i, "{\"i\":" + i + "}", 1_750_000_000L + i, actorKp.getPrivate());
            String payload = (i == 2) ? "{\"i\":999}" : "{\"i\":" + i + "}";
            forked.append(actorId, "EVENT", "subj-" + i, payload, 1_750_000_000L + i, actorKp.getPrivate());
        }
        String origRootAt4 = original.rootHashAt(4);
        String forkedRootAt6 = forked.rootHashAt(6);
        List<String> forkedProof = forked.generateConsistencyProof(4, 6);

        // Consistency proof from original(4) to forked(6) MUST fail because entry #2 was rewritten!
        assertFalse(MerkleAuditLog.verifyConsistencyProof(4, origRootAt4, 6, forkedRootAt6, forkedProof));

        // Chain tampering cases
        List<AuditLogEntry> entries = new ArrayList<>(original.entries());
        assertTrue(MerkleAuditLog.verifyFullChain(entries));
        assertFalse(MerkleAuditLog.verifyFullChain(entries, id -> wrongKp.getPublic()));

        // Modify payload of entry 3 without updating hashes
        AuditLogEntry e3 = entries.get(3);
        List<AuditLogEntry> tamperedPayload = new ArrayList<>(entries);
        tamperedPayload.set(3, new AuditLogEntry(
                e3.seq(), e3.prevEntryHash(), e3.entryHash(), e3.actorKeyId(),
                e3.eventType(), e3.subjectHash(), "{\"i\":-1}", e3.timestampEpochSec(), e3.actorSignature()
        ));
        assertFalse(MerkleAuditLog.verifyFullChain(tamperedPayload));
        assertThrows(CryptoException.class, () -> MerkleAuditLog.load(tamperedPayload));

        // Delete middle entry -> seq/prevEntryHash break
        List<AuditLogEntry> deleted = new ArrayList<>(entries);
        deleted.remove(2);
        assertFalse(MerkleAuditLog.verifyFullChain(deleted));

        // appendVerified replication matches live tree and rejects tampered entries
        MerkleAuditLog replica = new MerkleAuditLog();
        for (AuditLogEntry e : entries) {
            replica.appendVerified(e);
        }
        assertEquals(original.treeSize(), replica.treeSize());
        assertEquals(original.rootHashHex(), replica.rootHashHex());
        assertThrows(CryptoException.class, () -> replica.appendVerified(entries.get(0)));
    }

    @Test
    void signedTreeHeadAndWitnessCosignatures() {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        KeyPair witnessKp = Ed25519KeyManager.generateKeyPair();
        KeyPair otherKp = Ed25519KeyManager.generateKeyPair();
        String witnessId = Ed25519KeyManager.deriveKeyId(witnessKp.getPublic(), "stw");

        MerkleAuditLog log = new MerkleAuditLog();
        log.append("hub_init", "HUB_BOOTSTRAP", "", "{}", 1_750_000_000L, null);

        SignedTreeHead sth = log.issueSignedTreeHead("hub.yunqimc.cn", hubKp.getPrivate(), 1_750_000_001L);
        assertTrue(MerkleAuditLog.verifySignedTreeHead(sth, hubKp.getPublic()));
        assertFalse(MerkleAuditLog.verifySignedTreeHead(sth, otherKp.getPublic()));

        SignedTreeHead cosigned = MerkleAuditLog.cosignSignedTreeHead(sth, witnessId, witnessKp.getPrivate());
        // Hub signature remains valid after adding witness co-signatures
        assertTrue(MerkleAuditLog.verifySignedTreeHead(cosigned, hubKp.getPublic()));
        assertTrue(MerkleAuditLog.verifyWitnessSignature(cosigned, witnessId, witnessKp.getPublic()));
        assertFalse(MerkleAuditLog.verifyWitnessSignature(cosigned, witnessId, otherKp.getPublic()));

        // Tampering with STH fields breaks both hub and witness verification
        SignedTreeHead tampered = new SignedTreeHead(
                cosigned.origin(),
                cosigned.treeSize() + 1,
                cosigned.rootHashHex(),
                cosigned.timestampEpochSec(),
                cosigned.hubSignature(),
                Map.copyOf(cosigned.witnessSignatures())
        );
        assertFalse(MerkleAuditLog.verifySignedTreeHead(tampered, hubKp.getPublic()));
        assertFalse(MerkleAuditLog.verifyWitnessSignature(tampered, witnessId, witnessKp.getPublic()));
    }

    private static String flipLastHexChar(String hex) {
        char last = hex.charAt(hex.length() - 1);
        char replacement = (last == '0') ? '1' : '0';
        return hex.substring(0, hex.length() - 1) + replacement;
    }
}
