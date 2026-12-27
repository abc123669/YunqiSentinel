package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SthPinStoreTest {

    private static final String ORIGIN = "hub.yunqimc.cn/sentinel-v1";

    @Test
    void acceptsBootstrapAndValidRfc9162ConsistencyProofsAcrossRestarts(@TempDir Path tempDir) {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        KeyPair actorKp = Ed25519KeyManager.generateKeyPair();
        MerkleAuditLog log = new MerkleAuditLog();

        for (int i = 0; i < 3; i++) {
            log.append("srv_alpha", "REPORT_CREATED", "subj_" + i, "{\"i\":" + i + "}", 1_750_000_000L + i, actorKp.getPrivate());
        }
        SignedTreeHead sth3 = log.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_100L);

        SthPinStore store = new SthPinStore(tempDir);
        SthVerificationResult r1 = store.verifyAndPin(sth3, List.of(), hubKp.getPublic());
        assertEquals(SthVerificationResult.Status.BOOTSTRAPPED, r1.status());
        assertTrue(r1.verified());
        assertTrue(Files.exists(store.pinFilePath()));

        // Same tree size + matching root -> UNCHANGED
        SignedTreeHead sth3Refresh = log.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_200L);
        SthVerificationResult rSame = store.verifyAndPin(sth3Refresh, List.of(), hubKp.getPublic());
        assertEquals(SthVerificationResult.Status.UNCHANGED, rSame.status());
        assertTrue(rSame.verified());

        // Grow 3 -> 4 (power of two) -> 7 -> 16 -> 21 and verify every transition including reload from disk
        int[] targets = {4, 7, 16, 21};
        long prevSize = 3;
        long ts = 1_750_000_300L;
        for (int target : targets) {
            while (log.treeSize() < target) {
                long idx = log.treeSize();
                log.append("srv_alpha", "REPORT_CREATED", "subj_" + idx, "{\"i\":" + idx + "}", ts++, actorKp.getPrivate());
            }
            SignedTreeHead nextSth = log.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), ts++);
            List<String> proof = log.generateConsistencyProof(prevSize, target);

            // Re-open from disk every step to verify persistence durability
            SthPinStore reloaded = new SthPinStore(tempDir);
            SthVerificationResult growth = reloaded.verifyAndPin(nextSth, proof, hubKp.getPublic());
            assertEquals(SthVerificationResult.Status.CONSISTENT_GROWTH, growth.status());
            assertTrue(growth.verified());
            assertTrue(growth.consistencyProofChecked());
            assertEquals(target, reloaded.getPinned().orElseThrow().treeSize());
            prevSize = target;
        }
    }

    @Test
    void rejectsRollbackAndHistoryRewriteAndForgedProofWithoutOverwritingPin(@TempDir Path tempDir) {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        KeyPair wrongHubKp = Ed25519KeyManager.generateKeyPair();
        MerkleAuditLog honestLog = new MerkleAuditLog();

        for (int i = 0; i < 5; i++) {
            honestLog.append("srv_a", "EVENT", "s" + i, "{\"v\":" + i + "}", 1_750_000_000L + i, null);
        }
        SignedTreeHead sth5 = honestLog.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_100L);

        SthPinStore store = new SthPinStore(tempDir);
        store.verifyAndPin(sth5, List.of(), hubKp.getPublic());

        // 1. Invalid signature (wrong key)
        SignedTreeHead forgedSigSth = honestLog.issueSignedTreeHead(ORIGIN, wrongHubKp.getPrivate(), 1_750_000_200L);
        HubEquivocationAlert badSig = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(forgedSigSth, List.of(), hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.INVALID_SIGNATURE, badSig.reason());
        assertEquals(sth5, store.getPinned().orElseThrow());

        // 2. Rollback attack (treeSize 5 -> 3)
        MerkleAuditLog rolledBackLog = new MerkleAuditLog();
        for (int i = 0; i < 3; i++) {
            rolledBackLog.append("srv_a", "EVENT", "s" + i, "{\"v\":" + i + "}", 1_750_000_000L + i, null);
        }
        SignedTreeHead sth3 = rolledBackLog.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_300L);
        HubEquivocationAlert rollback = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(sth3, List.of(), hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.TREE_ROLLBACK, rollback.reason());
        assertEquals(5L, store.getPinned().orElseThrow().treeSize());

        // 3. Split-view history rewrite at same treeSize=5
        MerkleAuditLog rewrittenSameSize = new MerkleAuditLog();
        for (int i = 0; i < 5; i++) {
            String payload = (i == 2) ? "{\"v\":9999}" : "{\"v\":" + i + "}";
            rewrittenSameSize.append("srv_a", "EVENT", "s" + i, payload, 1_750_000_000L + i, null);
        }
        SignedTreeHead evilSth5 = rewrittenSameSize.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_400L);
        HubEquivocationAlert sameSizeAlert = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(evilSth5, List.of(), hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.ROOT_MISMATCH_SAME_SIZE, sameSizeAlert.reason());
        assertEquals(sth5.rootHashHex(), store.getPinned().orElseThrow().rootHashHex());

        // 4. Growth with missing consistency proof
        honestLog.append("srv_a", "EVENT", "s5", "{\"v\":5}", 1_750_000_005L, null);
        honestLog.append("srv_a", "EVENT", "s6", "{\"v\":6}", 1_750_000_006L, null);
        SignedTreeHead sth7 = honestLog.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_500L);
        HubEquivocationAlert missingProof = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(sth7, List.of(), hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.MISSING_CONSISTENCY_PROOF, missingProof.reason());
        assertEquals(5L, store.getPinned().orElseThrow().treeSize());

        // 5. Growth with forged / tampered consistency proof
        List<String> validProof = new ArrayList<>(honestLog.generateConsistencyProof(5, 7));
        assertFalse(validProof.isEmpty());
        validProof.set(0, "a".repeat(64));
        HubEquivocationAlert forgedProof = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(sth7, validProof, hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.INVALID_CONSISTENCY_PROOF, forgedProof.reason());
        assertEquals(5L, store.getPinned().orElseThrow().treeSize());

        // 6. Growth from forked history (rewrote entry #2 then grew to 7)
        rewrittenSameSize.append("srv_a", "EVENT", "s5", "{\"v\":5}", 1_750_000_005L, null);
        rewrittenSameSize.append("srv_a", "EVENT", "s6", "{\"v\":6}", 1_750_000_006L, null);
        SignedTreeHead forkedSth7 = rewrittenSameSize.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_600L);
        List<String> forkedProof = rewrittenSameSize.generateConsistencyProof(5, 7);
        HubEquivocationAlert forkAlert = assertThrows(HubEquivocationAlert.class,
                () -> store.verifyAndPin(forkedSth7, forkedProof, hubKp.getPublic()));
        assertEquals(HubEquivocationAlert.Reason.INVALID_CONSISTENCY_PROOF, forkAlert.reason());

        // Verify disk pin was NEVER corrupted across all 6 attack scenarios
        SthPinStore reloaded = new SthPinStore(tempDir);
        assertEquals(sth5, reloaded.getPinned().orElseThrow());
    }

    @Test
    void bootstrapsFromEmptyTreeZeroAndGrowsCleanly(@TempDir Path tempDir) {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        MerkleAuditLog log = new MerkleAuditLog();
        SignedTreeHead sth0 = log.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_000L);

        SthPinStore store = new SthPinStore(tempDir);
        SthVerificationResult r0 = store.verifyAndPin(sth0, List.of(), hubKp.getPublic());
        assertEquals(SthVerificationResult.Status.BOOTSTRAPPED, r0.status());
        assertEquals(0L, store.getPinned().orElseThrow().treeSize());

        for (int i = 0; i < 3; i++) {
            log.append("srv_a", "EVENT", "s" + i, "{}", 1_750_000_010L + i, null);
        }
        SignedTreeHead sth3 = log.issueSignedTreeHead(ORIGIN, hubKp.getPrivate(), 1_750_000_100L);
        SthVerificationResult r3 = store.verifyAndPin(sth3, List.of(), hubKp.getPublic());
        assertEquals(SthVerificationResult.Status.CONSISTENT_GROWTH, r3.status());
        assertEquals(3L, store.getPinned().orElseThrow().treeSize());
    }
}
