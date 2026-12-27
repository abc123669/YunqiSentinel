package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AuditLogEntry;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;

/**
 * Append-only RFC 9162 Merkle Transparency Log combined with a linear hash chain producing
 * tamper-evident {@link AuditLogEntry} records and verifiable {@link SignedTreeHead} checkpoints.
 *
 * <p>Supports {@code O(log n)} root computation, RFC 9162 Section 2.1.3 inclusion proofs,
 * RFC 9162 Section 2.1.4 consistency proofs, witness co-signatures, and full linear chain verification.
 */
public final class MerkleAuditLog {
    public static final String GENESIS_PREV_HASH = "0".repeat(64);
    public static final String AUDIT_ENTRY_DOMAIN = "YS-AUDIT-ENTRY-V1";
    public static final String STH_DOMAIN = "YS-STH-V1";
    public static final String STH_WITNESS_DOMAIN = "YS-STH-WITNESS-V1";

    private static final int SHA256_BYTES = 32;

    private record SthSignable(
            String origin,
            long treeSize,
            String rootHashHex,
            long timestampEpochSec
    ) {}

    private record WitnessSignable(
            String origin,
            long treeSize,
            String rootHashHex,
            long timestampEpochSec,
            String hubSignature
    ) {}

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final List<AuditLogEntry> entries = new ArrayList<>();
    /**
     * Level-indexed cache of completed power-of-two subtrees:
     * {@code levels.get(L).get(i)} is {@code MTH(D[i * 2^L : (i + 1) * 2^L])}.
     */
    private final List<List<byte[]>> levels = new ArrayList<>();

    public MerkleAuditLog() {}

    /**
     * Reconstructs a {@link MerkleAuditLog} from persisted {@link AuditLogEntry} records after
     * verifying full linear hash-chain integrity.
     */
    public static MerkleAuditLog load(List<AuditLogEntry> existingEntries) {
        Objects.requireNonNull(existingEntries, "existingEntries");
        if (!verifyFullChain(existingEntries)) {
            throw new CryptoException("Cannot load MerkleAuditLog: audit log hash chain verification failed");
        }
        MerkleAuditLog log = new MerkleAuditLog();
        for (AuditLogEntry entry : existingEntries) {
            log.entries.add(entry);
            log.appendLeafHashLocked(computeLeafHash(entry));
        }
        return log;
    }

    /**
     * Appends a new entry at the current UTC timestamp, optionally signing it with {@code actorKey}.
     */
    public AuditLogEntry append(
            String actorKeyId,
            String eventType,
            String subjectHash,
            String payloadJson,
            PrivateKey actorKey
    ) {
        return append(actorKeyId, eventType, subjectHash, payloadJson, Instant.now().getEpochSecond(), actorKey);
    }

    /**
     * Appends a new entry at an explicit epoch timestamp, linking to the previous entry hash,
     * computing its canonical {@code entryHash}, and updating the RFC 9162 Merkle tree.
     */
    public AuditLogEntry append(
            String actorKeyId,
            String eventType,
            String subjectHash,
            String payloadJson,
            long timestampEpochSec,
            PrivateKey actorKey
    ) {
        if (actorKeyId == null || actorKeyId.isBlank()) {
            throw new IllegalArgumentException("actorKeyId must not be blank");
        }
        if (eventType == null || eventType.isBlank()) {
            throw new IllegalArgumentException("eventType must not be blank");
        }
        String safeSubject = (subjectHash == null) ? "" : subjectHash;
        String safePayload = (payloadJson == null) ? "{}" : payloadJson;

        lock.writeLock().lock();
        try {
            long seq = entries.size();
            String prevHash = entries.isEmpty() ? GENESIS_PREV_HASH : entries.get(entries.size() - 1).entryHash();

            AuditLogEntry unsigned = new AuditLogEntry(
                    seq,
                    prevHash,
                    null,
                    actorKeyId,
                    eventType,
                    safeSubject,
                    safePayload,
                    timestampEpochSec,
                    ""
            );

            String actorSignature = "";
            if (actorKey != null) {
                actorSignature = Ed25519KeyManager.sign(
                        actorKey,
                        AUDIT_ENTRY_DOMAIN,
                        canonicalEntrySignableBytes(unsigned)
                );
            }

            AuditLogEntry preHash = new AuditLogEntry(
                    seq,
                    prevHash,
                    null,
                    actorKeyId,
                    eventType,
                    safeSubject,
                    safePayload,
                    timestampEpochSec,
                    actorSignature
            );
            String entryHash = computeEntryHash(preHash);

            AuditLogEntry finalized = new AuditLogEntry(
                    seq,
                    prevHash,
                    entryHash,
                    actorKeyId,
                    eventType,
                    safeSubject,
                    safePayload,
                    timestampEpochSec,
                    actorSignature
            );

            entries.add(finalized);
            appendLeafHashLocked(computeLeafHash(finalized));
            return finalized;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Appends an existing {@link AuditLogEntry} (e.g., replicated from a peer/database) after verifying
     * its sequence number, {@code prevEntryHash}, and {@code entryHash}.
     */
    public void appendVerified(AuditLogEntry entry) {
        Objects.requireNonNull(entry, "entry");
        lock.writeLock().lock();
        try {
            long expectedSeq = entries.size();
            String expectedPrev = entries.isEmpty() ? GENESIS_PREV_HASH : entries.get(entries.size() - 1).entryHash();
            if (entry.seq() != expectedSeq) {
                throw new CryptoException("Unexpected audit seq: expected " + expectedSeq + ", got " + entry.seq());
            }
            if (!CryptoUtils.constantTimeEquals(expectedPrev, normalizeHex(entry.prevEntryHash()))) {
                throw new CryptoException("prevEntryHash mismatch at seq " + expectedSeq);
            }
            String expectedEntryHash = computeEntryHash(entry);
            if (!CryptoUtils.constantTimeEquals(expectedEntryHash, normalizeHex(entry.entryHash()))) {
                throw new CryptoException("entryHash mismatch at seq " + expectedSeq);
            }
            entries.add(entry);
            appendLeafHashLocked(computeLeafHash(entry));
        } finally {
            lock.writeLock().unlock();
        }
    }

    public long treeSize() {
        lock.readLock().lock();
        try {
            return entries.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    public String rootHashHex() {
        lock.readLock().lock();
        try {
            return CryptoUtils.toHex(computeSubtreeHashLocked(0, entries.size()));
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Computes the historical RFC 9162 Merkle root hash for the prefix {@code D[0:size]}.
     */
    public String rootHashAt(long size) {
        lock.readLock().lock();
        try {
            if (size < 0 || size > entries.size()) {
                throw new IllegalArgumentException("size out of range [0, " + entries.size() + "]: " + size);
            }
            return CryptoUtils.toHex(computeSubtreeHashLocked(0, (int) size));
        } finally {
            lock.readLock().unlock();
        }
    }

    public AuditLogEntry getEntry(long index) {
        lock.readLock().lock();
        try {
            if (index < 0 || index >= entries.size()) {
                throw new IndexOutOfBoundsException("index out of range [0, " + entries.size() + "): " + index);
            }
            return entries.get((int) index);
        } finally {
            lock.readLock().unlock();
        }
    }

    public byte[] leafHashAt(long index) {
        lock.readLock().lock();
        try {
            if (index < 0 || index >= entries.size()) {
                throw new IndexOutOfBoundsException("index out of range [0, " + entries.size() + "): " + index);
            }
            return levels.get(0).get((int) index).clone();
        } finally {
            lock.readLock().unlock();
        }
    }

    public List<AuditLogEntry> entries() {
        lock.readLock().lock();
        try {
            return List.copyOf(entries);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Issues a Hub-signed {@link SignedTreeHead} for the current tree state at the current UTC timestamp.
     */
    public SignedTreeHead issueSignedTreeHead(String origin, PrivateKey hubKey) {
        return issueSignedTreeHead(origin, hubKey, Instant.now().getEpochSecond());
    }

    /**
     * Issues a Hub-signed {@link SignedTreeHead} for the current tree state at an explicit UTC timestamp.
     */
    public SignedTreeHead issueSignedTreeHead(String origin, PrivateKey hubKey, long timestampEpochSec) {
        if (origin == null || origin.isBlank()) {
            throw new IllegalArgumentException("STH origin must not be blank");
        }
        Objects.requireNonNull(hubKey, "hubKey");
        lock.readLock().lock();
        try {
            long size = entries.size();
            String rootHex = CryptoUtils.toHex(computeSubtreeHashLocked(0, (int) size));
            byte[] signable = CanonicalJson.canonicalizeUtf8(new SthSignable(origin, size, rootHex, timestampEpochSec));
            String sig = Ed25519KeyManager.sign(hubKey, STH_DOMAIN, signable);
            return new SignedTreeHead(origin, size, rootHex, timestampEpochSec, sig, Map.of());
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Verifies the Hub's Ed25519 signature on a {@link SignedTreeHead}.
     */
    public static boolean verifySignedTreeHead(SignedTreeHead sth, PublicKey hubKey) {
        if (sth == null || hubKey == null) {
            return false;
        }
        if (sth.origin() == null || sth.origin().isBlank()
                || sth.treeSize() < 0
                || !isValidSha256Hex(sth.rootHashHex())
                || sth.hubSignature() == null || sth.hubSignature().isBlank()) {
            return false;
        }
        byte[] signable = CanonicalJson.canonicalizeUtf8(new SthSignable(
                sth.origin(),
                sth.treeSize(),
                sth.rootHashHex().toLowerCase(Locale.ROOT),
                sth.timestampEpochSec()
        ));
        return Ed25519KeyManager.verify(hubKey, STH_DOMAIN, signable, sth.hubSignature());
    }

    /**
     * Adds an independent witness co-signature to an existing {@link SignedTreeHead} without altering {@code hubSignature}.
     */
    public static SignedTreeHead cosignSignedTreeHead(
            SignedTreeHead sth,
            String witnessKeyId,
            PrivateKey witnessKey
    ) {
        Objects.requireNonNull(sth, "sth");
        if (witnessKeyId == null || witnessKeyId.isBlank()) {
            throw new IllegalArgumentException("witnessKeyId must not be blank");
        }
        Objects.requireNonNull(witnessKey, "witnessKey");
        byte[] signable = CanonicalJson.canonicalizeUtf8(new WitnessSignable(
                sth.origin(),
                sth.treeSize(),
                sth.rootHashHex().toLowerCase(Locale.ROOT),
                sth.timestampEpochSec(),
                sth.hubSignature()
        ));
        String witnessSig = Ed25519KeyManager.sign(witnessKey, STH_WITNESS_DOMAIN, signable);
        Map<String, String> updated = new LinkedHashMap<>();
        if (sth.witnessSignatures() != null) {
            updated.putAll(sth.witnessSignatures());
        }
        updated.put(witnessKeyId, witnessSig);
        return new SignedTreeHead(
                sth.origin(),
                sth.treeSize(),
                sth.rootHashHex(),
                sth.timestampEpochSec(),
                sth.hubSignature(),
                Collections.unmodifiableMap(updated)
        );
    }

    /**
     * Verifies a specific witness co-signature attached to a {@link SignedTreeHead}.
     */
    public static boolean verifyWitnessSignature(
            SignedTreeHead sth,
            String witnessKeyId,
            PublicKey witnessPublicKey
    ) {
        if (sth == null || witnessKeyId == null || witnessPublicKey == null || sth.witnessSignatures() == null) {
            return false;
        }
        String sig = sth.witnessSignatures().get(witnessKeyId);
        if (sig == null || sig.isBlank() || !isValidSha256Hex(sth.rootHashHex())) {
            return false;
        }
        byte[] signable = CanonicalJson.canonicalizeUtf8(new WitnessSignable(
                sth.origin(),
                sth.treeSize(),
                sth.rootHashHex().toLowerCase(Locale.ROOT),
                sth.timestampEpochSec(),
                sth.hubSignature()
        ));
        return Ed25519KeyManager.verify(witnessPublicKey, STH_WITNESS_DOMAIN, signable, sig);
    }

    /**
     * Generates an RFC 9162 Section 2.1.3.1 inclusion proof (audit path) for leaf {@code index}
     * against the current tree size.
     */
    public List<String> generateInclusionProof(long index) {
        lock.readLock().lock();
        try {
            return generateInclusionProofLocked(index, entries.size());
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Generates an RFC 9162 Section 2.1.3.1 inclusion proof for leaf {@code index} against
     * a historical prefix of size {@code atTreeSize}.
     */
    public List<String> generateInclusionProof(long index, long atTreeSize) {
        lock.readLock().lock();
        try {
            if (atTreeSize < 1 || atTreeSize > entries.size()) {
                throw new IllegalArgumentException("atTreeSize out of range [1, " + entries.size() + "]: " + atTreeSize);
            }
            return generateInclusionProofLocked(index, (int) atTreeSize);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Verifies an RFC 9162 Section 2.1.3.2 inclusion proof.
     */
    public static boolean verifyInclusionProof(
            byte[] leafHash,
            long index,
            long treeSize,
            List<String> auditPathHex,
            String expectedRootHex
    ) {
        if (leafHash == null || leafHash.length != SHA256_BYTES
                || auditPathHex == null || expectedRootHex == null
                || treeSize <= 0 || index < 0 || index >= treeSize) {
            return false;
        }
        byte[] expectedRoot = decodeSha256HexOrNull(expectedRootHex);
        if (expectedRoot == null) {
            return false;
        }

        long fn = index;
        long sn = treeSize - 1;
        byte[] r = leafHash;

        for (String pHex : auditPathHex) {
            if (sn == 0L) {
                return false;
            }
            byte[] p = decodeSha256HexOrNull(pHex);
            if (p == null) {
                return false;
            }
            if ((fn & 1L) == 1L || fn == sn) {
                r = CryptoUtils.merkleNode(p, r);
                while ((fn & 1L) == 0L && fn != 0L) {
                    fn >>>= 1;
                    sn >>>= 1;
                }
            } else {
                r = CryptoUtils.merkleNode(r, p);
            }
            fn >>>= 1;
            sn >>>= 1;
        }

        if (sn != 0L) {
            return false;
        }
        return CryptoUtils.constantTimeEquals(r, expectedRoot);
    }

    /**
     * Generates an RFC 9162 Section 2.1.4.1 consistency proof proving that the tree of size
     * {@code firstSize} is an append-only prefix of the tree of size {@code secondSize}.
     */
    public List<String> generateConsistencyProof(long firstSize, long secondSize) {
        lock.readLock().lock();
        try {
            if (firstSize < 0 || secondSize < 0 || firstSize > secondSize || secondSize > entries.size()) {
                throw new IllegalArgumentException(
                        "Invalid consistency range: firstSize=" + firstSize
                                + ", secondSize=" + secondSize + ", currentSize=" + entries.size()
                );
            }
            if (firstSize == 0 || firstSize == secondSize) {
                return List.of();
            }
            List<String> proof = new ArrayList<>();
            buildConsistencySubproofLocked((int) firstSize, 0, (int) secondSize, true, proof);
            return List.copyOf(proof);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Verifies an RFC 9162 Section 2.1.4.2 consistency proof between two tree heads.
     */
    public static boolean verifyConsistencyProof(
            long firstSize,
            String firstRootHex,
            long secondSize,
            String secondRootHex,
            List<String> proofHex
    ) {
        if (firstSize < 0 || secondSize < 0 || firstSize > secondSize
                || firstRootHex == null || secondRootHex == null || proofHex == null) {
            return false;
        }
        byte[] firstRoot = decodeSha256HexOrNull(firstRootHex);
        byte[] secondRoot = decodeSha256HexOrNull(secondRootHex);
        if (firstRoot == null || secondRoot == null) {
            return false;
        }

        if (firstSize == 0L) {
            if (!proofHex.isEmpty() || !CryptoUtils.constantTimeEquals(firstRoot, CryptoUtils.EMPTY_SHA256)) {
                return false;
            }
            return secondSize != 0L || CryptoUtils.constantTimeEquals(secondRoot, CryptoUtils.EMPTY_SHA256);
        }
        if (firstSize == secondSize) {
            return proofHex.isEmpty() && CryptoUtils.constantTimeEquals(firstRoot, secondRoot);
        }
        if (proofHex.isEmpty()) {
            return false;
        }

        List<byte[]> proof = new ArrayList<>(proofHex.size());
        for (String h : proofHex) {
            byte[] decoded = decodeSha256HexOrNull(h);
            if (decoded == null) {
                return false;
            }
            proof.add(decoded);
        }

        long fn = firstSize - 1;
        long sn = secondSize - 1;

        int idx = 0;
        byte[] fr;
        byte[] sr;
        if (Long.bitCount(firstSize) == 1) {
            // firstSize is an exact power of 2: firstRoot itself acts as the implicit first proof element.
            fr = firstRoot;
            sr = firstRoot;
        } else {
            fr = proof.get(0);
            sr = proof.get(0);
            idx = 1;
        }

        while ((fn & 1L) == 1L) {
            fn >>>= 1;
            sn >>>= 1;
        }

        for (; idx < proof.size(); idx++) {
            if (sn == 0L) {
                return false;
            }
            byte[] c = proof.get(idx);
            if ((fn & 1L) == 1L || fn == sn) {
                fr = CryptoUtils.merkleNode(c, fr);
                sr = CryptoUtils.merkleNode(c, sr);
                while ((fn & 1L) == 0L && fn != 0L) {
                    fn >>>= 1;
                    sn >>>= 1;
                }
            } else {
                sr = CryptoUtils.merkleNode(sr, c);
            }
            fn >>>= 1;
            sn >>>= 1;
        }

        if (sn != 0L) {
            return false;
        }
        return CryptoUtils.constantTimeEquals(fr, firstRoot)
                && CryptoUtils.constantTimeEquals(sr, secondRoot);
    }

    /**
     * Verifies sequential {@code seq}, {@code prevEntryHash} linkage from {@value #GENESIS_PREV_HASH},
     * and recomputed canonical {@code entryHash} across every entry in {@code entries}.
     */
    public static boolean verifyFullChain(List<AuditLogEntry> entries) {
        return verifyFullChain(entries, null);
    }

    /**
     * Verifies the full linear hash chain AND (when {@code actorKeyLookup != null}) verifies every
     * non-empty {@code actorSignature} against the corresponding actor public key.
     */
    public static boolean verifyFullChain(
            List<AuditLogEntry> entries,
            Function<String, PublicKey> actorKeyLookup
    ) {
        if (entries == null) {
            return false;
        }
        String expectedPrev = GENESIS_PREV_HASH;
        for (int i = 0; i < entries.size(); i++) {
            AuditLogEntry entry = entries.get(i);
            if (entry == null) {
                return false;
            }
            if (entry.seq() != i) {
                return false;
            }
            if (!CryptoUtils.constantTimeEquals(expectedPrev, normalizeHex(entry.prevEntryHash()))) {
                return false;
            }
            String expectedEntryHash = computeEntryHash(entry);
            if (!CryptoUtils.constantTimeEquals(expectedEntryHash, normalizeHex(entry.entryHash()))) {
                return false;
            }
            if (actorKeyLookup != null && entry.actorSignature() != null && !entry.actorSignature().isBlank()) {
                PublicKey pub = actorKeyLookup.apply(entry.actorKeyId());
                if (pub == null || !verifyEntrySignature(entry, pub)) {
                    return false;
                }
            }
            expectedPrev = expectedEntryHash;
        }
        return true;
    }

    /**
     * Computes the canonical SHA-256 {@code entryHash} of an {@link AuditLogEntry} (with {@code entryHash} omitted).
     */
    public static String computeEntryHash(AuditLogEntry entry) {
        Objects.requireNonNull(entry, "entry");
        JsonObject obj = SentinelGson.compact().toJsonTree(entry).getAsJsonObject();
        obj.remove("entryHash");
        return CryptoUtils.sha256Hex(CanonicalJson.canonicalizeElement(obj));
    }

    /**
     * Computes the RFC 9162 leaf hash {@code SHA-256(0x00 || JCS(entry))} for inclusion proof verification.
     */
    public static byte[] computeLeafHash(AuditLogEntry entry) {
        Objects.requireNonNull(entry, "entry");
        return CryptoUtils.merkleLeaf(CanonicalJson.canonicalizeUtf8(entry));
    }

    /**
     * Verifies an entry's Ed25519 {@code actorSignature} against {@code actorPublicKey}.
     */
    public static boolean verifyEntrySignature(AuditLogEntry entry, PublicKey actorPublicKey) {
        if (entry == null || actorPublicKey == null
                || entry.actorSignature() == null || entry.actorSignature().isBlank()) {
            return false;
        }
        return Ed25519KeyManager.verify(
                actorPublicKey,
                AUDIT_ENTRY_DOMAIN,
                canonicalEntrySignableBytes(entry),
                entry.actorSignature()
        );
    }

    private static byte[] canonicalEntrySignableBytes(AuditLogEntry entry) {
        JsonObject obj = SentinelGson.compact().toJsonTree(entry).getAsJsonObject();
        obj.remove("entryHash");
        obj.remove("actorSignature");
        return CanonicalJson.canonicalizeElement(obj).getBytes(StandardCharsets.UTF_8);
    }

    private void appendLeafHashLocked(byte[] leafHash) {
        byte[] current = leafHash;
        int level = 0;
        while (true) {
            if (level == levels.size()) {
                levels.add(new ArrayList<>());
            }
            List<byte[]> nodes = levels.get(level);
            nodes.add(current);
            int count = nodes.size();
            if ((count & 1) == 0) {
                current = CryptoUtils.merkleNode(nodes.get(count - 2), nodes.get(count - 1));
                level++;
            } else {
                break;
            }
        }
    }

    private byte[] computeSubtreeHashLocked(int lo, int hi) {
        int n = hi - lo;
        if (n == 0) {
            return CryptoUtils.EMPTY_SHA256;
        }
        if (Integer.bitCount(n) == 1 && (lo & (n - 1)) == 0) {
            int level = Integer.numberOfTrailingZeros(n);
            int idx = lo >>> level;
            return levels.get(level).get(idx);
        }
        int k = Integer.highestOneBit(n - 1);
        byte[] left = computeSubtreeHashLocked(lo, lo + k);
        byte[] right = computeSubtreeHashLocked(lo + k, hi);
        return CryptoUtils.merkleNode(left, right);
    }

    private List<String> generateInclusionProofLocked(long index, int treeSize) {
        if (treeSize <= 0 || index < 0 || index >= treeSize) {
            throw new IllegalArgumentException("Invalid inclusion index " + index + " for treeSize " + treeSize);
        }
        List<String> path = new ArrayList<>();
        buildInclusionPathLocked((int) index, 0, treeSize, path);
        return List.copyOf(path);
    }

    private void buildInclusionPathLocked(int index, int lo, int hi, List<String> out) {
        int n = hi - lo;
        if (n <= 1) {
            return;
        }
        int k = Integer.highestOneBit(n - 1);
        if (index < k) {
            buildInclusionPathLocked(index, lo, lo + k, out);
            out.add(CryptoUtils.toHex(computeSubtreeHashLocked(lo + k, hi)));
        } else {
            buildInclusionPathLocked(index - k, lo + k, hi, out);
            out.add(CryptoUtils.toHex(computeSubtreeHashLocked(lo, lo + k)));
        }
    }

    private void buildConsistencySubproofLocked(int m, int lo, int hi, boolean completeSubtree, List<String> out) {
        int n = hi - lo;
        if (m == n) {
            if (!completeSubtree) {
                out.add(CryptoUtils.toHex(computeSubtreeHashLocked(lo, hi)));
            }
            return;
        }
        int k = Integer.highestOneBit(n - 1);
        if (m <= k) {
            buildConsistencySubproofLocked(m, lo, lo + k, completeSubtree, out);
            out.add(CryptoUtils.toHex(computeSubtreeHashLocked(lo + k, hi)));
        } else {
            buildConsistencySubproofLocked(m - k, lo + k, hi, false, out);
            out.add(CryptoUtils.toHex(computeSubtreeHashLocked(lo, lo + k)));
        }
    }

    private static String normalizeHex(String hex) {
        return hex == null ? null : hex.toLowerCase(Locale.ROOT);
    }

    private static boolean isValidSha256Hex(String hex) {
        return decodeSha256HexOrNull(hex) != null;
    }

    private static byte[] decodeSha256HexOrNull(String hex) {
        if (hex == null || hex.length() != 64) {
            return null;
        }
        try {
            byte[] bytes = CryptoUtils.fromHex(hex);
            return bytes.length == SHA256_BYTES ? bytes : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
