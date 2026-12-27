package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Local cryptographic pin store ({@code <dataDir>/sth-pin.json}) for the Federation Hub's latest
 * verified {@link SignedTreeHead}.
 *
 * <p>On every Hub sync, validates the Hub's Ed25519 STH signature and enforces append-only RFC 9162
 * transparency invariants via {@link MerkleAuditLog#verifyConsistencyProof}. Any rollback, split-view
 * root rewrite, invalid signature, or forged consistency proof raises {@link HubEquivocationAlert}
 * and strictly refuses to overwrite the locally pinned STH.
 */
public final class SthPinStore {
    private static final Logger LOG = LoggerFactory.getLogger(SthPinStore.class);

    public static final String PIN_FILE_NAME = "sth-pin.json";

    private final Path dataDir;
    private final Path pinFile;
    private final Object lock = new Object();
    private SignedTreeHead pinned;

    public SthPinStore(Path dataDir) {
        this(dataDir, PIN_FILE_NAME);
    }

    public SthPinStore(Path dataDir, String pinFileName) {
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        String safeName = (pinFileName == null || pinFileName.isBlank()) ? PIN_FILE_NAME : pinFileName.trim();
        this.pinFile = dataDir.resolve(safeName);
        this.pinned = loadFromDisk();
    }

    public void resetPin() throws IOException {
        synchronized (lock) {
            this.pinned = null;
            Files.deleteIfExists(pinFile);
        }
    }

    public Path pinFilePath() {
        return pinFile;
    }

    public Optional<SignedTreeHead> getPinned() {
        synchronized (lock) {
            return Optional.ofNullable(pinned);
        }
    }

    /**
     * Verifies {@code newSth} against {@code hubPublicKey} and (if a previous STH is pinned and
     * the tree grew) verifies {@code consistencyProofHex} via RFC 9162 before atomically updating
     * {@code <dataDir>/sth-pin.json}.
     *
     * @throws HubEquivocationAlert if signature verification fails, the tree rolled back, the root
     *                              diverged at the same tree size, or the consistency proof is missing/invalid
     */
    public SthVerificationResult verifyAndPin(
            SignedTreeHead newSth,
            List<String> consistencyProofHex,
            PublicKey hubPublicKey
    ) {
        synchronized (lock) {
            if (hubPublicKey == null || newSth == null || !MerkleAuditLog.verifySignedTreeHead(newSth, hubPublicKey)) {
                throw new HubEquivocationAlert(
                        HubEquivocationAlert.Reason.INVALID_SIGNATURE,
                        "Hub SignedTreeHead failed Ed25519 signature verification",
                        pinned,
                        newSth
                );
            }

            // First-time bootstrap (no prior pin)
            if (pinned == null) {
                persistAtomicallyLocked(newSth);
                pinned = newSth;
                return SthVerificationResult.bootstrapped(newSth);
            }

            SignedTreeHead currentPin = pinned;

            if (!Objects.equals(currentPin.origin(), newSth.origin())) {
                throw new HubEquivocationAlert(
                        HubEquivocationAlert.Reason.ORIGIN_MISMATCH,
                        "Hub STH origin mismatch: pinned=" + currentPin.origin() + ", received=" + newSth.origin(),
                        currentPin,
                        newSth
                );
            }

            // Rollback detection: append-only log must never shrink
            if (newSth.treeSize() < currentPin.treeSize()) {
                throw new HubEquivocationAlert(
                        HubEquivocationAlert.Reason.TREE_ROLLBACK,
                        "Hub transparency log rollback detected: pinned treeSize=" + currentPin.treeSize()
                                + ", received treeSize=" + newSth.treeSize(),
                        currentPin,
                        newSth
                );
            }

            // Same tree size: root hash MUST match byte-for-byte
            if (newSth.treeSize() == currentPin.treeSize()) {
                String pinnedRoot = normalizeHex(currentPin.rootHashHex());
                String newRoot = normalizeHex(newSth.rootHashHex());
                if (!CryptoUtils.constantTimeEquals(pinnedRoot, newRoot)) {
                    throw new HubEquivocationAlert(
                            HubEquivocationAlert.Reason.ROOT_MISMATCH_SAME_SIZE,
                            "Hub equivocation detected at treeSize=" + currentPin.treeSize()
                                    + ": pinned root=" + pinnedRoot + ", received root=" + newRoot,
                            currentPin,
                            newSth
                    );
                }
                if (newSth.timestampEpochSec() > currentPin.timestampEpochSec()) {
                    persistAtomicallyLocked(newSth);
                    pinned = newSth;
                }
                return SthVerificationResult.unchanged(currentPin, newSth);
            }

            // Tree grew: newSth.treeSize() > currentPin.treeSize()
            List<String> proof = (consistencyProofHex == null) ? List.of() : consistencyProofHex;
            if (currentPin.treeSize() > 0L && proof.isEmpty()) {
                throw new HubEquivocationAlert(
                        HubEquivocationAlert.Reason.MISSING_CONSISTENCY_PROOF,
                        "Hub failed to provide RFC 9162 consistency proof for growth from "
                                + currentPin.treeSize() + " to " + newSth.treeSize(),
                        currentPin,
                        newSth
                );
            }

            boolean consistent = MerkleAuditLog.verifyConsistencyProof(
                    currentPin.treeSize(),
                    currentPin.rootHashHex(),
                    newSth.treeSize(),
                    newSth.rootHashHex(),
                    proof
            );
            if (!consistent) {
                throw new HubEquivocationAlert(
                        HubEquivocationAlert.Reason.INVALID_CONSISTENCY_PROOF,
                        "RFC 9162 consistency proof verification failed for growth from "
                                + currentPin.treeSize() + " to " + newSth.treeSize()
                                + " (possible history rewrite or forged proof)",
                        currentPin,
                        newSth
                );
            }

            persistAtomicallyLocked(newSth);
            pinned = newSth;
            return SthVerificationResult.consistentGrowth(currentPin, newSth);
        }
    }

    private SignedTreeHead loadFromDisk() {
        if (!Files.exists(pinFile)) {
            return null;
        }
        try {
            String json = Files.readString(pinFile, StandardCharsets.UTF_8);
            if (json.isBlank()) {
                return null;
            }
            return SentinelGson.compact().fromJson(json, SignedTreeHead.class);
        } catch (IOException | JsonSyntaxException e) {
            LOG.warn("Failed to load pinned STH from {}", pinFile, e);
            return null;
        }
    }

    private void persistAtomicallyLocked(SignedTreeHead sth) {
        try {
            Files.createDirectories(dataDir);
            String json = SentinelGson.pretty().toJson(sth) + "\n";
            Path tmp = Files.createTempFile(dataDir, ".ys-sth-", ".tmp");
            try {
                Files.writeString(tmp, json, StandardCharsets.UTF_8);
                try {
                    Files.move(tmp, pinFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException ignored) {
                    Files.move(tmp, pinFile, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to persist STH pin to " + pinFile, e);
        }
    }

    private static String normalizeHex(String hex) {
        return hex == null ? "" : hex.trim().toLowerCase(Locale.ROOT);
    }
}
