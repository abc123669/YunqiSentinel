package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * Disk-backed, FIFO, idempotency-deduplicated JSONL spool queue ({@code <dataDir>/outbound-spool.jsonl})
 * for resilient offline operation when the Federation Hub is unreachable or returns transient 5xx/timeout errors.
 *
 * <p>Bounded to {@value #DEFAULT_MAX_ITEMS} items by default and rewrites the spool file atomically
 * when drained so succeeded items are never replayed after restart.
 */
public final class OfflineSpoolQueue {
    private static final Logger LOG = LoggerFactory.getLogger(OfflineSpoolQueue.class);

    public static final String SPOOL_FILE_NAME = "outbound-spool.jsonl";
    public static final int DEFAULT_MAX_ITEMS = 5_000;

    /**
     * Outcome reported by a {@link SpoolSender} for a single delivery attempt.
     */
    public enum DeliveryStatus {
        /** Item was accepted by the Hub and must be removed from the spool. */
        DELIVERED,
        /** Transient failure (network error, timeout, 5xx, 429); keep in queue and stop draining to preserve FIFO. */
        RETRY_LATER,
        /** Permanent client-side rejection (4xx) or corrupted payload; drop from queue so it cannot stall FIFO. */
        DROP_PERMANENT
    }

    /**
     * Callback invoked by {@link #drain(SpoolSender)} for each pending {@link SpoolItem} in FIFO order.
     */
    @FunctionalInterface
    public interface SpoolSender {
        DeliveryStatus send(SpoolItem item);
    }

    /**
     * Persisted outbound request item awaiting delivery to the Federation Hub.
     */
    public record SpoolItem(
            String idempotencyKey,
            String method,
            String path,
            ConsentTier requiredTier,
            String bodyJson,
            String bodySha256,
            long enqueuedAtEpochSec,
            int attempts,
            String lastError
    ) {
        public SpoolItem {
            if (idempotencyKey == null || idempotencyKey.isBlank()) {
                throw new IllegalArgumentException("idempotencyKey must not be blank");
            }
            if (method == null || method.isBlank()) {
                throw new IllegalArgumentException("method must not be blank");
            }
            if (path == null || path.isBlank()) {
                throw new IllegalArgumentException("path must not be blank");
            }
            idempotencyKey = idempotencyKey.trim();
            method = method.trim().toUpperCase(Locale.ROOT);
            path = path.trim();
            requiredTier = (requiredTier == null) ? ConsentTier.TIER_2_VERIFIED_EVIDENCE : requiredTier;
            bodyJson = (bodyJson == null) ? "" : bodyJson;
            bodySha256 = (bodySha256 == null || bodySha256.isBlank())
                    ? CryptoUtils.sha256Hex(bodyJson.getBytes(StandardCharsets.UTF_8))
                    : bodySha256.trim().toLowerCase(Locale.ROOT);
            attempts = Math.max(0, attempts);
            lastError = (lastError == null) ? "" : lastError;
        }

        public static SpoolItem create(
                String idempotencyKey,
                String method,
                String path,
                ConsentTier requiredTier,
                String bodyJson
        ) {
            return create(idempotencyKey, method, path, requiredTier, bodyJson, "");
        }

        public static SpoolItem create(
                String idempotencyKey,
                String method,
                String path,
                ConsentTier requiredTier,
                String bodyJson,
                String initialError
        ) {
            String safeBody = (bodyJson == null) ? "" : bodyJson;
            String sha = CryptoUtils.sha256Hex(safeBody.getBytes(StandardCharsets.UTF_8));
            return new SpoolItem(
                    idempotencyKey,
                    method,
                    path,
                    requiredTier,
                    safeBody,
                    sha,
                    Instant.now().getEpochSecond(),
                    0,
                    initialError == null ? "" : initialError
            );
        }

        public SpoolItem withAttemptIncremented(String error) {
            return new SpoolItem(
                    idempotencyKey,
                    method,
                    path,
                    requiredTier,
                    bodyJson,
                    bodySha256,
                    enqueuedAtEpochSec,
                    attempts + 1,
                    error == null ? "" : error
            );
        }

        public boolean verifyIntegrity() {
            String actualSha = CryptoUtils.sha256Hex(bodyJson.getBytes(StandardCharsets.UTF_8));
            return CryptoUtils.constantTimeEquals(actualSha, bodySha256);
        }
    }

    private final Path dataDir;
    private final Path spoolFile;
    private final int maxItems;
    private final Object queueLock = new Object();
    private final Object drainLock = new Object();
    private final LinkedHashMap<String, SpoolItem> pending = new LinkedHashMap<>();

    public OfflineSpoolQueue(Path dataDir) {
        this(dataDir, DEFAULT_MAX_ITEMS);
    }

    public OfflineSpoolQueue(Path dataDir, int maxItems) {
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        if (maxItems <= 0) {
            throw new IllegalArgumentException("maxItems must be positive: " + maxItems);
        }
        this.spoolFile = dataDir.resolve(SPOOL_FILE_NAME);
        this.maxItems = maxItems;
        loadFromDiskLocked();
    }

    public Path spoolFilePath() {
        return spoolFile;
    }

    public int maxItems() {
        return maxItems;
    }

    public int size() {
        synchronized (queueLock) {
            return pending.size();
        }
    }

    public boolean isEmpty() {
        return size() == 0;
    }

    /**
     * Returns an immutable FIFO snapshot of all currently queued items.
     */
    public List<SpoolItem> peekAll() {
        synchronized (queueLock) {
            return List.copyOf(pending.values());
        }
    }

    /**
     * Appends {@code item} to the bounded, deduplicated disk spool.
     *
     * @return {@code true} if newly enqueued; {@code false} if already queued (same {@code idempotencyKey})
     *         or if the queue has reached {@link #maxItems()}.
     */
    public boolean enqueue(SpoolItem item) {
        Objects.requireNonNull(item, "item");
        synchronized (queueLock) {
            if (pending.containsKey(item.idempotencyKey())) {
                return false;
            }
            if (pending.size() >= maxItems) {
                LOG.warn("Offline spool queue is full ({} items); dropping new item {}", maxItems, item.idempotencyKey());
                return false;
            }
            try {
                Files.createDirectories(dataDir);
                byte[] lineBytes = (SentinelGson.compact().toJson(item) + "\n").getBytes(StandardCharsets.UTF_8);
                Files.write(
                        spoolFile,
                        lineBytes,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.APPEND,
                        StandardOpenOption.WRITE
                );
                pending.put(item.idempotencyKey(), item);
                return true;
            } catch (IOException e) {
                LOG.error("Failed to append item {} to offline spool {}", item.idempotencyKey(), spoolFile, e);
                return false;
            }
        }
    }

    /**
     * Convenience helper where {@code true} maps to {@link DeliveryStatus#DELIVERED}
     * and {@code false} maps to {@link DeliveryStatus#RETRY_LATER}.
     */
    public int drainIf(Predicate<SpoolItem> sender) {
        Objects.requireNonNull(sender, "sender");
        return drain(item -> sender.test(item) ? DeliveryStatus.DELIVERED : DeliveryStatus.RETRY_LATER);
    }

    /**
     * Retries pending items in strict FIFO order without blocking concurrent {@link #enqueue} calls
     * during network I/O, then atomically rewrites {@code outbound-spool.jsonl} removing delivered/dropped items.
     *
     * @return the number of items successfully delivered during this drain pass
     */
    public int drain(SpoolSender sender) {
        Objects.requireNonNull(sender, "sender");
        synchronized (drainLock) {
            List<SpoolItem> snapshot;
            synchronized (queueLock) {
                if (pending.isEmpty()) {
                    return 0;
                }
                snapshot = new ArrayList<>(pending.values());
            }

            List<String> keysToRemove = new ArrayList<>();
            Map<String, SpoolItem> updatedItems = new LinkedHashMap<>();
            int deliveredCount = 0;

            for (SpoolItem item : snapshot) {
                if (!item.verifyIntegrity()) {
                    LOG.warn("Dropping corrupted spool item {} (bodySha256 mismatch)", item.idempotencyKey());
                    keysToRemove.add(item.idempotencyKey());
                    continue;
                }
                DeliveryStatus outcome;
                String errorDetail = "";
                try {
                    outcome = sender.send(item);
                    if (outcome == null) {
                        outcome = DeliveryStatus.RETRY_LATER;
                        errorDetail = "Null delivery status";
                    }
                } catch (RuntimeException ex) {
                    LOG.warn("Spool sender threw exception for {}: {}", item.idempotencyKey(), ex.getMessage());
                    outcome = DeliveryStatus.RETRY_LATER;
                    errorDetail = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
                }

                if (outcome == DeliveryStatus.DELIVERED) {
                    keysToRemove.add(item.idempotencyKey());
                    deliveredCount++;
                } else if (outcome == DeliveryStatus.DROP_PERMANENT) {
                    LOG.warn("Dropping permanently rejected spool item {} ({} {})",
                            item.idempotencyKey(), item.method(), item.path());
                    keysToRemove.add(item.idempotencyKey());
                } else {
                    updatedItems.put(item.idempotencyKey(), item.withAttemptIncremented(errorDetail));
                    // Stop draining on transient failure to preserve FIFO order and avoid storming a down hub.
                    break;
                }
            }

            if (!keysToRemove.isEmpty() || !updatedItems.isEmpty()) {
                synchronized (queueLock) {
                    for (String key : keysToRemove) {
                        pending.remove(key);
                    }
                    for (Map.Entry<String, SpoolItem> entry : updatedItems.entrySet()) {
                        if (pending.containsKey(entry.getKey())) {
                            pending.put(entry.getKey(), entry.getValue());
                        }
                    }
                    rewriteSpoolAtomicallyLocked();
                }
            }

            return deliveredCount;
        }
    }

    /**
     * Removes all pending items from memory and atomically truncates the disk spool file.
     */
    public void clear() {
        synchronized (drainLock) {
            synchronized (queueLock) {
                pending.clear();
                rewriteSpoolAtomicallyLocked();
            }
        }
    }

    private void loadFromDiskLocked() {
        if (!Files.exists(spoolFile)) {
            return;
        }
        try {
            List<String> lines = Files.readAllLines(spoolFile, StandardCharsets.UTF_8);
            for (String rawLine : lines) {
                String line = rawLine.trim();
                if (line.isEmpty()) {
                    continue;
                }
                try {
                    SpoolItem item = SentinelGson.compact().fromJson(line, SpoolItem.class);
                    if (item == null || item.idempotencyKey() == null || item.idempotencyKey().isBlank()) {
                        continue;
                    }
                    if (!item.verifyIntegrity()) {
                        LOG.warn("Skipping corrupted spool entry {} during load", item.idempotencyKey());
                        continue;
                    }
                    if (!pending.containsKey(item.idempotencyKey()) && pending.size() < maxItems) {
                        pending.put(item.idempotencyKey(), item);
                    }
                } catch (JsonSyntaxException | IllegalArgumentException e) {
                    LOG.warn("Skipping malformed spool line in {}: {}", spoolFile, e.getMessage());
                }
            }
        } catch (IOException e) {
            LOG.warn("Failed to read offline spool file {}; starting empty", spoolFile, e);
        }
    }

    private void rewriteSpoolAtomicallyLocked() {
        try {
            Files.createDirectories(dataDir);
            StringBuilder sb = new StringBuilder();
            for (SpoolItem item : pending.values()) {
                sb.append(SentinelGson.compact().toJson(item)).append('\n');
            }
            Path tmp = Files.createTempFile(dataDir, ".ys-spool-", ".tmp");
            try {
                Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
                try {
                    Files.move(tmp, spoolFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException ignored) {
                    Files.move(tmp, spoolFile, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            LOG.error("Failed to atomically rewrite offline spool file {}", spoolFile, e);
        }
    }
}
