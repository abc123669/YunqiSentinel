package cn.yunqimc.sentinel.crypto;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Clock;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * DoS-safe anti-replay and signature verification guard for signed HTTP requests.
 *
 * <p>Enforces the strict verification order:
 * <ol>
 *   <li>Timestamp within {@code ±maxSkewSec} (default {@code ±60s}).</li>
 *   <li>Body SHA-256 constant-time match against {@code X-YS-Body-SHA256}.</li>
 *   <li>Ed25519 signature verification against the caller's public key.</li>
 *   <li><strong>ONLY AFTER</strong> signature verification succeeds, atomically record {@code (keyId, nonce)}
 *       in a bounded TTL map, rejecting duplicates with {@link RejectReason#REPLAY_DETECTED}.</li>
 * </ol>
 * This prevents unauthenticated traffic from flooding or poisoning the replay cache.
 */
public final class ReplayGuard {
    public static final long DEFAULT_MAX_SKEW_SEC = 60L;
    public static final long DEFAULT_NONCE_TTL_SEC = 120L;
    public static final int DEFAULT_MAX_ENTRIES = 100_000;
    public static final int DEFAULT_MAX_ENTRIES_PER_KEY = 4_096;
    private static final int MIN_NONCE_LENGTH = 8;
    private static final int MAX_NONCE_LENGTH = 128;
    private static final int PERIODIC_PRUNE_MASK = 1023;

    public enum RejectReason {
        NONE,
        MISSING_HEADERS,
        TIMESTAMP_OUT_OF_RANGE,
        BODY_HASH_MISMATCH,
        UNKNOWN_KEY,
        INVALID_SIGNATURE,
        REPLAY_DETECTED,
        REPLAY_CACHE_FULL
    }

    public record VerifyResult(boolean accepted, RejectReason reason, String detail) {
        public static VerifyResult ok() {
            return new VerifyResult(true, RejectReason.NONE, "OK");
        }

        public static VerifyResult reject(RejectReason reason, String detail) {
            return new VerifyResult(false, reason, detail);
        }
    }

    private static final class KeyBucket {
        final HashMap<String, Long> nonces = new HashMap<>();
        volatile int size;
    }

    private final Clock clock;
    private final long maxSkewSec;
    private final long nonceTtlSec;
    private final int maxEntries;
    private final int maxEntriesPerKey;
    private final ConcurrentHashMap<String, KeyBucket> seenNoncesByKey = new ConcurrentHashMap<>();
    private final AtomicInteger totalEntries = new AtomicInteger();
    private final AtomicInteger acceptedCounter = new AtomicInteger();
    private final AtomicLong lastPruneSec = new AtomicLong(Long.MIN_VALUE);
    private final AtomicLong pruneExecutionCount = new AtomicLong();

    public ReplayGuard() {
        this(Clock.systemUTC(), DEFAULT_MAX_SKEW_SEC, DEFAULT_NONCE_TTL_SEC, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRIES_PER_KEY);
    }

    public ReplayGuard(Clock clock) {
        this(clock, DEFAULT_MAX_SKEW_SEC, DEFAULT_NONCE_TTL_SEC, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRIES_PER_KEY);
    }

    public ReplayGuard(Clock clock, long maxSkewSec, long nonceTtlSec, int maxEntries) {
        this(clock, maxSkewSec, nonceTtlSec, maxEntries, Math.min(DEFAULT_MAX_ENTRIES_PER_KEY, maxEntries));
    }

    public ReplayGuard(Clock clock, long maxSkewSec, long nonceTtlSec, int maxEntries, int maxEntriesPerKey) {
        this.clock = Objects.requireNonNull(clock, "clock");
        if (maxSkewSec < 0) {
            throw new IllegalArgumentException("maxSkewSec must be >= 0");
        }
        if (nonceTtlSec < maxSkewSec) {
            throw new IllegalArgumentException("nonceTtlSec must be >= maxSkewSec");
        }
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        if (maxEntriesPerKey <= 0) {
            throw new IllegalArgumentException("maxEntriesPerKey must be positive");
        }
        if (maxEntriesPerKey > maxEntries) {
            throw new IllegalArgumentException("maxEntriesPerKey must be <= maxEntries");
        }
        this.maxSkewSec = maxSkewSec;
        this.nonceTtlSec = nonceTtlSec;
        this.maxEntries = maxEntries;
        this.maxEntriesPerKey = maxEntriesPerKey;
    }

    /**
     * Verifies a signed request with a pre-resolved {@link PublicKey}.
     */
    public VerifyResult verify(
            String method,
            String path,
            byte[] body,
            RequestSigner.SignedHeaders headers,
            PublicKey publicKey
    ) {
        return verify(method, path, body, headers, ignoredKeyId -> publicKey);
    }

    /**
     * Verifies a signed request from raw HTTP headers using a lazy public-key lookup function.
     * The key lookup is only invoked after timestamp and body SHA-256 validation succeed.
     */
    public VerifyResult verifyHeaders(
            String method,
            String path,
            byte[] body,
            Map<String, String> rawHeaders,
            Function<String, PublicKey> keyLookup
    ) {
        RequestSigner.SignedHeaders headers = RequestSigner.SignedHeaders.fromHeaderMap(rawHeaders);
        if (headers == null) {
            return VerifyResult.reject(RejectReason.MISSING_HEADERS, "Missing or malformed X-YS-* authentication headers");
        }
        return verify(method, path, body, headers, keyLookup);
    }

    /**
     * Executes the 4-stage DoS-safe verification pipeline.
     */
    public VerifyResult verify(
            String method,
            String path,
            byte[] body,
            RequestSigner.SignedHeaders headers,
            Function<String, PublicKey> keyLookup
    ) {
        if (headers == null
                || isBlank(method)
                || isBlank(path)
                || isBlank(headers.keyId())
                || isBlank(headers.nonce())
                || isBlank(headers.bodySha256Hex())
                || isBlank(headers.signature())) {
            return VerifyResult.reject(RejectReason.MISSING_HEADERS, "Missing required signed request fields");
        }
        if (headers.nonce().length() < MIN_NONCE_LENGTH || headers.nonce().length() > MAX_NONCE_LENGTH) {
            return VerifyResult.reject(RejectReason.MISSING_HEADERS, "Nonce length out of allowed range");
        }
        if (headers.bodySha256Hex().length() != 64) {
            return VerifyResult.reject(RejectReason.BODY_HASH_MISMATCH, "Invalid X-YS-Body-SHA256 hex length");
        }

        // Step 1: Timestamp within ±maxSkewSec (default ±60s) — O(1), overflow-safe, zero crypto/memory work.
        long ts = headers.timestampSec();
        long nowSec = clock.instant().getEpochSecond();
        long minAllowed = safeSubtract(nowSec, maxSkewSec);
        long maxAllowed = safeAdd(nowSec, maxSkewSec);
        if (ts < 0L || ts < minAllowed || ts > maxAllowed) {
            return VerifyResult.reject(
                    RejectReason.TIMESTAMP_OUT_OF_RANGE,
                    "Request timestamp " + ts + " outside allowed window ["
                            + Math.max(0L, minAllowed) + ", " + maxAllowed + "]"
            );
        }

        // Step 2: Body SHA-256 constant-time match — rejects tampered bodies before asymmetric crypto.
        byte[] safeBody = (body == null) ? new byte[0] : body;
        String actualBodySha = CryptoUtils.sha256Hex(safeBody);
        String claimedBodySha = headers.bodySha256Hex().toLowerCase(Locale.ROOT);
        if (!CryptoUtils.constantTimeEquals(actualBodySha, claimedBodySha)) {
            return VerifyResult.reject(RejectReason.BODY_HASH_MISMATCH, "Request body SHA-256 mismatch");
        }

        // Step 3: Ed25519 signature verification — resolves key & validates cryptographic authenticity.
        String canonical;
        try {
            canonical = RequestSigner.buildCanonicalRequest(
                    method,
                    path,
                    headers.keyId(),
                    headers.timestampSec(),
                    headers.nonce(),
                    actualBodySha
            );
        } catch (IllegalArgumentException e) {
            return VerifyResult.reject(RejectReason.MISSING_HEADERS, e.getMessage());
        }

        PublicKey publicKey = (keyLookup == null) ? null : keyLookup.apply(headers.keyId());
        if (publicKey == null) {
            return VerifyResult.reject(RejectReason.UNKNOWN_KEY, "Unknown keyId: " + headers.keyId());
        }

        boolean sigValid = Ed25519KeyManager.verify(
                publicKey,
                RequestSigner.REQUEST_DOMAIN,
                canonical.getBytes(StandardCharsets.UTF_8),
                headers.signature()
        );
        if (!sigValid) {
            return VerifyResult.reject(RejectReason.INVALID_SIGNATURE, "Ed25519 request signature verification failed");
        }

        // Step 4: ONLY AFTER signature passes — atomically check and record (keyId, nonce) in bounded TTL map.
        String keyId = headers.keyId();
        String nonce = headers.nonce();
        KeyBucket existingBucket = seenNoncesByKey.get(keyId);
        if (totalEntries.get() >= maxEntries
                || (existingBucket != null && existingBucket.size >= maxEntriesPerKey)) {
            maybePruneExpired(nowSec);
        }

        // Ensure nonce does not expire before the request's own timestamp validity window closes.
        long expiresAt = Math.max(safeAdd(nowSec, nonceTtlSec), safeAdd(safeAdd(ts, maxSkewSec), 1L));
        boolean[] replay = new boolean[1];
        boolean[] cacheFull = new boolean[1];
        boolean[] keyLimitReached = new boolean[1];

        seenNoncesByKey.compute(keyId, (k, bucket) -> {
            if (bucket != null) {
                Long existingExpiry = bucket.nonces.get(nonce);
                if (existingExpiry != null && existingExpiry > nowSec) {
                    replay[0] = true;
                    return bucket;
                }
                if (existingExpiry != null) {
                    // Expired entry for the same (keyId, nonce): overwrite in place without changing counts.
                    bucket.nonces.put(nonce, expiresAt);
                    return bucket;
                }
                if (bucket.nonces.size() >= maxEntriesPerKey) {
                    keyLimitReached[0] = true;
                    return bucket;
                }
            }
            if (!tryReserveGlobalSlot()) {
                cacheFull[0] = true;
                return bucket;
            }
            KeyBucket target = (bucket != null) ? bucket : new KeyBucket();
            target.nonces.put(nonce, expiresAt);
            target.size = target.nonces.size();
            return target;
        });

        if (replay[0]) {
            return VerifyResult.reject(RejectReason.REPLAY_DETECTED, "Duplicate nonce for keyId " + keyId);
        }
        if (keyLimitReached[0]) {
            return VerifyResult.reject(
                    RejectReason.REPLAY_CACHE_FULL,
                    "Per-key replay cache capacity (" + maxEntriesPerKey + ") reached for keyId " + keyId
            );
        }
        if (cacheFull[0]) {
            return VerifyResult.reject(RejectReason.REPLAY_CACHE_FULL, "Replay cache capacity reached");
        }

        if ((acceptedCounter.incrementAndGet() & PERIODIC_PRUNE_MASK) == 0) {
            maybePruneExpired(nowSec);
        }
        return VerifyResult.ok();
    }

    /**
     * Removes all expired nonce entries as of the current clock time and returns the number pruned.
     */
    public int pruneExpired() {
        return pruneExpired(clock.instant().getEpochSecond());
    }

    public int pruneExpired(long nowEpochSec) {
        pruneExecutionCount.incrementAndGet();
        int[] totalRemoved = new int[1];
        for (String keyId : seenNoncesByKey.keySet()) {
            seenNoncesByKey.computeIfPresent(keyId, (k, bucket) -> {
                int removedForKey = 0;
                Iterator<Map.Entry<String, Long>> it = bucket.nonces.entrySet().iterator();
                while (it.hasNext()) {
                    Map.Entry<String, Long> entry = it.next();
                    Long expiry = entry.getValue();
                    if (expiry == null || expiry <= nowEpochSec) {
                        it.remove();
                        removedForKey++;
                    }
                }
                if (removedForKey > 0) {
                    totalEntries.addAndGet(-removedForKey);
                    totalRemoved[0] += removedForKey;
                    bucket.size = bucket.nonces.size();
                }
                return bucket.nonces.isEmpty() ? null : bucket;
            });
        }
        return totalRemoved[0];
    }

    public int size() {
        return totalEntries.get();
    }

    public int sizeForKey(String keyId) {
        if (keyId == null) {
            return 0;
        }
        KeyBucket bucket = seenNoncesByKey.get(keyId);
        return bucket == null ? 0 : bucket.size;
    }

    public long maxSkewSec() {
        return maxSkewSec;
    }

    public long nonceTtlSec() {
        return nonceTtlSec;
    }

    public int maxEntries() {
        return maxEntries;
    }

    public int maxEntriesPerKey() {
        return maxEntriesPerKey;
    }

    /**
     * Package-private test hook reporting how many times {@link #pruneExpired(long)} actually scanned the cache.
     */
    long pruneExecutionCountForTest() {
        return pruneExecutionCount.get();
    }

    private void maybePruneExpired(long nowSec) {
        long prev = lastPruneSec.get();
        if (nowSec <= prev) {
            return;
        }
        if (lastPruneSec.compareAndSet(prev, nowSec)) {
            pruneExpired(nowSec);
        }
    }

    private boolean tryReserveGlobalSlot() {
        while (true) {
            int current = totalEntries.get();
            if (current >= maxEntries) {
                return false;
            }
            if (totalEntries.compareAndSet(current, current + 1)) {
                return true;
            }
        }
    }

    private static long safeSubtract(long a, long b) {
        try {
            return Math.subtractExact(a, b);
        } catch (ArithmeticException e) {
            return b >= 0L ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
    }

    private static long safeAdd(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException e) {
            return b >= 0L ? Long.MAX_VALUE : Long.MIN_VALUE;
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
