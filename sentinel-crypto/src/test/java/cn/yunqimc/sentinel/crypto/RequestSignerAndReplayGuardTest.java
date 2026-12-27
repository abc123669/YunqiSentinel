package cn.yunqimc.sentinel.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class RequestSignerAndReplayGuardTest {

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(long epochSec) {
            this.current = Instant.ofEpochSecond(epochSec);
        }

        void advanceSeconds(long seconds) {
            this.current = this.current.plusSeconds(seconds);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }

    @Test
    void canonicalRequestAndHeaderMapRoundTrip() {
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = "{\"reportId\":\"r1\"}".getBytes(StandardCharsets.UTF_8);
        long ts = 1_750_000_000L;

        RequestSigner.SignedHeaders signed = RequestSigner.signRequest(
                kp.getPrivate(), keyId, "post", "/api/v1/reports", body, ts, "nonce_1234567890"
        );
        String expectedCanonical = "YUNQISENTINEL-REQ-V1\nPOST\n/api/v1/reports\n"
                + keyId + "\n" + ts + "\nnonce_1234567890\n" + CryptoUtils.sha256Hex(body);
        assertEquals(
                expectedCanonical,
                RequestSigner.buildCanonicalRequest("post", "/api/v1/reports", keyId, ts, "nonce_1234567890", CryptoUtils.sha256Hex(body))
        );

        Map<String, String> headers = signed.toHeaderMap();
        assertEquals(keyId, headers.get(RequestSigner.HEADER_KEY_ID));
        assertEquals(Long.toString(ts), headers.get(RequestSigner.HEADER_TIMESTAMP));
        assertEquals("nonce_1234567890", headers.get(RequestSigner.HEADER_NONCE));
        assertEquals(CryptoUtils.sha256Hex(body), headers.get(RequestSigner.HEADER_BODY_SHA256));
        assertEquals(signed.signature(), headers.get(RequestSigner.HEADER_SIGNATURE));

        // Case-insensitive HTTP/2 lowercase header parsing
        Map<String, String> lowerHeaders = new HashMap<>();
        headers.forEach((k, v) -> lowerHeaders.put(k.toLowerCase(Locale.ROOT), v));
        assertEquals(signed, RequestSigner.SignedHeaders.fromHeaderMap(lowerHeaders));

        assertTrue(RequestSigner.verifySignature(kp.getPublic(), "POST", "/api/v1/reports", body, signed));
        assertFalse(RequestSigner.verifySignature(kp.getPublic(), "GET", "/api/v1/reports", body, signed));
        assertFalse(RequestSigner.verifySignature(kp.getPublic(), "POST", "/api/v1/other", body, signed));
        assertFalse(RequestSigner.verifySignature(kp.getPublic(), "POST", "/api/v1/reports", "tampered".getBytes(StandardCharsets.UTF_8), signed));
    }

    @Test
    void dosSafeVerificationOrderAndNoUnauthenticatedNoncePoisoning() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        ReplayGuard guard = new ReplayGuard(clock);

        KeyPair serverKp = Ed25519KeyManager.generateKeyPair();
        KeyPair attackerKp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(serverKp.getPublic(), "srv");
        byte[] body = "{\"action\":\"sync\"}".getBytes(StandardCharsets.UTF_8);
        String sharedNonce = "shared_nonce_abcdefgh";

        AtomicInteger lookupCalls = new AtomicInteger();

        // 1. Out-of-window timestamp fails FIRST without calling keyLookup or touching replay cache
        RequestSigner.SignedHeaders stale = RequestSigner.signRequest(
                attackerKp.getPrivate(), keyId, "POST", "/api/v1/sync", body, now - 61, sharedNonce
        );
        ReplayGuard.VerifyResult r1 = guard.verify("POST", "/api/v1/sync", "wrong".getBytes(StandardCharsets.UTF_8), stale, id -> {
            lookupCalls.incrementAndGet();
            return serverKp.getPublic();
        });
        assertFalse(r1.accepted());
        assertEquals(ReplayGuard.RejectReason.TIMESTAMP_OUT_OF_RANGE, r1.reason());
        assertEquals(0, lookupCalls.get());
        assertEquals(0, guard.size());

        // 2. Body SHA-256 mismatch fails SECOND without calling keyLookup or touching replay cache
        RequestSigner.SignedHeaders badBody = RequestSigner.signRequest(
                attackerKp.getPrivate(), keyId, "POST", "/api/v1/sync", body, now, sharedNonce
        );
        ReplayGuard.VerifyResult r2 = guard.verify("POST", "/api/v1/sync", "tampered-body".getBytes(StandardCharsets.UTF_8), badBody, id -> {
            lookupCalls.incrementAndGet();
            return serverKp.getPublic();
        });
        assertFalse(r2.accepted());
        assertEquals(ReplayGuard.RejectReason.BODY_HASH_MISMATCH, r2.reason());
        assertEquals(0, lookupCalls.get());
        assertEquals(0, guard.size());

        // 3. Forged signature fails THIRD and MUST NOT record (keyId, sharedNonce) in replay map!
        ReplayGuard.VerifyResult r3 = guard.verify("POST", "/api/v1/sync", body, badBody, id -> {
            lookupCalls.incrementAndGet();
            return serverKp.getPublic();
        });
        assertFalse(r3.accepted());
        assertEquals(ReplayGuard.RejectReason.INVALID_SIGNATURE, r3.reason());
        assertEquals(1, lookupCalls.get());
        assertEquals(0, guard.size(), "Failed signature must NEVER populate replay cache");

        // 4. Legitimate server using the SAME (keyId, sharedNonce) STILL succeeds!
        RequestSigner.SignedHeaders valid = RequestSigner.signRequest(
                serverKp.getPrivate(), keyId, "POST", "/api/v1/sync", body, now + 60, sharedNonce
        );
        ReplayGuard.VerifyResult r4 = guard.verify("POST", "/api/v1/sync", body, valid, serverKp.getPublic());
        assertTrue(r4.accepted());
        assertEquals(1, guard.size());

        // 5. Replaying that exact valid request is rejected with REPLAY_DETECTED!
        ReplayGuard.VerifyResult r5 = guard.verify("POST", "/api/v1/sync", body, valid, serverKp.getPublic());
        assertFalse(r5.accepted());
        assertEquals(ReplayGuard.RejectReason.REPLAY_DETECTED, r5.reason());

        // 6. Another server with a different keyId using the same nonce is accepted (scoped by (keyId, nonce))
        String otherKeyId = Ed25519KeyManager.deriveKeyId(attackerKp.getPublic(), "srv");
        RequestSigner.SignedHeaders otherServerReq = RequestSigner.signRequest(
                attackerKp.getPrivate(), otherKeyId, "POST", "/api/v1/sync", body, now - 60, sharedNonce
        );
        assertTrue(guard.verify("POST", "/api/v1/sync", body, otherServerReq, attackerKp.getPublic()).accepted());
        assertEquals(2, guard.size());
    }

    @Test
    void concurrentReplayStormAllowsExactlyOneRequest() throws Exception {
        long now = 1_750_000_000L;
        ReplayGuard guard = new ReplayGuard(new MutableClock(now));
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = "concurrent-body".getBytes(StandardCharsets.UTF_8);
        RequestSigner.SignedHeaders signed = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/api/v1/ping", body, now);

        int threads = 32;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Callable<ReplayGuard.VerifyResult>> tasks = new ArrayList<>(threads);
            for (int i = 0; i < threads; i++) {
                tasks.add(() -> guard.verify("POST", "/api/v1/ping", body, signed, kp.getPublic()));
            }
            List<Future<ReplayGuard.VerifyResult>> futures = pool.invokeAll(tasks);
            int accepted = 0;
            int replayed = 0;
            for (Future<ReplayGuard.VerifyResult> f : futures) {
                ReplayGuard.VerifyResult res = f.get();
                if (res.accepted()) {
                    accepted++;
                } else if (res.reason() == ReplayGuard.RejectReason.REPLAY_DETECTED) {
                    replayed++;
                }
            }
            assertEquals(1, accepted);
            assertEquals(threads - 1, replayed);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void boundedCapacityAndTtlPruning() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        ReplayGuard guard = new ReplayGuard(clock, 60L, 120L, 3);
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = new byte[0];

        for (int i = 0; i < 3; i++) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/health", body, now);
            assertTrue(guard.verify("GET", "/v1/health", body, req, kp.getPublic()).accepted());
        }
        assertEquals(3, guard.size());

        // 4th unique valid request while cache is full fails closed
        RequestSigner.SignedHeaders fourth = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/health", body, now);
        ReplayGuard.VerifyResult fullRes = guard.verify("GET", "/v1/health", body, fourth, kp.getPublic());
        assertFalse(fullRes.accepted());
        assertEquals(ReplayGuard.RejectReason.REPLAY_CACHE_FULL, fullRes.reason());

        // Advance clock past TTL -> expired entries auto-prune and fresh request succeeds
        clock.advanceSeconds(125);
        RequestSigner.SignedHeaders fresh = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/health", body, now + 125);
        assertTrue(guard.verify("GET", "/v1/health", body, fresh, kp.getPublic()).accepted());
        assertEquals(1, guard.size());
    }

    @Test
    void futureSkewNonceCannotExpireWhileTimestampStillValid() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        // Even with tight ttl = maxSkew (60s), a request timestamped at now+60 remains valid until now+120,
        // so ReplayGuard must hold its nonce through ts + maxSkew + 1.
        ReplayGuard guard = new ReplayGuard(clock, 60L, 60L, 100);
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = "skew-edge".getBytes(StandardCharsets.UTF_8);

        RequestSigner.SignedHeaders req = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/v1/ev", body, now + 60);
        assertTrue(guard.verify("POST", "/v1/ev", body, req, kp.getPublic()).accepted());

        // Advance 120s: req.timestampSec (now+60) is STILL within ±60s of clock (now+120), must STILL be rejected as replay!
        clock.advanceSeconds(120);
        ReplayGuard.VerifyResult replayAtEdge = guard.verify("POST", "/v1/ev", body, req, kp.getPublic());
        assertFalse(replayAtEdge.accepted());
        assertEquals(ReplayGuard.RejectReason.REPLAY_DETECTED, replayAtEdge.reason());

        // Advance 1 more second (now+121): now outside timestamp skew window!
        clock.advanceSeconds(1);
        ReplayGuard.VerifyResult expired = guard.verify("POST", "/v1/ev", body, req, kp.getPublic());
        assertFalse(expired.accepted());
        assertEquals(ReplayGuard.RejectReason.TIMESTAMP_OUT_OF_RANGE, expired.reason());
    }

    @Test
    void rejectsNewlineSmugglingInCanonicalFields() {
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        assertThrows(IllegalArgumentException.class,
                () -> RequestSigner.signRequest(kp.getPrivate(), "srv_abc", "POST", "/api/v1\nX", new byte[0], 100L));
    }

    @Test
    void rejectsNegativeAndExtremeTimestampSkewWithoutOverflow() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        ReplayGuard guard = new ReplayGuard(clock);
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = "overflow-probe".getBytes(StandardCharsets.UTF_8);
        AtomicInteger lookupCalls = new AtomicInteger();

        // Long.MIN_VALUE, wrap-around (now - Long.MIN_VALUE), -1, and Long.MAX_VALUE must all reject at step 1
        long[] maliciousTimestamps = new long[] {
                Long.MIN_VALUE,
                now - Long.MIN_VALUE,
                -1L,
                Long.MAX_VALUE
        };
        for (long ts : maliciousTimestamps) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(
                    kp.getPrivate(), keyId, "POST", "/api/v1/test", body, ts
            );
            ReplayGuard.VerifyResult res = guard.verify("POST", "/api/v1/test", body, req, id -> {
                lookupCalls.incrementAndGet();
                return kp.getPublic();
            });
            assertFalse(res.accepted(), "Timestamp " + ts + " must be rejected");
            assertEquals(ReplayGuard.RejectReason.TIMESTAMP_OUT_OF_RANGE, res.reason(),
                    "Timestamp " + ts + " must fail timestamp check");
        }
        assertEquals(0, lookupCalls.get(), "Overflowing timestamps must fail before key lookup");
        assertEquals(0, guard.size());

        // Near epoch 0: ts = -1 rejected, ts = 0 accepted
        ReplayGuard earlyGuard = new ReplayGuard(new MutableClock(10L), 60L, 120L, 100);
        RequestSigner.SignedHeaders negReq = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/v1/p", body, -1L);
        assertEquals(ReplayGuard.RejectReason.TIMESTAMP_OUT_OF_RANGE,
                earlyGuard.verify("POST", "/v1/p", body, negReq, kp.getPublic()).reason());
        RequestSigner.SignedHeaders zeroReq = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/v1/p", body, 0L);
        assertTrue(earlyGuard.verify("POST", "/v1/p", body, zeroReq, kp.getPublic()).accepted());

        // Extreme maxSkewSec = Long.MAX_VALUE: upper bound & expiry addition must not overflow negative,
        // and negative timestamps must still be rejected.
        ReplayGuard extremeSkewGuard = new ReplayGuard(new MutableClock(now), Long.MAX_VALUE, Long.MAX_VALUE, 100);
        RequestSigner.SignedHeaders extremeNegReq = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/v1/p", body, Long.MIN_VALUE);
        assertEquals(ReplayGuard.RejectReason.TIMESTAMP_OUT_OF_RANGE,
                extremeSkewGuard.verify("POST", "/v1/p", body, extremeNegReq, kp.getPublic()).reason());
        RequestSigner.SignedHeaders maxReq = RequestSigner.signRequest(kp.getPrivate(), keyId, "POST", "/v1/p", body, Long.MAX_VALUE);
        assertTrue(extremeSkewGuard.verify("POST", "/v1/p", body, maxReq, kp.getPublic()).accepted());
        assertEquals(ReplayGuard.RejectReason.REPLAY_DETECTED,
                extremeSkewGuard.verify("POST", "/v1/p", body, maxReq, kp.getPublic()).reason());
    }

    @Test
    void perKeyNonceCapIsolatesFloodingServerFromOtherServers() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        assertEquals(ReplayGuard.DEFAULT_MAX_ENTRIES_PER_KEY, new ReplayGuard(clock).maxEntriesPerKey());
        assertThrows(IllegalArgumentException.class, () -> new ReplayGuard(clock, 60L, 120L, 10, 0));
        assertThrows(IllegalArgumentException.class, () -> new ReplayGuard(clock, 60L, 120L, 10, 11));

        ReplayGuard guard = new ReplayGuard(clock, 60L, 120L, 10, 3);
        KeyPair serverA = Ed25519KeyManager.generateKeyPair();
        KeyPair serverB = Ed25519KeyManager.generateKeyPair();
        String keyA = Ed25519KeyManager.deriveKeyId(serverA.getPublic(), "srv");
        String keyB = Ed25519KeyManager.deriveKeyId(serverB.getPublic(), "srv");
        byte[] body = new byte[0];

        // Server A fills its per-key cap (3)
        for (int i = 0; i < 3; i++) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(serverA.getPrivate(), keyA, "POST", "/v1/ev", body, now);
            assertTrue(guard.verify("POST", "/v1/ev", body, req, serverA.getPublic()).accepted());
        }
        assertEquals(3, guard.sizeForKey(keyA));
        assertEquals(3, guard.size());

        // Server A's 4th request is rejected due to per-key cap
        RequestSigner.SignedHeaders overflowA = RequestSigner.signRequest(serverA.getPrivate(), keyA, "POST", "/v1/ev", body, now);
        ReplayGuard.VerifyResult resA = guard.verify("POST", "/v1/ev", body, overflowA, serverA.getPublic());
        assertFalse(resA.accepted());
        assertEquals(ReplayGuard.RejectReason.REPLAY_CACHE_FULL, resA.reason());
        assertEquals(3, guard.sizeForKey(keyA));

        // Server B is COMPLETELY unaffected by Server A's flood
        for (int i = 0; i < 3; i++) {
            RequestSigner.SignedHeaders reqB = RequestSigner.signRequest(serverB.getPrivate(), keyB, "POST", "/v1/ev", body, now);
            assertTrue(guard.verify("POST", "/v1/ev", body, reqB, serverB.getPublic()).accepted());
        }
        assertEquals(3, guard.sizeForKey(keyB));
        assertEquals(6, guard.size());

        // After TTL expiry, Server A recovers cleanly
        clock.advanceSeconds(125);
        RequestSigner.SignedHeaders recoveredA = RequestSigner.signRequest(serverA.getPrivate(), keyA, "POST", "/v1/ev", body, now + 125);
        assertTrue(guard.verify("POST", "/v1/ev", body, recoveredA, serverA.getPublic()).accepted());
        assertEquals(1, guard.sizeForKey(keyA));
        assertEquals(0, guard.sizeForKey(keyB));
        assertEquals(1, guard.size());
    }

    @Test
    void fullCachePruneIsThrottledToAtMostOncePerSecond() {
        long now = 1_750_000_000L;
        MutableClock clock = new MutableClock(now);
        ReplayGuard guard = new ReplayGuard(clock, 60L, 120L, 3, 3);
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        byte[] body = new byte[0];

        for (int i = 0; i < 3; i++) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/h", body, now);
            assertTrue(guard.verify("GET", "/v1/h", body, req, kp.getPublic()).accepted());
        }
        assertEquals(0L, guard.pruneExecutionCountForTest());

        // Hammer full cache 50 times within the same second: pruneExpired must run AT MOST ONCE
        for (int i = 0; i < 50; i++) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/h", body, now);
            ReplayGuard.VerifyResult res = guard.verify("GET", "/v1/h", body, req, kp.getPublic());
            assertFalse(res.accepted());
            assertEquals(ReplayGuard.RejectReason.REPLAY_CACHE_FULL, res.reason());
        }
        assertEquals(1L, guard.pruneExecutionCountForTest(),
                "Prune must run at most once per second when cache is full");

        // Advance clock by 1 second and hammer again: exactly one more prune
        clock.advanceSeconds(1);
        for (int i = 0; i < 20; i++) {
            RequestSigner.SignedHeaders req = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/h", body, now + 1);
            assertEquals(ReplayGuard.RejectReason.REPLAY_CACHE_FULL,
                    guard.verify("GET", "/v1/h", body, req, kp.getPublic()).reason());
        }
        assertEquals(2L, guard.pruneExecutionCountForTest());

        // Advance past TTL: prune runs once, clears expired entries, and accepts fresh request
        clock.advanceSeconds(125);
        RequestSigner.SignedHeaders fresh = RequestSigner.signRequest(kp.getPrivate(), keyId, "GET", "/v1/h", body, now + 126);
        assertTrue(guard.verify("GET", "/v1/h", body, fresh, kp.getPublic()).accepted());
        assertEquals(3L, guard.pruneExecutionCountForTest());
        assertEquals(1, guard.size());
    }
}
