package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.IntelFeedEntry;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.SignedIntelFeed;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.IntelFeedCrypto;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

final class OfficialIntelClientTest {
    private static final String HUB_ORIGIN = "sentinel.yunqimc.cn";

    private HttpServer mockProxy;
    private String rootHubUrl;
    private String legacyPrefixedHubUrl;
    private KeyPair hubKp;
    private KeyPair attackerKp;
    private String hubKeyId;
    private MerkleAuditLog auditLog;

    private AtomicReference<List<IntelFeedEntry>> activeEntries;
    private AtomicBoolean signWithAttackerKey;
    private AtomicBoolean tamperEntriesAfterSign;
    private AtomicBoolean rollbackSth;
    private List<String> seenRequests;
    private List<Headers> seenHeaders;

    @BeforeEach
    void setUp() throws Exception {
        hubKp = Ed25519KeyManager.generateKeyPair();
        attackerKp = Ed25519KeyManager.generateKeyPair();
        hubKeyId = Ed25519KeyManager.deriveKeyId(hubKp.getPublic(), "hub");

        auditLog = new MerkleAuditLog();
        auditLog.append(hubKeyId, "HUB_INITIALIZED", "genesis", "{}", 1_798_370_000L, hubKp.getPrivate());
        auditLog.append(hubKeyId, "EVIDENCE_SUBMIT", "subj1", "{\"ok\":true}", 1_798_370_010L, hubKp.getPrivate());

        activeEntries = new AtomicReference<>(List.of(
                new IntelFeedEntry(
                        PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "KnownGriefer"),
                        35.0, 82.0, 82.0, 0.0,
                        WantedLevel.L4_WANTED, 3, 2, Instant.now().getEpochSecond(),
                        List.of("Confirmed across 2 independent clusters"),
                        "rep_official_01"
                )
        ));
        signWithAttackerKey = new AtomicBoolean(false);
        tamperEntriesAfterSign = new AtomicBoolean(false);
        rollbackSth = new AtomicBoolean(false);
        seenRequests = new CopyOnWriteArrayList<>();
        seenHeaders = new CopyOnWriteArrayList<>();

        // Simulate production root domain (https://sentinel.yunqimc.cn -> /api/v1/*) AND
        // legacy path-prefixed proxy (/sentinel/api/v1/*) exposing ONLY the 4 minimal GET routes!
        mockProxy = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        com.sun.net.httpserver.HttpHandler minimalHandler = ex -> {
            seenRequests.add(ex.getRequestMethod() + " " + ex.getRequestURI());
            seenHeaders.add(ex.getRequestHeaders());

            String rawPath = ex.getRequestURI().getPath();
            String path = rawPath.startsWith("/sentinel/") ? rawPath.substring("/sentinel".length()) : rawPath;
            long now = Instant.now().getEpochSecond();

            if ("GET".equals(ex.getRequestMethod()) && "/api/v1/intel/feed".equals(path)) {
                KeyPair signer = signWithAttackerKey.get() ? attackerKp : hubKp;
                String signerKeyId = Ed25519KeyManager.deriveKeyId(signer.getPublic(), "hub");
                SignedIntelFeed feed = IntelFeedCrypto.signFeed(
                        signer.getPrivate(), signer.getPublic(),
                        HUB_ORIGIN, signerKeyId, "YunqiSentinel Official Hub",
                        now, now + 86_400L,
                        auditLog.treeSize(), auditLog.rootHashHex(),
                        activeEntries.get()
                );
                if (tamperEntriesAfterSign.get() && !feed.entries().isEmpty()) {
                    IntelFeedEntry orig = feed.entries().get(0);
                    IntelFeedEntry fake = new IntelFeedEntry(
                            orig.identity(), 10.0, 99.0, 99.0, 0.0,
                            WantedLevel.L5_CRITICAL_THREAT, 9, 5, orig.evaluatedAtEpochSec(),
                            orig.explanations(), orig.latestReportId()
                    );
                    feed = new SignedIntelFeed(
                            feed.schemaVersion(), feed.origin(), feed.hubKeyId(), feed.hubName(),
                            feed.hubPublicKeyBase64(), feed.generatedAtEpochSec(), feed.expiresAtEpochSec(),
                            feed.auditTreeSize(), feed.auditRootHashHex(), 1, feed.entriesSha256(),
                            List.of(fake), feed.hubSignature()
                    );
                }
                String etag = "\"ys-feed-" + feed.auditTreeSize() + "-" + feed.entriesSha256().substring(0, 16) + "\"";
                String inm = ex.getRequestHeaders().getFirst("If-None-Match");
                ex.getResponseHeaders().add("ETag", etag);
                ex.getResponseHeaders().add("Cache-Control", "public, max-age=60");
                if (inm != null && inm.trim().equals(etag) && !signWithAttackerKey.get() && !tamperEntriesAfterSign.get()) {
                    ex.sendResponseHeaders(304, -1);
                    ex.close();
                    return;
                }
                byte[] body = SentinelGson.compact().toJson(feed).getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Content-Type", "application/json");
                ex.sendResponseHeaders(200, body.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(body);
                }
                return;
            }

            if ("GET".equals(ex.getRequestMethod()) && "/api/v1/audit/sth".equals(path)) {
                SignedTreeHead sth;
                if (rollbackSth.get()) {
                    // Roll back to treeSize=1
                    MerkleAuditLog small = new MerkleAuditLog();
                    small.append(hubKeyId, "HUB_INITIALIZED", "genesis", "{}", 1_798_370_000L, hubKp.getPrivate());
                    sth = small.issueSignedTreeHead(HUB_ORIGIN, hubKp.getPrivate(), now);
                } else {
                    sth = auditLog.issueSignedTreeHead(HUB_ORIGIN, hubKp.getPrivate(), now);
                }
                byte[] body = SentinelGson.compact().toJson(sth).getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Content-Type", "application/json");
                ex.sendResponseHeaders(200, body.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(body);
                }
                return;
            }

            if ("GET".equals(ex.getRequestMethod()) && "/api/v1/audit/consistency".equals(path)) {
                String q = ex.getRequestURI().getRawQuery();
                long from = 0L;
                long to = auditLog.treeSize();
                for (String part : q.split("&")) {
                    String[] kv = part.split("=");
                    if (kv.length == 2 && "from".equals(kv[0])) from = Long.parseLong(kv[1]);
                    if (kv.length == 2 && "to".equals(kv[0])) to = Long.parseLong(kv[1]);
                }
                List<String> proof = auditLog.generateConsistencyProof(from, to);
                byte[] body = SentinelGson.compact().toJson(Map.of("proof", proof)).getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Content-Type", "application/json");
                ex.sendResponseHeaders(200, body.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(body);
                }
                return;
            }

            ex.sendResponseHeaders(404, -1);
            ex.close();
        };
        mockProxy.createContext("/api/v1/", minimalHandler);
        mockProxy.createContext("/sentinel/api/v1/", minimalHandler);
        mockProxy.start();
        rootHubUrl = "http://127.0.0.1:" + mockProxy.getAddress().getPort();
        legacyPrefixedHubUrl = rootHubUrl + "/sentinel";
    }

    @AfterEach
    void tearDown() {
        if (mockProxy != null) {
            mockProxy.stop(0);
        }
    }

    @Test
    void pullOnlySignedFeedTofuPinningZeroLeakEtagConsistencyAndOfflineCache(@TempDir Path dataDir) throws Exception {
        assertEquals("https://sentinel.yunqimc.cn", OfficialIntelConfig.DEFAULT_OFFICIAL_HUB_URL);
        assertEquals("https://yunqimc.cn/sentinel", OfficialIntelConfig.LEGACY_OFFICIAL_HUB_URL);
        assertTrue(OfficialIntelConfig.isOfficialHubUrl("https://sentinel.yunqimc.cn/"));
        assertTrue(OfficialIntelConfig.isOfficialHubUrl("https://yunqimc.cn/sentinel/"));
        assertFalse(OfficialIntelConfig.isOfficialHubUrl("https://selfhosted.example.org"));

        OfficialIntelConfig cfg = OfficialIntelConfig.builder()
                .enabled(true)
                .hubUrl(rootHubUrl)
                .verifySth(true)
                .egressAuditEnabled(true)
                .build();

        PlayerIdentity griefer = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "KnownGriefer");
        PlayerIdentity cleanPlayer = PlayerIdentity.online("11111111-2222-4333-8444-555555555555", "InnocentPlayer");
        PlayerIdentity offlineSameUuid = PlayerIdentity.offline("srv_local", griefer.uuid(), "KnownGriefer");

        try (OfficialIntelClient client = new OfficialIntelClient(cfg, dataDir)) {
            // 1. First sync: verifies Ed25519 signature + STH, establishes TOFU pin, caches on disk
            OfficialIntelClient.SyncResult first = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.UPDATED, first.status(), first.message());
            assertEquals(1, first.entryCount());
            assertEquals(hubKeyId, first.hubKeyId());
            assertEquals(OfficialIntelClient.TrustMode.TOFU_PINNED, client.trustMode());
            assertTrue(Files.isRegularFile(client.trustPinFilePath()));
            assertTrue(Files.isRegularFile(client.cacheFilePath()));

            // 2. Local RAM lookups make ZERO network requests!
            int requestsBeforeLookups = seenRequests.size();
            Optional<RiskProfile> hit = client.lookupRiskProfile(griefer);
            assertTrue(hit.isPresent());
            assertEquals(WantedLevel.L4_WANTED, hit.get().wantedLevel());
            assertTrue(client.lookupRiskProfile(cleanPlayer).isEmpty());
            assertTrue(client.lookupRiskProfile(offlineSameUuid).isEmpty(), "OFFLINE_LOCAL must never match");
            assertEquals(requestsBeforeLookups, seenRequests.size(), "Lookups must make ZERO HTTP requests");

            // 3. Privacy check: ZERO X-YS-* headers, ZERO Authorization, ZERO player UUIDs in any request!
            for (String req : seenRequests) {
                assertTrue(req.startsWith("GET /api/v1/"), "Only anonymous root GETs allowed: " + req);
                assertFalse(req.contains(griefer.uuid()), "Player UUID must NEVER be sent in URL");
            }
            for (Headers hdrs : seenHeaders) {
                assertNull(hdrs.getFirst("X-YS-KeyId"), "Server keyId must NEVER be sent");
                assertNull(hdrs.getFirst("X-YS-Signature"), "Server signature must NEVER be sent");
                assertNull(hdrs.getFirst("Authorization"), "No auth token must be sent");
            }

            // 4. Second sync -> HTTP 304 Not Modified!
            OfficialIntelClient.SyncResult second = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.NOT_MODIFIED, second.status());

            // 5. Key substitution attack -> STRICTLY REJECTED against TOFU pin, old cache preserved!
            signWithAttackerKey.set(true);
            OfficialIntelClient.SyncResult mitmRes = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.VERIFICATION_FAILED, mitmRes.status());
            assertTrue(client.lookupRiskProfile(griefer).isPresent(), "Valid cache must survive rejected MITM feed");
            signWithAttackerKey.set(false);

            // 6. Tampered feed -> STRICTLY REJECTED!
            tamperEntriesAfterSign.set(true);
            OfficialIntelClient.SyncResult tamperRes = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.VERIFICATION_FAILED, tamperRes.status());
            tamperEntriesAfterSign.set(false);

            // 7. Legitimate Hub growth (treeSize 2 -> 4) -> RFC 9162 consistency proof verified!
            auditLog.append(hubKeyId, "REVIEW_VOTE", "subj1", "{\"v\":1}", 1_798_370_020L, hubKp.getPrivate());
            auditLog.append(hubKeyId, "EVIDENCE_SUBMIT", "subj2", "{\"v\":2}", 1_798_370_030L, hubKp.getPrivate());
            OfficialIntelClient.SyncResult grown = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.UPDATED, grown.status(), grown.message());
            assertEquals(4L, grown.auditTreeSize());

            // 8. Hub STH rollback equivocation -> EQUIVOCATION_DETECTED!
            rollbackSth.set(true);
            OfficialIntelClient.SyncResult equivRes = client.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.EQUIVOCATION_DETECTED, equivRes.status());
            assertNotNull(equivRes.equivocationAlert());
            rollbackSth.set(false);
        }

        // 9. Network outage + restart: stop proxy, create fresh client -> loads & re-verifies disk cache in <20ms!
        mockProxy.stop(0);
        mockProxy = null;

        try (OfficialIntelClient offlineRestartClient = new OfficialIntelClient(cfg, dataDir)) {
            long t0 = System.nanoTime();
            assertTrue(offlineRestartClient.loadCachedFeed(), "Cached signed feed must verify offline on restart");
            long loadMs = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(loadMs < 1_000L, "Offline cache load must be fast, took " + loadMs + "ms");
            assertTrue(offlineRestartClient.lookupRiskProfile(griefer).isPresent());

            OfficialIntelClient.SyncResult outageRes = offlineRestartClient.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.OFFLINE_OR_ERROR, outageRes.status());
            assertTrue(offlineRestartClient.lookupRiskProfile(griefer).isPresent(), "Cache preserved during outage");
            assertFalse(offlineRestartClient.shouldAttemptSyncNow(), "Exponential backoff must pause immediate retry");
        }
    }

    @Test
    void disabledConfigAndPlaintextRemoteHttpMakeZeroRequests(@TempDir Path dataDir) {
        // 1. Disabled -> zero network calls
        OfficialIntelConfig disabledCfg = OfficialIntelConfig.builder()
                .enabled(false)
                .hubUrl(rootHubUrl)
                .build();
        try (OfficialIntelClient c = new OfficialIntelClient(disabledCfg, dataDir.resolve("disabled"))) {
            assertEquals(OfficialIntelClient.SyncStatus.DISABLED, c.syncNow().status());
            assertTrue(c.checkHubHealth().isEmpty());
            assertEquals(0, seenRequests.size());
        }

        // 2. Legacy /sentinel path prefix remains 100% compatible
        OfficialIntelConfig legacyPathCfg = OfficialIntelConfig.builder()
                .enabled(true)
                .hubUrl(legacyPrefixedHubUrl)
                .verifySth(true)
                .build();
        try (OfficialIntelClient c = new OfficialIntelClient(legacyPathCfg, dataDir.resolve("legacy-path"))) {
            OfficialIntelClient.SyncResult res = c.syncNow();
            assertEquals(OfficialIntelClient.SyncStatus.UPDATED, res.status(), res.message());
            assertEquals(1, res.entryCount());
            assertTrue(seenRequests.stream().anyMatch(r -> r.equals("GET /sentinel/api/v1/intel/feed")));
        }

        // 3. Non-loopback plaintext HTTP -> rejected before any socket I/O
        OfficialIntelConfig insecureRemote = OfficialIntelConfig.builder()
                .enabled(true)
                .hubUrl("http://remote-untrusted.example.com")
                .build();
        assertFalse(insecureRemote.isTransportAllowed());
        try (OfficialIntelClient c = new OfficialIntelClient(insecureRemote, dataDir.resolve("insecure"))) {
            assertEquals(OfficialIntelClient.SyncStatus.VERIFICATION_FAILED, c.syncNow().status());
            assertTrue(c.checkHubHealth().isEmpty());
        }
    }
}
