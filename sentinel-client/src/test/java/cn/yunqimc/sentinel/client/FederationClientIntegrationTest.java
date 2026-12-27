package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.crypto.IpPseudonymizer;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import cn.yunqimc.sentinel.crypto.ReplayGuard;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class FederationClientIntegrationTest {

    private static final String HUB_ORIGIN = "test-hub.yunqimc.cn/v1";

    private HttpServer mockHub;
    private String hubUrl;
    private KeyPair hubKp;
    private KeyPair serverKp;
    private String serverKeyId;
    private ReplayGuard replayGuard;
    private MerkleAuditLog hubAuditLog;

    private AtomicInteger totalHttpRequests;
    private AtomicBoolean simulate503;
    private AtomicBoolean simulateSthRollback;
    private AtomicBoolean simulateOversizedResponse;
    private AtomicBoolean simulateOversizedChunked;
    private List<String> receivedEndpoints;
    private List<String> receivedSignedTargets;
    private List<ReplayGuard.VerifyResult> replayVerifications;
    private AtomicReference<SignedTreeHead> overrideSth;
    private AtomicReference<String> lastEvasionBody;

    @BeforeEach
    void setUp() throws Exception {
        hubKp = Ed25519KeyManager.generateKeyPair();
        serverKp = Ed25519KeyManager.generateKeyPair();
        serverKeyId = Ed25519KeyManager.deriveKeyId(serverKp.getPublic(), "srv");
        replayGuard = new ReplayGuard();
        hubAuditLog = new MerkleAuditLog();
        for (int i = 0; i < 3; i++) {
            hubAuditLog.append("hub_root", "INIT", "init_" + i, "{\"i\":" + i + "}", 1_750_000_000L + i, hubKp.getPrivate());
        }

        totalHttpRequests = new AtomicInteger();
        simulate503 = new AtomicBoolean(false);
        simulateSthRollback = new AtomicBoolean(false);
        simulateOversizedResponse = new AtomicBoolean(false);
        simulateOversizedChunked = new AtomicBoolean(false);
        receivedEndpoints = new CopyOnWriteArrayList<>();
        receivedSignedTargets = new CopyOnWriteArrayList<>();
        replayVerifications = new CopyOnWriteArrayList<>();
        overrideSth = new AtomicReference<>();
        lastEvasionBody = new AtomicReference<>();

        mockHub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockHub.createContext("/api/v1/", this::handleMockHubRequest);
        mockHub.start();
        hubUrl = "http://127.0.0.1:" + mockHub.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (mockHub != null) {
            mockHub.stop(0);
        }
    }

    @Test
    void endToEndSignedRequestsVerifiedByReplayGuardAndEgressLogger(@TempDir Path dataDir) throws Exception {
        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_3_EVASION_TELEMETRY)
                .serverKeyId(serverKeyId)
                .serverName("YunqiMain")
                .operatorClusterId("cluster_yunqi")
                .enrollmentToken("enroll_secret_token_42")
                .egressAuditEnabled(true)
                .build();

        // Ensure config.toString() never leaks enrollment token
        assertFalse(cfg.toString().contains("enroll_secret_token_42"));
        assertTrue(cfg.toString().contains("[REDACTED]"));

        try (FederationClient client = new FederationClient(cfg, serverKp, dataDir)) {
            // 1. Health
            Optional<HubHealth> health = client.checkHealth();
            assertTrue(health.isPresent());
            assertTrue(health.get().isHealthy());
            assertEquals("TestHub", health.get().hubName());

            // 2. Register server
            RegistrationResult reg = client.registerServer(
                    "enroll_secret_token_42", "YunqiMain", "cluster_yunqi", "PAPER", "1.21.11", "1.0.0");
            assertTrue(reg.success());
            assertEquals(201, reg.httpStatus());
            assertEquals(serverKeyId, reg.serverKeyId());
            assertNotNull(reg.node());

            // 3. Lookup online player risk
            PlayerIdentity griefer = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Griefer1");
            Optional<RiskProfile> risk = client.lookupPlayerRisk(griefer);
            assertTrue(risk.isPresent());
            assertEquals(WantedLevel.L3_WATCHLIST, risk.get().wantedLevel());

            // 4. Lookup offline player -> zero egress, empty
            int countBeforeOffline = totalHttpRequests.get();
            PlayerIdentity offline = PlayerIdentity.offline("srv_local", "11111111-2222-3333-4444-555555555555", "LocalGuy");
            assertTrue(client.lookupPlayerRisk(offline).isEmpty());
            assertEquals(countBeforeOffline, totalHttpRequests.get());

            // 5. Lookup IP
            Optional<IpRiskVerdict> ipVerdict = client.lookupIp("203.0.113.55");
            assertTrue(ipVerdict.isPresent());
            assertEquals(64512, ipVerdict.get().asn());

            // 6. Submit signed report + evidence bundle
            EvidenceBundle bundle = createSignedBundle(griefer);
            FederationReport report = createReport("rep-100", griefer, bundle);
            SubmissionReceipt repReceipt = client.submitReport(report, bundle);
            assertTrue(repReceipt.isAccepted());
            assertEquals("rep-100", repReceipt.referenceId());
            assertEquals("appeal_tok_xyz", repReceipt.appealToken());

            // 7. Submit anomaly alert
            AnomalyAlert alert = createAnomaly("ano-200", griefer);
            SubmissionReceipt anoReceipt = client.submitAnomalyAlert(alert, bundle);
            assertTrue(anoReceipt.isAccepted());
            assertEquals("ano-200", anoReceipt.referenceId());

            // 8. Publish & revoke & fetch punishments
            PunishmentSyncEvent pun = createPunishment("pun-300", griefer);
            assertTrue(client.publishPunishment(pun));
            assertTrue(client.revokePunishment("pun-300", "False positive"));
            List<PunishmentSyncEvent> synced = client.fetchPunishmentsSince(1_700_000_000L);
            assertEquals(1, synced.size());
            assertEquals("pun-300", synced.get(0).eventId());

            // 9. Submit appeal
            Optional<AppealCase> appeal = client.submitAppeal("rep-100", "appeal_tok_xyz", griefer, "My brother did it");
            assertTrue(appeal.isPresent());
            assertEquals("OPEN", appeal.get().status());

            // 10. Tier 3 evasion telemetry (rotating HMAC token + ASN + clientSig, never raw IP)
            try (IpPseudonymizer pseudo = new IpPseudonymizer()) {
                EvasionTelemetryEvent telemetry = EvasionTelemetryEvent.fromPseudonymizer(
                        serverKeyId, griefer, InetAddress.getByName("198.51.100.7"), pseudo, 4134,
                        IpCategory.MOBILE_CGNAT, true, "paper-1.21.11|vanilla");
                assertEquals("paper-1.21.11|vanilla", telemetry.clientSig());
                assertTrue(client.sendEvasionTelemetry(telemetry));
                assertNotNull(lastEvasionBody.get());
                assertTrue(lastEvasionBody.get().contains("\"clientSig\":\"paper-1.21.11|vanilla\""));
            }

            // 11. Fetch STH & verify RFC 9162 consistency proof
            SthVerificationResult sthBoot = client.fetchAuditHeadAndVerifyConsistency(hubKp.getPublic());
            assertEquals(SthVerificationResult.Status.BOOTSTRAPPED, sthBoot.status());
            assertTrue(sthBoot.verified());

            // Grow Hub Merkle tree 3 -> 7 and verify consistency growth over HTTP
            for (int i = 3; i < 7; i++) {
                hubAuditLog.append("hub_root", "REPORT", "s_" + i, "{\"i\":" + i + "}", 1_750_000_100L + i, hubKp.getPrivate());
            }
            SthVerificationResult sthGrown = client.fetchAuditHeadAndVerifyConsistency(hubKp.getPublic());
            assertEquals(SthVerificationResult.Status.CONSISTENT_GROWTH, sthGrown.status());
            assertTrue(sthGrown.verified());
            assertTrue(sthGrown.consistencyProofChecked());
            assertEquals(7L, client.sthPinStore().getPinned().orElseThrow().treeSize());

            // Simulate Hub rollback -> EQUIVOCATION_DETECTED and pin remains 7!
            simulateSthRollback.set(true);
            SthVerificationResult sthAttack = client.fetchAuditHeadAndVerifyConsistency(hubKp.getPublic());
            assertEquals(SthVerificationResult.Status.EQUIVOCATION_DETECTED, sthAttack.status());
            assertTrue(sthAttack.isEquivocation());
            assertEquals(HubEquivocationAlert.Reason.TREE_ROLLBACK, sthAttack.equivocationAlert().reason());
            assertEquals(7L, client.sthPinStore().getPinned().orElseThrow().treeSize());

            // Verify EVERY single request passed ReplayGuard on the Hub!
            assertFalse(replayVerifications.isEmpty());
            assertEquals(totalHttpRequests.get(), replayVerifications.size());
            for (ReplayGuard.VerifyResult vr : replayVerifications) {
                assertTrue(vr.accepted(), "Expected ReplayGuard to accept request, got: " + vr);
            }

            // Verify EgressTransparencyLogger captured every single outbound call & scrubbed tokens!
            Path auditFile = dataDir.resolve(EgressTransparencyLogger.AUDIT_FILE_NAME);
            assertTrue(Files.exists(auditFile));
            List<EgressTransparencyLogger.EgressRecord> egressRecords = client.egressLogger().readRecent(100);
            assertEquals(totalHttpRequests.get(), egressRecords.size());

            String rawAuditText = Files.readString(auditFile, StandardCharsets.UTF_8);
            assertFalse(rawAuditText.contains("enroll_secret_token_42"), "Enrollment token must be scrubbed from egress log");
            assertFalse(rawAuditText.contains("appeal_tok_xyz"), "Appeal token must be scrubbed from egress log");
        }
    }

    @Test
    void enforcesStrictConsentTiersBeforeAnyNetworkEgress(@TempDir Path baseDir) throws Exception {
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Target");
        EvidenceBundle bundle = createSignedBundle(player);
        FederationReport report = createReport("rep-tier", player, bundle);
        AnomalyAlert alert = createAnomaly("ano-tier", player);
        PunishmentSyncEvent pun = createPunishment("pun-tier", player);
        EvasionTelemetryEvent evasion;
        try (IpPseudonymizer pseudo = new IpPseudonymizer()) {
            evasion = EvasionTelemetryEvent.fromPseudonymizer(
                    serverKeyId, player, InetAddress.getByName("203.0.113.10"), pseudo, 4837, false);
        }

        // --- TIER 0: ZERO EGRESS ---
        Path dir0 = baseDir.resolve("tier0");
        FederationClientConfig cfg0 = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_0_LOCAL_ONLY)
                .serverKeyId(serverKeyId)
                .egressAuditEnabled(true)
                .build();
        try (FederationClient c0 = new FederationClient(cfg0, serverKp, dir0)) {
            assertTrue(c0.checkHealth().isEmpty());
            assertFalse(c0.registerServer("tok", "S", "C", "PAPER", "1.21", "1.0").success());
            assertTrue(c0.lookupPlayerRisk(player).isEmpty());
            assertTrue(c0.lookupIp("203.0.113.10").isEmpty());
            assertTrue(c0.submitReport(report, bundle).isBlockedByConsent());
            assertTrue(c0.submitAnomalyAlert(alert, bundle).isBlockedByConsent());
            assertFalse(c0.publishPunishment(pun));
            assertFalse(c0.revokePunishment("pun-tier", "reason"));
            assertTrue(c0.fetchPunishmentsSince(0).isEmpty());
            assertTrue(c0.submitAppeal("rep-tier", "tok", player, "stmt").isEmpty());
            assertEquals(SthVerificationResult.Status.OFFLINE_OR_BLOCKED,
                    c0.fetchAuditHeadAndVerifyConsistency(hubKp.getPublic()).status());
            assertFalse(c0.sendEvasionTelemetry(evasion));
            assertEquals(0, c0.flushOfflineSpool());

            assertEquals(0, totalHttpRequests.get(), "TIER_0 must make ZERO outbound HTTP requests");
            assertFalse(Files.exists(c0.egressLogger().auditFilePath()), "TIER_0 must not log any egress");
            assertTrue(c0.spoolQueue().isEmpty(), "TIER_0 blocked calls must not spool");
        }

        // --- TIER 1: READ-ONLY (allows reads, blocks evidence uploads & evasion telemetry) ---
        Path dir1 = baseDir.resolve("tier1");
        FederationClientConfig cfg1 = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_1_READ_ONLY)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient c1 = new FederationClient(cfg1, serverKp, dir1)) {
            assertTrue(c1.checkHealth().isPresent());
            assertTrue(c1.lookupPlayerRisk(player).isPresent());
            assertTrue(c1.lookupIp("203.0.113.10").isPresent());
            assertEquals(1, c1.fetchPunishmentsSince(0).size());
            assertTrue(c1.fetchAuditHeadAndVerifyConsistency(hubKp.getPublic()).verified());

            int requestsAfterReads = totalHttpRequests.get();
            assertEquals(5, requestsAfterReads);

            // All write / upload / telemetry calls blocked with ZERO network egress
            assertFalse(c1.registerServer("tok", "S", "C", "PAPER", "1.21", "1.0").success());
            assertTrue(c1.submitReport(report, bundle).isBlockedByConsent());
            assertTrue(c1.submitAnomalyAlert(alert, bundle).isBlockedByConsent());
            assertFalse(c1.publishPunishment(pun));
            assertFalse(c1.revokePunishment("pun-tier", "reason"));
            assertTrue(c1.submitAppeal("rep-tier", "tok", player, "stmt").isEmpty());
            assertFalse(c1.sendEvasionTelemetry(evasion));

            assertEquals(requestsAfterReads, totalHttpRequests.get(), "TIER_1 must block all uploads without network calls");
            assertTrue(c1.spoolQueue().isEmpty());
        }

        // --- TIER 2: VERIFIED EVIDENCE (allows evidence uploads, blocks evasion telemetry) ---
        Path dir2 = baseDir.resolve("tier2");
        FederationClientConfig cfg2 = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient c2 = new FederationClient(cfg2, serverKp, dir2)) {
            assertTrue(c2.submitReport(report, bundle).isAccepted());
            int beforeTelemetry = totalHttpRequests.get();
            assertFalse(c2.sendEvasionTelemetry(evasion));
            assertEquals(beforeTelemetry, totalHttpRequests.get(), "TIER_2 must strictly block evasion telemetry");
        }
    }

    @Test
    void spoolsOn503AndConnectionRefusedThenDeliversAutomaticallyOnRecovery(@TempDir Path dataDir) throws Exception {
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Griefer2");
        EvidenceBundle bundle = createSignedBundle(player);
        FederationReport report = createReport("rep-spool-1", player, bundle);
        AnomalyAlert alert = createAnomaly("ano-spool-2", player);
        PunishmentSyncEvent pun = createPunishment("pun-spool-3", player);

        // Phase 1: Hub returns 503 Service Unavailable -> auto-spool all 3 items
        simulate503.set(true);
        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .egressAuditEnabled(true)
                .build();

        try (FederationClient client = new FederationClient(cfg, serverKp, dataDir)) {
            SubmissionReceipt r1 = client.submitReport(report, bundle);
            assertTrue(r1.isSpooled());
            assertEquals(503, r1.httpStatus());

            SubmissionReceipt r2 = client.submitAnomalyAlert(alert, null);
            assertTrue(r2.isSpooled());

            assertFalse(client.publishPunishment(pun));
            assertEquals(3, client.spoolQueue().size());

            // Hub recovers -> flushOfflineSpool delivers all 3 in FIFO order with fresh signed headers!
            simulate503.set(false);
            receivedEndpoints.clear();

            int delivered = client.flushOfflineSpool();
            assertEquals(3, delivered);
            assertTrue(client.spoolQueue().isEmpty());
            assertEquals(List.of("/api/v1/reports", "/api/v1/anomalies", "/api/v1/punishments"), receivedEndpoints);
        }

        // Phase 2: Connection refused (closed port) -> persists on disk -> recovered after client restart!
        HttpServer dead = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int closedPort = dead.getAddress().getPort();
        dead.stop(0);

        Path restartDir = dataDir.resolve("restart-test");
        FederationClientConfig deadCfg = FederationClientConfig.builder()
                .hubUrl("http://127.0.0.1:" + closedPort)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient offlineClient = new FederationClient(deadCfg, serverKp, restartDir)) {
            SubmissionReceipt r = offlineClient.submitReport(createReport("rep-dead-port", player, bundle), bundle);
            assertTrue(r.isSpooled());
            assertEquals(0, r.httpStatus());
            assertEquals(1, offlineClient.spoolQueue().size());
        }

        // New FederationClient instance pointing at the live Hub recovers the persisted spool item
        FederationClientConfig liveCfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient recoveredClient = new FederationClient(liveCfg, serverKp, restartDir)) {
            assertEquals(1, recoveredClient.spoolQueue().size());
            assertEquals(1, recoveredClient.flushOfflineSpool());
            assertTrue(recoveredClient.spoolQueue().isEmpty());
        }

        // Verify consent downgrade while offline NEVER transmits spooled Tier-2 items
        Path downgradeDir = dataDir.resolve("downgrade-test");
        FederationClientConfig offlineTier2 = FederationClientConfig.builder()
                .hubUrl("http://127.0.0.1:" + closedPort)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient c = new FederationClient(offlineTier2, serverKp, downgradeDir)) {
            assertTrue(c.submitReport(createReport("rep-downgrade", player, bundle), bundle).isSpooled());
            assertEquals(1, c.spoolQueue().size());
        }

        int reqBeforeDowngradeFlush = totalHttpRequests.get();
        FederationClientConfig downgradedTier1 = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_1_READ_ONLY)
                .serverKeyId(serverKeyId)
                .build();
        try (FederationClient c = new FederationClient(downgradedTier1, serverKp, downgradeDir)) {
            assertEquals(0, c.flushOfflineSpool());
            assertEquals(reqBeforeDowngradeFlush, totalHttpRequests.get(),
                    "Downgrading to TIER_1 must NOT transmit previously spooled TIER_2 items");
            assertEquals(1, c.spoolQueue().size());
        }

        // Every request that reached the live Hub passed ReplayGuard!
        for (ReplayGuard.VerifyResult vr : replayVerifications) {
            assertTrue(vr.accepted(), "Spooled retry must pass ReplayGuard with fresh signature: " + vr);
        }
    }

    @Test
    void riskLookupUsesTtlCacheForOfflineResilience(@TempDir Path dataDir) {
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "CachedPlayer");
        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_1_READ_ONLY)
                .serverKeyId(serverKeyId)
                .build();

        try (FederationClient client = new FederationClient(cfg, serverKp, dataDir)) {
            Optional<RiskProfile> first = client.lookupPlayerRisk(player);
            assertTrue(first.isPresent());
            assertEquals(1, totalHttpRequests.get());

            // Immediate second call hits TTL cache (no extra HTTP call)
            Optional<RiskProfile> second = client.lookupPlayerRisk(player);
            assertTrue(second.isPresent());
            assertEquals(first.get(), second.get());
            assertEquals(1, totalHttpRequests.get());

            // Hub goes down (503): cached player still resolves, uncached player returns empty
            simulate503.set(true);
            Optional<RiskProfile> cachedDuringOutage = client.lookupPlayerRisk(player);
            assertTrue(cachedDuringOutage.isPresent());

            PlayerIdentity uncached = PlayerIdentity.online("22222222-3333-4444-5555-666666666666", "Unknown");
            assertTrue(client.lookupPlayerRisk(uncached).isEmpty());
        }
    }

    @Test
    void evasionTelemetryRejectsRawIpAddresses() {
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Player");
        assertThrows(IllegalArgumentException.class, () -> new EvasionTelemetryEvent(
                "e1", serverKeyId, player, 1L, "203.0.113.42", "", 4134, false, 1_750_000_000L));
        assertThrows(IllegalArgumentException.class, () -> new EvasionTelemetryEvent(
                "e2", serverKeyId, player, 1L, "2001:db8::1", "", 4134, false, 1_750_000_000L));
    }

    @Test
    void submitAppealWorksWithoutServerKeyPairAndOfflineAnomaliesAllowed(@TempDir Path dataDir) {
        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .build();
        PlayerIdentity player = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Appellant1");

        // submitAppeal is public appeal-token authenticated and must succeed even with serverKeyPair == null
        try (FederationClient keylessClient = new FederationClient(cfg, (KeyPair) null, dataDir)) {
            Optional<AppealCase> appeal = keylessClient.submitAppeal("rep-100", "appeal_tok_xyz", player, "Keyless appeal");
            assertTrue(appeal.isPresent(), "Public submitAppeal must succeed even when serverKeyPair is null");
            assertEquals("OPEN", appeal.get().status());
        }

        // submitAnomalyAlert must allow OFFLINE_LOCAL actors for private Hub ops alerting
        FederationClientConfig signedCfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                .serverKeyId(serverKeyId)
                .build();
        PlayerIdentity offlineActor = PlayerIdentity.offline("srv_local", "11111111-2222-3333-4444-555555555555", "OfflineOp");
        AnomalyAlert offlineAlert = createAnomaly("ano-offline-1", offlineActor);
        try (FederationClient signedClient = new FederationClient(signedCfg, serverKp, dataDir.resolve("signed"))) {
            SubmissionReceipt receipt = signedClient.submitAnomalyAlert(offlineAlert, null);
            assertTrue(receipt.isAccepted(), "OFFLINE_LOCAL anomaly alert must be allowed to reach private Hub");
        }
    }

    @Test
    void signedQueryStringsAreBoundAndOversizedResponsesAreBounded(@TempDir Path dataDir) {
        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_1_READ_ONLY)
                .serverKeyId(serverKeyId)
                .build();

        try (FederationClient client = new FederationClient(cfg, serverKp, dataDir)) {
            // Query-bearing GET requests MUST bind full rawPath + "?" + rawQuery in X-YS-Signature
            Optional<IpRiskVerdict> ip = client.lookupIp("203.0.113.55");
            assertTrue(ip.isPresent());
            assertTrue(receivedSignedTargets.contains("/api/v1/ip/lookup?ip=203.0.113.55"),
                    "Signed target must include raw query string, got: " + receivedSignedTargets);

            // Oversized response with Content-Length > 8 MiB must be rejected safely without OOM
            simulateOversizedResponse.set(true);
            assertTrue(client.checkHealth().isEmpty(), "Oversized >8 MiB Content-Length response must be rejected");
            simulateOversizedResponse.set(false);

            // Oversized chunked response (> 8 MiB without Content-Length) must also be aborted safely
            simulateOversizedChunked.set(true);
            assertTrue(client.checkHealth().isEmpty(), "Oversized >8 MiB chunked response must be rejected");
            simulateOversizedChunked.set(false);

            // Normal response works immediately afterwards
            assertTrue(client.checkHealth().isPresent());
        }
    }

    private void handleMockHubRequest(HttpExchange exchange) throws IOException {
        totalHttpRequests.incrementAndGet();
        String method = exchange.getRequestMethod();
        String rawPath = exchange.getRequestURI().getRawPath();
        String query = exchange.getRequestURI().getRawQuery();
        String signedTarget = (query != null && !query.isEmpty()) ? (rawPath + "?" + query) : rawPath;
        byte[] reqBody = exchange.getRequestBody().readAllBytes();

        // Flatten headers and verify Ed25519 signature + anti-replay via real ReplayGuard over full path+query!
        Map<String, String> flatHeaders = new LinkedHashMap<>();
        exchange.getRequestHeaders().forEach((k, v) -> {
            if (v != null && !v.isEmpty()) {
                flatHeaders.put(k, v.get(0));
            }
        });
        boolean hasSigHeaders = flatHeaders.keySet().stream().anyMatch(k -> k.equalsIgnoreCase("X-YS-Signature"));
        if (hasSigHeaders || !("POST".equals(method) && "/api/v1/appeals".equals(rawPath))) {
            ReplayGuard.VerifyResult verify = replayGuard.verifyHeaders(
                    method, signedTarget, reqBody, flatHeaders, keyId -> keyId.equals(serverKeyId) ? serverKp.getPublic() : null);
            replayVerifications.add(verify);

            if (!verify.accepted()) {
                sendJson(exchange, 401, "{\"error\":\"" + verify.reason() + ": " + verify.detail() + "\"}");
                return;
            }
            receivedSignedTargets.add(signedTarget);
        }

        if (simulateOversizedResponse.get()) {
            byte[] huge = new byte[FederationClient.MAX_RESPONSE_BYTES + 64 * 1024];
            java.util.Arrays.fill(huge, (byte) 'a');
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, huge.length);
            try {
                exchange.getResponseBody().write(huge);
            } catch (IOException ignored) {
                // Client expected to abort oversized transfer early
            } finally {
                exchange.close();
            }
            return;
        }

        if (simulateOversizedChunked.get()) {
            byte[] chunk = new byte[64 * 1024];
            java.util.Arrays.fill(chunk, (byte) 'b');
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0); // chunked transfer encoding (no Content-Length)
            try {
                int chunks = (FederationClient.MAX_RESPONSE_BYTES / chunk.length) + 4;
                for (int i = 0; i < chunks; i++) {
                    exchange.getResponseBody().write(chunk);
                }
            } catch (IOException ignored) {
                // Client expected to abort oversized stream early
            } finally {
                exchange.close();
            }
            return;
        }

        if (simulate503.get()) {
            sendJson(exchange, 503, "{\"error\":\"Hub temporarily unavailable\"}");
            return;
        }

        receivedEndpoints.add(rawPath);

        if ("GET".equals(method) && "/api/v1/health".equals(rawPath)) {
            HubHealth h = new HubHealth(
                    "ok", "1.0.0", "hub_001", "TestHub",
                    hubAuditLog.treeSize(), hubAuditLog.rootHashHex(),
                    2, 1, 0, 500_000L, 3600L,
                    Ed25519KeyManager.encodePublicKeyBase64(hubKp.getPublic())
            );
            sendJson(exchange, 200, SentinelGson.compact().toJson(h));
            return;
        }

        if ("POST".equals(method) && "/api/v1/servers/register".equals(rawPath)) {
            ServerNodeInfo node = new ServerNodeInfo(
                    serverKeyId, "YunqiMain", "cluster_yunqi",
                    Ed25519KeyManager.encodePublicKeyBase64(serverKp.getPublic()),
                    "PAPER", "1.21.11", "1.0.0",
                    0.5, 1.0, false, false, Instant.now().getEpochSecond(), Instant.now().getEpochSecond()
            );
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("node", node);
            resp.put("hubKeyId", "hub_001");
            resp.put("hubPublicKeyBase64", Ed25519KeyManager.encodePublicKeyBase64(hubKp.getPublic()));
            resp.put("message", "Enrolled");
            sendJson(exchange, 201, SentinelGson.compact().toJson(resp));
            return;
        }

        if ("GET".equals(method) && rawPath.startsWith("/api/v1/players/") && rawPath.endsWith("/risk")) {
            String uuid = rawPath.substring("/api/v1/players/".length(), rawPath.length() - "/risk".length());
            PlayerIdentity id = PlayerIdentity.online(uuid, "Player");
            RiskProfile profile = new RiskProfile(
                    id, 42.0, 68.5, 60.0, 8.5, 0.0, 0.0,
                    WantedLevel.L3_WATCHLIST, 2, 2, Instant.now().getEpochSecond(),
                    List.of("Corroborated across 2 clusters")
            );
            Map<String, Object> resp = Map.of("profile", profile, "reports", List.of(), "punishments", List.of());
            sendJson(exchange, 200, SentinelGson.compact().toJson(resp));
            return;
        }

        if ("GET".equals(method) && "/api/v1/ip/lookup".equals(rawPath)) {
            IpRiskVerdict verdict = new IpRiskVerdict(
                    "203.0.113.0/24", false, 64512, "Example ISP", "CN",
                    Set.of(IpCategory.RESIDENTIAL), 5, false, 1.0, List.of()
            );
            sendJson(exchange, 200, SentinelGson.compact().toJson(verdict));
            return;
        }

        if ("POST".equals(method) && "/api/v1/reports".equals(rawPath)) {
            com.google.gson.JsonObject bodyObj = com.google.gson.JsonParser.parseString(new String(reqBody, StandardCharsets.UTF_8)).getAsJsonObject();
            assertTrue(bodyObj.has("target") && bodyObj.has("bundle"), "POST /api/v1/reports must send Hub ReportSubmissionRequest shape");
            String repId = bodyObj.has("reportId") ? bodyObj.get("reportId").getAsString() : "rep-100";
            Map<String, Object> resp = Map.of(
                    "report", Map.of("reportId", repId, "bundleSha256", "b".repeat(64)),
                    "appealToken", "appeal_tok_xyz",
                    "escalatedToSteward", false
            );
            sendJson(exchange, 201, SentinelGson.compact().toJson(resp));
            return;
        }

        if ("POST".equals(method) && "/api/v1/anomalies".equals(rawPath)) {
            sendJson(exchange, 201, "{\"alertId\":\"ano-200\",\"message\":\"Recorded\"}");
            return;
        }

        if ("POST".equals(method) && "/api/v1/punishments".equals(rawPath)) {
            sendJson(exchange, 201, "{\"status\":\"ok\"}");
            return;
        }

        if ("POST".equals(method) && rawPath.startsWith("/api/v1/punishments/") && rawPath.endsWith("/revoke")) {
            sendJson(exchange, 200, "{\"revoked\":true}");
            return;
        }

        if ("GET".equals(method) && "/api/v1/punishments".equals(rawPath)) {
            PlayerIdentity p = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Griefer1");
            PunishmentSyncEvent ev = createPunishment("pun-300", p);
            sendJson(exchange, 200, SentinelGson.compact().toJson(List.of(ev)));
            return;
        }

        if ("POST".equals(method) && "/api/v1/appeals".equals(rawPath)) {
            PlayerIdentity p = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Griefer1");
            AppealCase appeal = new AppealCase(
                    "app-1", "rep-100", "appeal_tok_xyz", p, "My brother did it",
                    "OPEN", null, null, Instant.now().getEpochSecond(), 0L
            );
            sendJson(exchange, 201, SentinelGson.compact().toJson(appeal));
            return;
        }

        if ("POST".equals(method) && "/api/v1/evasion/telemetry".equals(rawPath)) {
            String bodyStr = new String(reqBody, StandardCharsets.UTF_8);
            lastEvasionBody.set(bodyStr);
            com.google.gson.JsonObject bodyObj = com.google.gson.JsonParser.parseString(bodyStr).getAsJsonObject();
            assertTrue(bodyObj.has("ipToken") && bodyObj.has("canonicalPlayerKey") && bodyObj.has("asn"),
                    "POST /api/v1/evasion/telemetry must match Hub EvasionTelemetryRequest");
            assertFalse(bodyObj.has("rawIp") || bodyObj.has("ip"), "Raw IP fields must never be sent");
            sendJson(exchange, 201, "{\"accepted\":true,\"purgedExpired\":0,\"correlatedAccounts\":1}");
            return;
        }

        if ("GET".equals(method) && "/api/v1/audit/sth".equals(rawPath)) {
            SignedTreeHead sth;
            if (simulateSthRollback.get()) {
                MerkleAuditLog shortLog = new MerkleAuditLog();
                for (int i = 0; i < 5; i++) {
                    shortLog.append("hub_root", "FAKE", "f" + i, "{}", 1_750_000_000L + i, hubKp.getPrivate());
                }
                sth = shortLog.issueSignedTreeHead(HUB_ORIGIN, hubKp.getPrivate(), Instant.now().getEpochSecond());
            } else if (overrideSth.get() != null) {
                sth = overrideSth.get();
            } else {
                sth = hubAuditLog.issueSignedTreeHead(HUB_ORIGIN, hubKp.getPrivate(), Instant.now().getEpochSecond());
            }
            sendJson(exchange, 200, SentinelGson.compact().toJson(sth));
            return;
        }

        if ("GET".equals(method) && "/api/v1/audit/consistency".equals(rawPath)) {
            Map<String, String> params = parseQuery(query);
            long from = Long.parseLong(params.getOrDefault("from", "0"));
            long to = Long.parseLong(params.getOrDefault("to", "0"));
            List<String> proof = hubAuditLog.generateConsistencyProof(from, to);
            sendJson(exchange, 200, SentinelGson.compact().toJson(Map.of(
                    "firstSize", from,
                    "secondSize", to,
                    "proof", proof
            )));
            return;
        }

        sendJson(exchange, 404, "{\"error\":\"Not found: " + rawPath + "\"}");
    }

    @Test
    void signsHubRelativeApiPathThroughReverseProxyPathPrefix(@TempDir Path dataDir) throws Exception {
        // Simulate Nginx reverse proxy: client hits /sentinel/api/v1/..., proxy strips /sentinel before Hub!
        HttpServer prefixProxy = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicReference<String> seenRawUri = new AtomicReference<>();
        prefixProxy.createContext("/sentinel/api/v1/", ex -> {
            seenRawUri.set(ex.getRequestURI().toString());
            // Strip /sentinel prefix just like Nginx `proxy_pass http://127.0.0.1:18080/;`
            String hubRelative = ex.getRequestURI().getRawPath().substring("/sentinel".length());
            String q = ex.getRequestURI().getRawQuery();
            String hubPathAndQuery = (q != null && !q.isEmpty()) ? (hubRelative + "?" + q) : hubRelative;
            byte[] reqBody = ex.getRequestBody().readAllBytes();
            Map<String, String> flat = new LinkedHashMap<>();
            ex.getRequestHeaders().forEach((k, v) -> {
                if (v != null && !v.isEmpty()) flat.put(k, v.get(0));
            });
            ReplayGuard.VerifyResult vr = replayGuard.verify(
                    ex.getRequestMethod(), hubPathAndQuery, reqBody,
                    cn.yunqimc.sentinel.crypto.RequestSigner.SignedHeaders.fromHeaderMap(flat),
                    id -> serverKeyId.equals(id) ? serverKp.getPublic() : null
            );
            if (!vr.accepted()) {
                sendJson(ex, 401, "{\"error\":\"Signature mismatch: " + vr.reason() + "\"}");
                return;
            }
            sendJson(ex, 200, "{\"status\":\"OK\",\"version\":\"1.1.0\",\"hubKeyId\":\"hub_pref\",\"hubName\":\"PrefixedHub\",\"treeSize\":1,\"rootHashHex\":\"" + "a".repeat(64) + "\"}");
        });
        prefixProxy.start();
        try {
            FederationClientConfig cfg = FederationClientConfig.builder()
                    .hubUrl("http://127.0.0.1:" + prefixProxy.getAddress().getPort() + "/sentinel")
                    .consentTier(ConsentTier.TIER_1_READ_ONLY)
                    .serverKeyId(serverKeyId)
                    .build();
            try (FederationClient client = new FederationClient(cfg, serverKp, dataDir)) {
                Optional<HubHealth> health = client.checkHealth();
                assertTrue(health.isPresent(), "Signed request through /sentinel reverse proxy must verify cleanly");
                assertEquals("PrefixedHub", health.get().hubName());
                assertEquals("/sentinel/api/v1/health", seenRawUri.get());
            }
        } finally {
            prefixProxy.stop(0);
        }
    }

    private EvidenceBundle createSignedBundle(PlayerIdentity subject) {
        EvidenceArtifact art = EvidenceBundleCrypto.createArtifact(
                "art-1", "application/json", List.of("ip"), "{\"tntPlaced\":64}");
        EvidenceBundle unsigned = new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION,
                "bnd-100",
                serverKeyId,
                "",
                Instant.now().getEpochSecond(),
                subject,
                IncidentCategory.TNT_ABUSE,
                Severity.SEVERE,
                EvidenceTier.E1_TELEMETRY,
                1_750_000_000L,
                1_750_000_060L,
                false,
                "Mass TNT placement near spawn",
                List.of(art),
                "",
                null
        );
        return EvidenceBundleCrypto.signBundle(serverKp.getPrivate(), unsigned);
    }

    private FederationReport createReport(String reportId, PlayerIdentity target, EvidenceBundle bundle) {
        PlayerIdentity reporter = PlayerIdentity.online("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "Reporter1");
        long now = Instant.now().getEpochSecond();
        return new FederationReport(
                reportId,
                serverKeyId,
                "cluster_yunqi",
                reporter,
                target,
                false,
                IncidentCategory.TNT_ABUSE,
                Severity.SEVERE,
                EvidenceTier.E1_TELEMETRY,
                "Placed 64 TNT at spawn",
                bundle.bundleId(),
                EvidenceBundleCrypto.computeBundleSha256(bundle),
                ReportStatus.OPEN,
                now,
                now,
                1
        );
    }

    private AnomalyAlert createAnomaly(String alertId, PlayerIdentity actor) {
        return new AnomalyAlert(
                alertId, serverKeyId, actor, false, IncidentCategory.TNT_ABUSE, Severity.SEVERE,
                12.5, 64, 48.2, "world", 10, 64, -20, false, "Burst TNT placement", Instant.now().getEpochSecond()
        );
    }

    private PunishmentSyncEvent createPunishment(String eventId, PlayerIdentity target) {
        return new PunishmentSyncEvent(
                eventId, serverKeyId, "cluster_yunqi", target, EnforcementAction.TEMP_BAN,
                "Verified TNT grief", "a".repeat(64), Instant.now().getEpochSecond(),
                Instant.now().getEpochSecond() + 86400L, false, null, "sig_placeholder"
        );
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static Map<String, String> parseQuery(String query) {
        if (query == null || query.isBlank()) {
            return Collections.emptyMap();
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                map.put(pair.substring(0, eq), pair.substring(eq + 1));
            }
        }
        return map;
    }
}
