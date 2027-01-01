package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.GovernanceRole;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.crypto.CanonicalJson;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import cn.yunqimc.sentinel.crypto.RequestSigner;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.reflect.TypeToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class SentinelHubIntegrationTest {

    @TempDir
    Path tempDir;

    private SentinelHubServer server;
    private HttpClient http;
    private String baseUrl;
    private HubModels.BootstrapCredentials creds;

    @BeforeEach
    void setUp() throws Exception {
        HubConfig config = HubConfig.forTest(tempDir);
        server = new SentinelHubServer(config).start();
        baseUrl = server.baseUrl();
        creds = server.bootstrapCredentials().orElseThrow();
        http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    void embeddedWebUiAndHealthEndpointWork() throws Exception {
        HttpResponse<String> uiResp = get("/");
        assertEquals(200, uiResp.statusCode(), "GET / should serve embedded React WebUI");
        assertTrue(uiResp.body().toLowerCase(Locale.ROOT).contains("<!doctype html"),
                "Embedded WebUI HTML must start with <!doctype html");

        HttpResponse<String> healthResp = get("/api/v1/health");
        assertEquals(200, healthResp.statusCode());
        HubModels.HubHealthResponse health = fromJson(healthResp.body(), HubModels.HubHealthResponse.class);
        assertEquals("OK", health.status());
        assertEquals(creds.hubKeyId(), health.hubKeyId());
        assertEquals(creds.hubPublicKeyBase64(), health.hubPublicKeyBase64());
        assertTrue(health.treeSize() >= 1, "Genesis audit entry should initialize Merkle tree");
        assertTrue(health.ipdbLoadedRanges() > 0, "Seed IPDB should be loaded at startup");
        assertTrue(Files.isRegularFile(tempDir.resolve("bootstrap-credentials.txt")));
    }

    @Test
    void bootstrapAuthAndRbacEnforce401And403() throws Exception {
        // Missing token -> 401
        HttpResponse<String> unauth = postJson("/api/v1/auth/verify", "{}", Map.of());
        assertEquals(401, unauth.statusCode());

        // Invalid token -> 401
        HttpResponse<String> badToken = postJson("/api/v1/auth/verify", "{}", bearer("ys_owner_invalid"));
        assertEquals(401, badToken.statusCode());

        // Valid Owner token -> 200 OWNER
        HttpResponse<String> ownerOk = postJson("/api/v1/auth/verify", "{}", bearer(creds.ownerToken()));
        assertEquals(200, ownerOk.statusCode());
        HubModels.AuthVerifyResponse ownerAuth = fromJson(ownerOk.body(), HubModels.AuthVerifyResponse.class);
        assertEquals(GovernanceRole.OWNER, ownerAuth.role());

        // Valid Reviewer token -> 200 REVIEWER
        HttpResponse<String> revOk = postJson("/api/v1/auth/verify", "{}", bearer(creds.reviewerToken()));
        assertEquals(200, revOk.statusCode());
        HubModels.AuthVerifyResponse revAuth = fromJson(revOk.body(), HubModels.AuthVerifyResponse.class);
        assertEquals(GovernanceRole.REVIEWER, revAuth.role());

        // Reviewer cannot mint server invites -> 403
        String inviteBody = toJson(new HubModels.ServerInviteRequest("Survival-1", "cluster-a", GovernanceRole.MEMBER_SERVER));
        assertEquals(403, postJson("/api/v1/servers/invite", inviteBody, bearer(creds.reviewerToken())).statusCode());

        // Owner CAN mint server invites -> 201
        HttpResponse<String> inviteResp = postJson("/api/v1/servers/invite", inviteBody, bearer(creds.ownerToken()));
        assertEquals(201, inviteResp.statusCode());
        HubModels.ServerInviteResponse invite = fromJson(inviteResp.body(), HubModels.ServerInviteResponse.class);
        assertTrue(invite.enrollmentToken().startsWith("ys_join_"));
        assertTrue(invite.oneLineJoinCommand().contains("/ys join "));
    }

    @Test
    void fullFederationLifecycleCryptoRecusalAppealsAndMerkleConsistency() throws Exception {
        // 1. Invite & Register Server A (cluster-alpha) with Ed25519 Proof-of-Possession
        TestServerNode serverA = enrollServer("Yunqi-Survival", "cluster-alpha", GovernanceRole.MEMBER_SERVER);
        TestServerNode rogueServer = enrollServer("Rogue-Server", "cluster-rogue", GovernanceRole.MEMBER_SERVER);

        // Single-use invite token cannot be reused -> 401
        String reusedBody = toJson(new HubModels.ServerRegisterRequest(
                serverA.usedInviteToken, serverA.keyId, "Dup", "cluster-alpha",
                serverA.publicKeyBase64, "Paper", "1.21.11", "1.0.0", null, null
        ));
        assertEquals(401, postSigned(serverA, "/api/v1/servers/register", reusedBody).statusCode());

        // 2. Test ReplayGuard 409 rejection on an authenticated signed server request
        PlayerIdentity griefActor = PlayerIdentity.online("11111111-2222-3333-4444-555555555555", "TntGriefer");
        AnomalyAlert anomaly = new AnomalyAlert(
                null, serverA.keyId, griefActor, false,
                IncidentCategory.TNT_ABUSE, Severity.SEVERE,
                42.5, 180, 38.2, "world", 120, 64, -30, false,
                "Burst TNT priming detected", Instant.now().getEpochSecond()
        );
        String anomalyJson = toJson(anomaly);
        RequestSigner.SignedHeaders fixedSignedHeaders = RequestSigner.signRequest(
                serverA.keyPair.getPrivate(),
                serverA.keyId,
                "POST",
                "/api/v1/anomalies",
                anomalyJson.getBytes(StandardCharsets.UTF_8)
        );
        HttpResponse<String> firstAnomaly = postJson("/api/v1/anomalies", anomalyJson, fixedSignedHeaders.toHeaderMap());
        assertEquals(201, firstAnomaly.statusCode());

        // Exact same signed headers replayed -> 409 Conflict!
        HttpResponse<String> replayResp = postJson("/api/v1/anomalies", anomalyJson, fixedSignedHeaders.toHeaderMap());
        assertEquals(409, replayResp.statusCode(), "Replayed signed request MUST be rejected with 409 Conflict");

        // Record earlier STH before report/review/appeal for RFC 9162 consistency proof
        SignedTreeHead earlySth = fromJson(get("/api/v1/audit/sth").body(), SignedTreeHead.class);
        PublicKey hubPub = Ed25519KeyManager.decodePublicKeyBase64(creds.hubPublicKeyBase64());
        assertTrue(MerkleAuditLog.verifySignedTreeHead(earlySth, hubPub));

        // 3. Submit valid Ed25519-signed EvidenceBundle from Server A
        PlayerIdentity reporter = PlayerIdentity.online("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "BuilderAlice");
        EvidenceBundle signedBundle = buildSignedBundle(serverA, griefActor, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, false, "Detonated 180 TNT at spawn");
        HubModels.ReportSubmissionRequest reportReq = new HubModels.ReportSubmissionRequest(
                null, reporter, griefActor, false, "", false,
                IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                "Detonated 180 TNT at spawn", signedBundle
        );
        HttpResponse<String> reportResp = postSigned(serverA, "/api/v1/reports", toJson(reportReq));
        assertEquals(201, reportResp.statusCode(), reportResp.body());
        HubModels.ReportSubmissionResponse submitted = fromJson(reportResp.body(), HubModels.ReportSubmissionResponse.class);
        assertTrue(submitted.verification().valid());
        assertTrue(submitted.appealToken().startsWith("YS-APL-"));
        assertEquals(ReportStatus.OPEN, submitted.report().status());
        String reportId = submitted.report().reportId();
        String appealToken = submitted.appealToken();

        // Live report detail verification check
        HttpResponse<String> detailResp = get("/api/v1/reports/" + reportId);
        assertEquals(200, detailResp.statusCode());
        HubModels.ReportDetailResponse detail = fromJson(detailResp.body(), HubModels.ReportDetailResponse.class);
        assertTrue(detail.verification().valid());
        assertNotNull(detail.bundle());

        // 4. Tampered EvidenceBundle from Rogue Server -> 400 + Rogue-Server Tamper Circuit Breaker!
        EvidenceBundle validRogueBundle = buildSignedBundle(rogueServer, griefActor, IncidentCategory.TNT_ABUSE, Severity.CRITICAL, false, "Original summary");
        EvidenceBundle tamperedBundle = new EvidenceBundle(
                validRogueBundle.bundleVersion(),
                validRogueBundle.bundleId(),
                validRogueBundle.serverKeyId(),
                validRogueBundle.prevServerBundleSha256(),
                validRogueBundle.createdAtEpochSec(),
                validRogueBundle.subject(),
                validRogueBundle.category(),
                validRogueBundle.proposedSeverity(),
                validRogueBundle.evidenceTier(),
                validRogueBundle.windowStartEpochSec(),
                validRogueBundle.windowEndEpochSec(),
                validRogueBundle.targetIsPrivileged(),
                "TAMPERED SUMMARY AFTER SIGNING!",
                validRogueBundle.artifacts(),
                validRogueBundle.artifactMerkleRoot(),
                validRogueBundle.serverSignature()
        );
        HubModels.ReportSubmissionRequest tamperedReq = new HubModels.ReportSubmissionRequest(
                null, reporter, griefActor, false, "", false,
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY,
                "Tampered bundle test", tamperedBundle
        );
        HttpResponse<String> tamperResp = postSigned(rogueServer, "/api/v1/reports", toJson(tamperedReq));
        assertEquals(400, tamperResp.statusCode(), "Tampered evidence bundle must be rejected with 400");
        JsonObject tamperObj = JsonParser.parseString(tamperResp.body()).getAsJsonObject();
        assertTrue(tamperObj.get("circuitBreakerTriggered").getAsBoolean(), "Tamper must trigger rogue circuit breaker");

        // Verify rogue server is now slashed in GET /api/v1/servers
        List<ServerNodeInfo> servers = fromJsonList(get("/api/v1/servers").body(), new TypeToken<List<ServerNodeInfo>>() {}.getType());
        ServerNodeInfo slashedRogue = servers.stream().filter(s -> s.keyId().equals(rogueServer.keyId)).findFirst().orElseThrow();
        assertTrue(slashedRogue.slashed(), "Tampering server must be slashed");
        assertEquals(0.0, slashedRogue.credibilityScore(), 1e-6);

        // 5. Conflict-of-Interest Hard Recusal: Same-cluster reviewer CANNOT vote -> 403!
        String sameClusterReviewerToken = server.service().issueApiToken(
                GovernanceRole.REVIEWER, "rev_alpha_1", "cluster-alpha", "Alpha Insider"
        );
        String confirmVoteJson = toJson(new HubModels.VoteSubmissionRequest(
                "CONFIRM", Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, "Verified forensic block deltas"
        ));
        HttpResponse<String> recusedVote = postJson("/api/v1/reports/" + reportId + "/vote", confirmVoteJson, bearer(sameClusterReviewerToken));
        assertEquals(403, recusedVote.statusCode(), "Same-cluster reviewer MUST be recused with 403");

        // Independent reviewer votes CONFIRM -> report confirmed & upgraded to E2_PEER_VERIFIED!
        HttpResponse<String> independentVote = postJson("/api/v1/reports/" + reportId + "/vote", confirmVoteJson, bearer(creds.reviewerToken()));
        assertEquals(200, independentVote.statusCode(), independentVote.body());
        HubModels.VoteSubmissionResponse voteResult = fromJson(independentVote.body(), HubModels.VoteSubmissionResponse.class);
        assertEquals(ReportStatus.CONFIRMED, voteResult.report().status());
        assertEquals(EvidenceTier.E2_PEER_VERIFIED, voteResult.report().evidenceTier());

        // Player now has non-zero risk before appeal
        HubModels.PlayerRiskLookupResponse preAppealRisk = fromJson(
                get("/api/v1/players/" + griefActor.uuid() + "/risk").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertTrue(preAppealRisk.profile().dynamicRisk() > 0.0);
        assertTrue(preAppealRisk.profile().wantedLevel().level() >= WantedLevel.L1_ADVISORY.level());

        // 6. Public Player Appeal with Appeal Token -> Independent Steward Overturn -> Risk immediately drops to L0!
        // Wrong appeal token -> 403
        String badAppealJson = toJson(new HubModels.AppealSubmitRequest(reportId, "YS-APL-WRONGTOKEN00", "Wrong token"));
        assertEquals(403, postJson("/api/v1/appeals", badAppealJson, Map.of()).statusCode());

        // Valid appeal with NO admin auth header -> 201
        String validAppealJson = toJson(new HubModels.AppealSubmitRequest(
                reportId, appealToken, "My account was testing a sandbox area with permission"
        ));
        HttpResponse<String> appealResp = postJson("/api/v1/appeals", validAppealJson, Map.of());
        assertEquals(201, appealResp.statusCode(), appealResp.body());
        AppealCase appeal = fromJson(appealResp.body(), AppealCase.class);
        assertEquals("OPEN", appeal.status());
        assertEquals(409, postJson("/api/v1/reports/" + reportId + "/vote", confirmVoteJson,
                bearer(creds.ownerToken())).statusCode());
        assertEquals(0.0, server.service().evaluatePlayerRisk(griefActor.uuid()).profile().dynamicRisk());

        // Same-cluster reviewer cannot resolve appeal -> 403
        String overturnJson = toJson(new HubModels.AppealResolveRequest("OVERTURN", "Confirmed authorized test area"));
        assertEquals(403, postJson("/api/v1/appeals/" + appeal.appealId() + "/resolve", overturnJson, bearer(sameClusterReviewerToken)).statusCode());

        // Independent Steward (Owner) overturns appeal -> 200
        HttpResponse<String> resolveResp = postJson("/api/v1/appeals/" + appeal.appealId() + "/resolve", overturnJson, bearer(creds.ownerToken()));
        assertEquals(200, resolveResp.statusCode(), resolveResp.body());
        HubModels.AppealResolveResponse resolved = fromJson(resolveResp.body(), HubModels.AppealResolveResponse.class);
        assertEquals("OVERTURNED", resolved.appeal().status());
        assertEquals(ReportStatus.OVERTURNED, resolved.report().status());

        // Player risk immediately drops back to L0_CLEAN with 0.0 dynamicRisk!
        HubModels.PlayerRiskLookupResponse postAppealRisk = fromJson(
                get("/api/v1/players/" + griefActor.username() + "/risk").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(WantedLevel.L0_CLEAN, postAppealRisk.profile().wantedLevel());
        assertEquals(0.0, postAppealRisk.profile().dynamicRisk(), 1e-6);
        assertEquals(0, postAppealRisk.profile().activeStrikeCount());

        // 7. Audit Log Full Linear Chain + RFC 9162 Consistency Proof Verification!
        HubModels.AuditEntriesResponse auditResp = fromJson(
                get("/api/v1/audit/entries?limit=200").body(),
                HubModels.AuditEntriesResponse.class
        );
        assertTrue(auditResp.chainValid());
        assertTrue(MerkleAuditLog.verifyFullChain(auditResp.entries()), "Linear audit hash chain must verify 100%");
        assertTrue(MerkleAuditLog.verifySignedTreeHead(auditResp.sth(), hubPub));
        assertTrue(auditResp.sth().treeSize() > earlySth.treeSize());

        HubModels.ConsistencyProofResponse consistency = fromJson(
                get("/api/v1/audit/consistency?from=" + earlySth.treeSize() + "&to=" + auditResp.sth().treeSize()).body(),
                HubModels.ConsistencyProofResponse.class
        );
        assertEquals(earlySth.rootHashHex(), consistency.firstRootHashHex());
        assertEquals(auditResp.sth().rootHashHex(), consistency.secondRootHashHex());
        assertTrue(
                MerkleAuditLog.verifyConsistencyProof(
                        consistency.firstSize(),
                        consistency.firstRootHashHex(),
                        consistency.secondSize(),
                        consistency.secondRootHashHex(),
                        consistency.proof()
                ),
                "RFC 9162 consistency proof must mathematically verify"
        );
    }

    @Test
    void singleRogueServerSpammingReportsStaysCappedAtL2() throws Exception {
        TestServerNode spamServer = enrollServer("Spam-Node", "cluster-spammer", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("00000000-0000-0000-0000-000000000001", "RogueAdmin");
        PlayerIdentity victim = PlayerIdentity.online("99999999-8888-7777-6666-555555555555", "InnocentPlayer");

        // Spam 6 CRITICAL E1_TELEMETRY signed reports from a single cluster
        for (int i = 0; i < 6; i++) {
            EvidenceBundle bundle = buildSignedBundle(
                    spamServer, victim, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.CRITICAL, false,
                    "Spam report #" + i
            );
            HubModels.ReportSubmissionRequest req = new HubModels.ReportSubmissionRequest(
                    null, reporter, victim, false, "", false,
                    IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY,
                    "Spam report #" + i, bundle
            );
            HttpResponse<String> resp = postSigned(spamServer, "/api/v1/reports", toJson(req));
            assertEquals(201, resp.statusCode());
        }

        HubModels.PlayerRiskLookupResponse risk = fromJson(
                get("/api/v1/players/" + victim.uuid() + "/risk").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(6, risk.reports().size());
        assertEquals(0.0, risk.profile().dynamicRisk());
        assertEquals(0, risk.profile().activeStrikeCount());
        assertEquals(WantedLevel.L0_CLEAN, risk.profile().wantedLevel());
        assertTrue(risk.profile().federatedRisk() <= 44.0,
                "Per-cluster cap M_cap=26 must bound single-cluster federatedRisk <= 43.89, got " + risk.profile().federatedRisk());
        assertTrue(risk.profile().wantedLevel().level() <= WantedLevel.L2_CAUTION.level(),
                "Single rogue server must NEVER push a player above L2_CAUTION, got " + risk.profile().wantedLevel());
    }

    @Test
    void privilegedTargetAutomaticallyEscalatesToSteward() throws Exception {
        TestServerNode serverA = enrollServer("SMP-1", "cluster-smp", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("12121212-1212-1212-1212-121212121212", "NormalPlayer");
        PlayerIdentity abusiveOp = PlayerIdentity.online("34343434-3434-3434-3434-343434343434", "AbusiveOP");

        EvidenceBundle bundle = buildSignedBundle(serverA, abusiveOp, IncidentCategory.ADMIN_POWER_ABUSE, Severity.SEVERE, true, "OP spawned 500 entities");
        HubModels.ReportSubmissionRequest req = new HubModels.ReportSubmissionRequest(
                null, reporter, abusiveOp, true, "", false,
                IncidentCategory.ADMIN_POWER_ABUSE, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                "OP abused admin power", bundle
        );
        HttpResponse<String> resp = postSigned(serverA, "/api/v1/reports", toJson(req));
        assertEquals(201, resp.statusCode());
        HubModels.ReportSubmissionResponse created = fromJson(resp.body(), HubModels.ReportSubmissionResponse.class);
        assertTrue(created.escalatedToSteward());
        assertEquals(ReportStatus.ESCALATED_STEWARD, created.report().status());
        assertEquals(0.0, server.service().evaluatePlayerRisk(abusiveOp.uuid()).profile().dynamicRisk());

        // Ordinary Reviewer cannot resolve Steward-escalated case -> 403
        String voteJson = toJson(new HubModels.VoteSubmissionRequest("CONFIRM", Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, "Confirmed"));
        assertEquals(403, postJson("/api/v1/reports/" + created.report().reportId() + "/vote", voteJson, bearer(creds.reviewerToken())).statusCode());

        // Independent Owner/Steward CAN resolve -> 200
        HttpResponse<String> stewardVote = postJson("/api/v1/reports/" + created.report().reportId() + "/vote", voteJson, bearer(creds.ownerToken()));
        assertEquals(200, stewardVote.statusCode());
    }

    @Test
    void crossServerPunishmentPublishRevokeAndSseStreamWork() throws Exception {
        TestServerNode serverA = enrollServer("Hub-Edge-1", "cluster-edge", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity target = PlayerIdentity.online("55555555-6666-7777-8888-999999999999", "RuleBreaker");

        // Open a live SSE subscription and verify PUNISHMENT_SYNCED arrives in real time
        CompletableFuture<String> sseReceived = new CompletableFuture<>();
        HttpRequest sseReq = HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/events/stream"))
                .GET()
                .header("Accept", "text/event-stream")
                .timeout(Duration.ofSeconds(10))
                .build();
        http.sendAsync(sseReq, HttpResponse.BodyHandlers.ofInputStream()).thenAccept(resp -> {
            try (InputStream is = resp.body();
                 BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.contains(SseEventBroker.EVT_PUNISHMENT_SYNCED)) {
                        sseReceived.complete(line);
                        break;
                    }
                }
            } catch (Exception ignored) {
                // Stream closed on test teardown
            }
        });

        // Wait briefly for SSE client registration
        long deadline = System.currentTimeMillis() + 2000;
        while (server.service().sseBroker().activeClients() == 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(25);
        }

        long beforeEpoch = Instant.now().getEpochSecond() - 1;
        String publishJson = toJson(new HubModels.PunishmentPublishRequest(
                null, target, EnforcementAction.TEMP_BAN, "Confirmed mass griefing", "sha256_demo_bundle",
                Instant.now().getEpochSecond() + 86400, null
        ));
        HttpResponse<String> pubResp = postSigned(serverA, "/api/v1/punishments", publishJson);
        assertEquals(201, pubResp.statusCode(), pubResp.body());
        PunishmentSyncEvent published = fromJson(pubResp.body(), PunishmentSyncEvent.class);
        assertFalse(published.revoked());

        // Verify live SSE event received
        String sseLine = sseReceived.get(3, TimeUnit.SECONDS);
        assertTrue(sseLine.contains(SseEventBroker.EVT_PUNISHMENT_SYNCED));

        // Poll via ?since=
        HttpResponse<String> pollResp = get("/api/v1/punishments?since=" + beforeEpoch + "&limit=50");
        assertEquals(200, pollResp.statusCode());
        List<PunishmentSyncEvent> list = fromJsonList(pollResp.body(), new TypeToken<List<PunishmentSyncEvent>>() {}.getType());
        assertEquals(1, list.size());
        assertEquals(published.eventId(), list.get(0).eventId());

        // Revoke punishment
        HttpResponse<String> revokeResp = postSigned(
                serverA,
                "/api/v1/punishments/" + published.eventId() + "/revoke",
                toJson(new HubModels.PunishmentRevokeRequest("False positive resolved"))
        );
        assertEquals(200, revokeResp.statusCode(), revokeResp.body());
        PunishmentSyncEvent revoked = fromJson(revokeResp.body(), PunishmentSyncEvent.class);
        assertTrue(revoked.revoked());
        assertEquals("False positive resolved", revoked.revokedReason());
    }

    @Test
    void ipLookupIpv4Ipv6AndEvasionPrivacyGuardWork() throws Exception {
        // CGNAT (100.64.1.5)
        HttpResponse<String> cgnatResp = get("/api/v1/ip/lookup?ip=100.64.1.5");
        assertEquals(200, cgnatResp.statusCode());
        IpRiskVerdict cgnat = fromJson(cgnatResp.body(), IpRiskVerdict.class);
        assertFalse(cgnat.ipv6());
        assertTrue(cgnat.categories().contains(IpCategory.MOBILE_CGNAT));
        assertTrue(cgnat.sharedNetwork());

        // Cloudflare IPv4 (1.1.1.1)
        HttpResponse<String> cf4Resp = get("/api/v1/ip/lookup?ip=1.1.1.1");
        assertEquals(200, cf4Resp.statusCode());
        IpRiskVerdict cf4 = fromJson(cf4Resp.body(), IpRiskVerdict.class);
        assertFalse(cf4.ipv6());
        assertTrue(cf4.categories().contains(IpCategory.TRUSTED_CDN));
        assertEquals(0, cf4.riskScore());

        // Cloudflare IPv6 (2606:4700:4700::1111)
        HttpResponse<String> cf6Resp = get("/api/v1/ip/lookup?ip=2606:4700:4700::1111");
        assertEquals(200, cf6Resp.statusCode());
        IpRiskVerdict cf6 = fromJson(cf6Resp.body(), IpRiskVerdict.class);
        assertTrue(cf6.ipv6());
        assertTrue(cf6.categories().contains(IpCategory.TRUSTED_CDN));
        assertEquals(0, cf6.riskScore());

        // Invalid IP -> 400
        assertEquals(400, get("/api/v1/ip/lookup?ip=not-an-ip").statusCode());

        // IP feeds inventory
        HttpResponse<String> feedsResp = get("/api/v1/ip/feeds");
        assertEquals(200, feedsResp.statusCode());
        HubModels.IpFeedsResponse feeds = fromJson(feedsResp.body(), HubModels.IpFeedsResponse.class);
        assertTrue(feeds.totalEntries() > 0);
        assertFalse(feeds.feeds().isEmpty());

        // Tier 3 Evasion Telemetry MUST reject raw IPv4/IPv6 addresses!
        TestServerNode serverA = enrollServer("Privacy-Check", "cluster-priv", GovernanceRole.MEMBER_SERVER);
        String rawIpPayload = toJson(new HubModels.EvasionTelemetryRequest(
                "192.0.2.55", "mojang:11111111-1111-1111-1111-111111111111", 4134, "MOBILE_CGNAT", "paper-1.21", null, null, null
        ));
        assertEquals(400, postSigned(serverA, "/api/v1/evasion/telemetry", rawIpPayload).statusCode(),
                "Raw IPv4 must be strictly rejected in evasion telemetry");

        String rawIpv6Payload = toJson(new HubModels.EvasionTelemetryRequest(
                "2001:db8::1", "mojang:11111111-1111-1111-1111-111111111111", 4134, "RESIDENTIAL", "paper-1.21", null, null, null
        ));
        assertEquals(400, postSigned(serverA, "/api/v1/evasion/telemetry", rawIpv6Payload).statusCode(),
                "Raw IPv6 must be strictly rejected in evasion telemetry");

        // Opaque keyed HMAC token succeeds
        String hmacToken = CryptoUtils.sha256Hex("rotating-keyed-ip-token-demo");
        String validTokenPayload = toJson(new HubModels.EvasionTelemetryRequest(
                hmacToken, "mojang:11111111-1111-1111-1111-111111111111", 4134, "MOBILE_CGNAT", "paper-1.21", null, null, null
        ));
        HttpResponse<String> evResp = postSigned(serverA, "/api/v1/evasion/telemetry", validTokenPayload);
        assertEquals(201, evResp.statusCode(), evResp.body());
        HubModels.EvasionTelemetryResponse evOut = fromJson(evResp.body(), HubModels.EvasionTelemetryResponse.class);
        assertTrue(evOut.accepted());
        assertEquals(1, evOut.correlatedAccounts());
    }

    @Test
    void overturnRateExceedingTwentyPercentTriggersAutoSlashCircuitBreaker() throws Exception {
        TestServerNode sloppyServer = enrollServer("Sloppy-Server", "cluster-sloppy", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("00000000-0000-0000-0000-000000000002", "SloppyStaff");

        // Create 10 reports, appeal all 10: uphold 7, overturn 3 (30% overturn rate > 20% over >=10 adjudicated cases)
        for (int i = 0; i < 10; i++) {
            PlayerIdentity target = PlayerIdentity.online(UUID.randomUUID().toString(), "Player" + i);
            EvidenceBundle bundle = buildSignedBundle(
                    sloppyServer, target, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false,
                    "Case #" + i
            );
            HubModels.ReportSubmissionRequest req = new HubModels.ReportSubmissionRequest(
                    null, reporter, target, false, "", false,
                    IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY,
                    "Case #" + i, bundle
            );
            HttpResponse<String> rResp = postSigned(sloppyServer, "/api/v1/reports", toJson(req));
            assertEquals(201, rResp.statusCode());
            HubModels.ReportSubmissionResponse submitted = fromJson(rResp.body(), HubModels.ReportSubmissionResponse.class);

            HttpResponse<String> aResp = postJson(
                    "/api/v1/appeals",
                    toJson(new HubModels.AppealSubmitRequest(submitted.report().reportId(), submitted.appealToken(), "Appeal #" + i)),
                    Map.of()
            );
            assertEquals(201, aResp.statusCode());
            AppealCase appeal = fromJson(aResp.body(), AppealCase.class);

            String decision = (i < 3) ? "OVERTURN" : "UPHOLD";
            HttpResponse<String> resResp = postJson(
                    "/api/v1/appeals/" + appeal.appealId() + "/resolve",
                    toJson(new HubModels.AppealResolveRequest(decision, "Verdict #" + i)),
                    bearer(creds.ownerToken())
            );
            assertEquals(200, resResp.statusCode());
        }

        List<ServerNodeInfo> servers = fromJsonList(get("/api/v1/servers").body(), new TypeToken<List<ServerNodeInfo>>() {}.getType());
        ServerNodeInfo afterBreaker = servers.stream()
                .filter(s -> s.keyId().equals(sloppyServer.keyId))
                .findFirst()
                .orElseThrow();
        assertTrue(afterBreaker.slashed(), "Server exceeding 20% overturn rate over 10 cases MUST be auto-slashed");
        assertEquals(0.7, afterBreaker.appealSurvivalRate(), 0.01);
        assertTrue(afterBreaker.credibilityScore() < 0.25,
                "Slashed server credibility must drop sharply, got " + afterBreaker.credibilityScore());
        HubModels.ServerRecord sloppyRec = server.service().database().findServerByKeyId(sloppyServer.keyId).orElseThrow();
        assertEquals(GovernanceRole.READONLY, sloppyRec.role(),
                "Overturn-slashed server MUST be downgraded to READONLY role");
        assertFalse(sloppyRec.info().steward());

        // Downgraded READONLY server cannot submit new reports -> 403
        PlayerIdentity extraTarget = PlayerIdentity.online(UUID.randomUUID().toString(), "ExtraTarget");
        EvidenceBundle extraBnd = buildSignedBundle(sloppyServer, extraTarget, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false, "Blocked");
        HubModels.ReportSubmissionRequest blockedReq = new HubModels.ReportSubmissionRequest(
                null, reporter, extraTarget, false, "", false,
                IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Blocked", extraBnd
        );
        assertEquals(403, postSigned(sloppyServer, "/api/v1/reports", toJson(blockedReq)).statusCode(),
                "Slashed server downgraded to READONLY must be rejected with 403 on write endpoints");
    }

    @Test
    void restartHydratesMerkleAuditLogAndIdentityFromSqlite() throws Exception {
        TestServerNode serverA = enrollServer("Persist-Node", "cluster-persist", GovernanceRole.MEMBER_SERVER);
        SignedTreeHead beforeStopSth = fromJson(get("/api/v1/audit/sth").body(), SignedTreeHead.class);
        String originalHubKeyId = creds.hubKeyId();

        // Stop and restart a brand-new SentinelHubServer over the exact same tempDir
        server.stop();
        HubConfig reloadedConfig = HubConfig.forTest(tempDir);
        server = new SentinelHubServer(reloadedConfig).start();
        baseUrl = server.baseUrl();

        // No second bootstrap when DB already initialized
        assertTrue(server.bootstrapCredentials().isEmpty());

        HubModels.HubHealthResponse health = fromJson(get("/api/v1/health").body(), HubModels.HubHealthResponse.class);
        assertEquals(originalHubKeyId, health.hubKeyId());
        assertEquals(beforeStopSth.treeSize(), health.treeSize());
        assertEquals(beforeStopSth.rootHashHex(), health.rootHashHex());
        assertEquals(1, health.connectedServers());

        // Existing Owner Bearer token still verifies after restart
        assertEquals(200, postJson("/api/v1/auth/verify", "{}", bearer(creds.ownerToken())).statusCode());

        // Existing registered server can still authenticate with Ed25519
        List<ServerNodeInfo> servers = fromJsonList(get("/api/v1/servers").body(), new TypeToken<List<ServerNodeInfo>>() {}.getType());
        assertEquals(1, servers.size());
        assertEquals(serverA.keyId, servers.get(0).keyId());
    }

    @Test
    void p0CrossNodeFrameUpRejectedWith403AndNeverSlashesInnocentServer() throws Exception {
        TestServerNode attacker = enrollServer("Attacker-Node", "cluster-attacker", GovernanceRole.MEMBER_SERVER);
        TestServerNode victim = enrollServer("Innocent-Node", "cluster-victim", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity subject = PlayerIdentity.online("11111111-aaaa-bbbb-cccc-222222222222", "FrameTarget");
        PlayerIdentity reporter = PlayerIdentity.online("22222222-aaaa-bbbb-cccc-333333333333", "Reporter");

        // Build a tampered bundle claiming victim's serverKeyId
        EvidenceBundle victimValid = buildSignedBundle(victim, subject, IncidentCategory.TNT_ABUSE, Severity.CRITICAL, false, "Clean");
        EvidenceBundle forgedTampered = new EvidenceBundle(
                victimValid.bundleVersion(),
                "bnd_forged_" + UUID.randomUUID().toString().substring(0, 8),
                victim.keyId,
                victimValid.prevServerBundleSha256(),
                victimValid.createdAtEpochSec(),
                victimValid.subject(),
                victimValid.category(),
                victimValid.proposedSeverity(),
                victimValid.evidenceTier(),
                victimValid.windowStartEpochSec(),
                victimValid.windowEndEpochSec(),
                victimValid.targetIsPrivileged(),
                "TAMPERED TO FRAME VICTIM!",
                victimValid.artifacts(),
                victimValid.artifactMerkleRoot(),
                victimValid.serverSignature()
        );

        // 1. Attacker Ed25519 server tries to frame victim via POST /api/v1/anomalies -> MUST be 403!
        AnomalyAlert alert = new AnomalyAlert(
                "alt_frame_1", attacker.keyId, subject, false,
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, 50.0, 200, 45.0,
                "world", 10, 64, 10, true, "Attempted frame-up", Instant.now().getEpochSecond()
        );
        String anomalyFrameBody = toJson(new HubModels.AnomalySubmitRequest(alert, forgedTampered));
        HttpResponse<String> anomalyResp = postSigned(attacker, "/api/v1/anomalies", anomalyFrameBody);
        assertEquals(403, anomalyResp.statusCode(), "Cross-node anomaly frame-up MUST be rejected with 403");

        // 2. Attacker Ed25519 server tries to frame victim via POST /api/v1/reports -> MUST be 403!
        HubModels.ReportSubmissionRequest reportFrameReq = new HubModels.ReportSubmissionRequest(
                "rpt_frame_1", reporter, subject, false, "", false,
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY,
                "Frame via report", forgedTampered
        );
        HttpResponse<String> reportResp = postSigned(attacker, "/api/v1/reports", toJson(reportFrameReq));
        assertEquals(403, reportResp.statusCode(), "Cross-node report frame-up MUST be rejected with 403");

        // 3. Bearer caller tries to submit tampered bundle claiming victim -> MUST be 403 and NEVER slash victim!
        HttpResponse<String> bearerReportResp = postJson("/api/v1/reports", toJson(reportFrameReq), bearer(creds.ownerToken()));
        assertEquals(403, bearerReportResp.statusCode(), "Bearer caller submitting third-party bundle MUST be rejected with 403");
        HttpResponse<String> bearerAnomalyResp = postJson("/api/v1/anomalies", anomalyFrameBody, bearer(creds.ownerToken()));
        assertEquals(403, bearerAnomalyResp.statusCode(), "Bearer caller submitting third-party anomaly bundle MUST be rejected with 403");

        // Verify innocent victim server is completely untouched (not slashed, full credibility, MEMBER_SERVER role)
        HubModels.ServerRecord victimRec = server.service().database().findServerByKeyId(victim.keyId).orElseThrow();
        assertFalse(victimRec.info().slashed(), "Innocent server MUST NOT be slashed by cross-node frame-up");
        assertTrue(victimRec.info().credibilityScore() > 0.5);
        assertEquals(GovernanceRole.MEMBER_SERVER, victimRec.role());
    }

    @Test
    void p0RevokedAndSlashedServersLoseAuthorityAndAreRejected() throws Exception {
        TestServerNode tamperNode = enrollServer("Tamper-Node", "cluster-tamper", GovernanceRole.STEWARD);
        PlayerIdentity target = PlayerIdentity.online("aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb", "Victim");
        PlayerIdentity reporter = PlayerIdentity.online("cccccccc-1111-2222-3333-dddddddddddd", "Rep");

        // Trigger tamper circuit breaker on tamperNode itself
        EvidenceBundle valid = buildSignedBundle(tamperNode, target, IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, false, "Orig");
        EvidenceBundle tampered = new EvidenceBundle(
                valid.bundleVersion(), valid.bundleId(), valid.serverKeyId(), valid.prevServerBundleSha256(),
                valid.createdAtEpochSec(), valid.subject(), valid.category(), valid.proposedSeverity(),
                valid.evidenceTier(), valid.windowStartEpochSec(), valid.windowEndEpochSec(),
                valid.targetIsPrivileged(), "TAMPERED SELF", valid.artifacts(), valid.artifactMerkleRoot(), valid.serverSignature()
        );
        HubModels.ReportSubmissionRequest badReq = new HubModels.ReportSubmissionRequest(
                null, reporter, target, false, "", false,
                IncidentCategory.EXPLOIT_CRASH, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, "Tamper", tampered
        );
        assertEquals(400, postSigned(tamperNode, "/api/v1/reports", toJson(badReq)).statusCode());

        // Persisted role MUST be downgraded to READONLY (never STEWARD or MEMBER_SERVER) and lookupServerPublicKey returns null!
        HubModels.ServerRecord revokedRec = server.service().database().findServerByKeyId(tamperNode.keyId).orElseThrow();
        assertTrue(revokedRec.info().slashed());
        assertEquals(0.0, revokedRec.slashFactor(), 1e-6);
        assertFalse(revokedRec.info().steward());
        assertEquals(GovernanceRole.READONLY, revokedRec.role());
        assertNull(server.service().lookupServerPublicKey(tamperNode.keyId));

        // Subsequent signed API requests from the permanently revoked server MUST be rejected with 403!
        EvidenceBundle freshValid = buildSignedBundle(tamperNode, target, IncidentCategory.TNT_ABUSE, Severity.MODERATE, false, "After revoke");
        HubModels.ReportSubmissionRequest afterReq = new HubModels.ReportSubmissionRequest(
                null, reporter, target, false, "", false,
                IncidentCategory.TNT_ABUSE, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Retry after revoke", freshValid
        );
        HttpResponse<String> afterResp = postSigned(tamperNode, "/api/v1/reports", toJson(afterReq));
        assertTrue(afterResp.statusCode() == 403 || afterResp.statusCode() == 401,
                "Revoked server MUST be rejected with 401/403, got " + afterResp.statusCode());
        assertEquals(403, afterResp.statusCode());

        // Revoked server cannot re-register with a brand-new enrollment token -> 403
        String newInviteBody = toJson(new HubModels.ServerInviteRequest("Rejoin", "cluster-tamper", GovernanceRole.MEMBER_SERVER));
        HubModels.ServerInviteResponse newInvite = fromJson(
                postJson("/api/v1/servers/invite", newInviteBody, bearer(creds.ownerToken())).body(),
                HubModels.ServerInviteResponse.class
        );
        String rejoinBody = toJson(new HubModels.ServerRegisterRequest(
                newInvite.enrollmentToken(), tamperNode.keyId, "Rejoin", "cluster-tamper",
                tamperNode.publicKeyBase64, "Paper", "1.21.11", "1.0.0", null, null
        ));
        assertEquals(403, postSigned(tamperNode, "/api/v1/servers/register", rejoinBody).statusCode());
    }

    @Test
    void metadataAndBystandersCannotBePromotedAndNamesCannotMergeAccounts() throws Exception {
        TestServerNode node = enrollServer("Evidence", "cluster-evidence", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity target = PlayerIdentity.online(UUID.randomUUID().toString(), "SharedName");
        PlayerIdentity other = PlayerIdentity.online(UUID.randomUUID().toString(), "SharedName");
        long now = Instant.now().getEpochSecond();
        var metadata = EvidenceBundleCrypto.createArtifact("report-metadata", "application/json", List.of(),
                "{\"summary\":\"claim\",\"blocksDestroyed\":500}");
        var nearby = EvidenceBundleCrypto.createArtifact("forensic-records", "application/json", List.of(),
                "[{\"actorId\":\"" + other.uuid() + "\",\"action\":\"BLOCK_BREAK\"}]");
        var weak = EvidenceBundleCrypto.signBundle(node.keyPair.getPrivate(), new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION, "bnd_weak", node.keyId, "0".repeat(64), now, target,
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, now - 60, now,
                false, "Nearby only", List.of(metadata, nearby), "", null));
        var linked = EvidenceBundleCrypto.createArtifact("forensic-records", "application/json", List.of(),
                "[{\"causeId\":\"" + other.canonicalKey() + "\",\"action\":\"TNT_PRIME\"}]");
        var strong = EvidenceBundleCrypto.signBundle(node.keyPair.getPrivate(), new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION, "bnd_strong", node.keyId, "0".repeat(64), now, other,
                IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, now - 60, now,
                false, "Telemetry", List.of(linked), "", null));
        for (var bundle : List.of(weak, strong)) {
            var req = new HubModels.ReportSubmissionRequest(null, null, bundle.subject(), false, "", false,
                    IncidentCategory.TNT_ABUSE, Severity.CRITICAL, EvidenceTier.E3_CORROBORATED, "Claim", bundle);
            var response = postSigned(node, "/api/v1/reports", toJson(req));
            assertEquals(201, response.statusCode(), response.body());
            var report = fromJson(response.body(), HubModels.ReportSubmissionResponse.class).report();
            assertEquals(bundle == weak ? EvidenceTier.E0_ASSERTION : EvidenceTier.E1_TELEMETRY, report.evidenceTier());
            var vote = postJson("/api/v1/reports/" + report.reportId() + "/vote",
                    toJson(new HubModels.VoteSubmissionRequest("CONFIRM", Severity.CRITICAL,
                            EvidenceTier.E3_CORROBORATED, "Reviewed")), bearer(creds.reviewerToken()));
            assertEquals(200, vote.statusCode(), vote.body());
            var result = fromJson(vote.body(), HubModels.VoteSubmissionResponse.class).report();
            assertEquals(ReportStatus.CONFIRMED, result.status());
            assertEquals(bundle == weak ? EvidenceTier.E0_ASSERTION : EvidenceTier.E2_PEER_VERIFIED, result.evidenceTier());
        }
        assertEquals(400, get("/api/v1/players/SharedName/risk").statusCode());
        assertEquals(0.0, server.service().evaluatePlayerRisk(target.uuid()).profile().dynamicRisk());
        assertTrue(server.service().evaluatePlayerRisk(other.uuid()).profile().dynamicRisk() > 0.0);
    }

    @Test
    void p0SelfAssignedE2E3IsCappedAndDuplicateBundleIdOrReportIdReturns409() throws Exception {
        TestServerNode serverA = enrollServer("Node-A", "cluster-a", GovernanceRole.MEMBER_SERVER);
        TestServerNode serverB = enrollServer("Node-B", "cluster-b", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity target = PlayerIdentity.online("44444444-5555-6666-7777-888888888888", "TierTestTarget");
        PlayerIdentity reporter = PlayerIdentity.online("11111111-1111-1111-1111-111111111111", "Rep");

        // 1. Server tries to self-assign E3_CORROBORATED with a valid bundle -> MUST be capped to E1_TELEMETRY!
        EvidenceBundle bndA = buildSignedBundle(serverA, target, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, false, "Claiming E3");
        HubModels.ReportSubmissionRequest selfE3Req = new HubModels.ReportSubmissionRequest(
                "rpt_cap_1", reporter, target, false, "", false,
                IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E3_CORROBORATED,
                "Self-claimed E3", bndA
        );
        HttpResponse<String> capResp = postSigned(serverA, "/api/v1/reports", toJson(selfE3Req));
        assertEquals(201, capResp.statusCode(), capResp.body());
        HubModels.ReportSubmissionResponse created = fromJson(capResp.body(), HubModels.ReportSubmissionResponse.class);
        assertEquals(EvidenceTier.E1_TELEMETRY, created.report().evidenceTier(),
                "Server-submitted report with bundle MUST be capped to E1_TELEMETRY");

        // 2. Server submits report WITHOUT bundle claiming E2_PEER_VERIFIED -> MUST be capped to E0_ASSERTION!
        HubModels.ReportSubmissionRequest noBundleE2 = new HubModels.ReportSubmissionRequest(
                "rpt_cap_e0", reporter, target, false, "", false,
                IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E2_PEER_VERIFIED,
                "No bundle claim E2", null
        );
        HttpResponse<String> e0Resp = postSigned(serverA, "/api/v1/reports", toJson(noBundleE2));
        assertEquals(201, e0Resp.statusCode(), e0Resp.body());
        assertEquals(EvidenceTier.E0_ASSERTION,
                fromJson(e0Resp.body(), HubModels.ReportSubmissionResponse.class).report().evidenceTier());

        // 3. Duplicate reportId -> MUST return 409 Conflict (never 500)!
        HttpResponse<String> dupReportResp = postSigned(serverA, "/api/v1/reports", toJson(selfE3Req));
        assertEquals(409, dupReportResp.statusCode(), "Duplicate reportId MUST return 409 Conflict");

        // 4. Duplicate bundleId overwrite IDOR from Server B -> MUST return 409 Conflict & keep Server A's bundle intact!
        long now = Instant.now().getEpochSecond();
        EvidenceArtifact evilArt = EvidenceBundleCrypto.createArtifact("art-evil", "application/json", List.of(), "{\"overwritten\":true}");
        EvidenceBundle bndBCollision = EvidenceBundleCrypto.signBundle(serverB.keyPair.getPrivate(), new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION, bndA.bundleId(), serverB.keyId, "0".repeat(64),
                now, target, IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY,
                now - 10, now, false, "Overwrite attempt", List.of(evilArt), "", null
        ));
        HubModels.ReportSubmissionRequest collisionReq = new HubModels.ReportSubmissionRequest(
                "rpt_idor_1", reporter, target, false, "", false,
                IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY, "IDOR", bndBCollision
        );
        HttpResponse<String> idorResp = postSigned(serverB, "/api/v1/reports", toJson(collisionReq));
        assertEquals(409, idorResp.statusCode(), "Duplicate bundleId with different owner/content MUST return 409 Conflict");

        // Confirm original bundle belonging to Server A was NOT overwritten
        EvidenceBundle storedBundle = server.service().database().findEvidenceBundleById(bndA.bundleId()).orElseThrow();
        assertEquals(serverA.keyId, storedBundle.serverKeyId());
        assertEquals("Claiming E3", storedBundle.summary());
    }

    @Test
    void p0PunishmentAuthSignatureVerificationDuplicate409AndUpdatedAtRevocationSync() throws Exception {
        TestServerNode serverA = enrollServer("Pun-Node-A", "cluster-puna", GovernanceRole.MEMBER_SERVER);
        TestServerNode serverB = enrollServer("Pun-Node-B", "cluster-punb", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity target = PlayerIdentity.online("77777777-8888-9999-aaaa-bbbbbbbbbbbb", "PunTarget");
        long now = Instant.now().getEpochSecond();

        // 1. Forged serverKeyId -> 403
        HubModels.PunishmentPublishRequest forgedServerReq = new HubModels.PunishmentPublishRequest(
                "pun_forged_srv", serverB.keyId, serverA.clusterId, target, EnforcementAction.TEMP_BAN,
                "Forged server", "", now, now + 3600, null
        );
        assertEquals(403, postSigned(serverA, "/api/v1/punishments", toJson(forgedServerReq)).statusCode());

        // 2. Forged operatorClusterId -> 403
        HubModels.PunishmentPublishRequest forgedClusterReq = new HubModels.PunishmentPublishRequest(
                "pun_forged_cls", serverA.keyId, serverB.clusterId, target, EnforcementAction.TEMP_BAN,
                "Forged cluster", "", now, now + 3600, null
        );
        assertEquals(403, postSigned(serverA, "/api/v1/punishments", toJson(forgedClusterReq)).statusCode());

        // 3. Invalid Ed25519 signature -> 400
        HubModels.PunishmentPublishRequest badSigReq = new HubModels.PunishmentPublishRequest(
                "pun_badsig", serverA.keyId, serverA.clusterId, target, EnforcementAction.TEMP_BAN,
                "Bad sig", "", now, now + 3600, "invalid_base64_signature"
        );
        assertEquals(400, postSigned(serverA, "/api/v1/punishments", toJson(badSigReq)).statusCode());

        // 4. Valid server-signed canonical PunishmentSyncEvent -> 201
        String eventId1 = "pun_signed_1";
        Map<String, Object> signable = new LinkedHashMap<>();
        signable.put("eventId", eventId1);
        signable.put("serverKeyId", serverA.keyId);
        signable.put("operatorClusterId", serverA.clusterId);
        signable.put("target", target);
        signable.put("action", EnforcementAction.TEMP_BAN.name());
        signable.put("reason", "Valid signed ban");
        signable.put("bundleSha256", "a".repeat(64));
        signable.put("issuedAtEpochSec", now - 3600); // older issuedAt timestamp
        signable.put("expiresAtEpochSec", now + 86400);
        String validSig = Ed25519KeyManager.sign(
                serverA.keyPair.getPrivate(), HubGovernanceService.PUNISHMENT_DOMAIN, CanonicalJson.canonicalizeUtf8(signable)
        );
        PunishmentSyncEvent signedEvent = new PunishmentSyncEvent(
                eventId1, serverA.keyId, serverA.clusterId, target, EnforcementAction.TEMP_BAN,
                "Valid signed ban", "a".repeat(64), now - 3600, now + 86400, false, null, validSig
        );
        long beforeInsert = Instant.now().getEpochSecond();
        HttpResponse<String> okResp = postSigned(serverA, "/api/v1/punishments", toJson(signedEvent));
        assertEquals(201, okResp.statusCode(), okResp.body());

        // Advance cursor to the exact insert updated_at second (deterministic even across a 1-second clock tick)
        long cursorAfterInsert = beforeInsert;
        while (!fromJsonList(
                get("/api/v1/punishments?since=" + cursorAfterInsert + "&limit=50").body(),
                new TypeToken<List<PunishmentSyncEvent>>() {}.getType()
        ).isEmpty()) {
            cursorAfterInsert++;
        }

        // 5. Duplicate punishment eventId -> 409 Conflict (never 500)
        assertEquals(409, postSigned(serverA, "/api/v1/punishments", toJson(signedEvent)).statusCode());

        // 6. Sync cursor captures older punishment's later revocation via updated_at > since ORDER BY updated_at ASC!
        HttpResponse<String> revResp = postSigned(
                serverA,
                "/api/v1/punishments/" + eventId1 + "/revoke",
                toJson(new HubModels.PunishmentRevokeRequest("Revoked after cursor"))
        );
        assertEquals(200, revResp.statusCode(), revResp.body());

        HttpResponse<String> deltaResp = get("/api/v1/punishments?since=" + cursorAfterInsert + "&limit=50");
        assertEquals(200, deltaResp.statusCode());
        List<PunishmentSyncEvent> delta = fromJsonList(deltaResp.body(), new TypeToken<List<PunishmentSyncEvent>>() {}.getType());
        assertEquals(1, delta.size(), "Revocation of older punishment MUST appear in ?since=<cursor> sync delta");
        assertEquals(eventId1, delta.get(0).eventId());
        assertTrue(delta.get(0).revoked());
    }

    @Test
    void p0UnauthRegistrationCannotPoisonMainReplayGuardAndAdoptsInviteName() throws Exception {
        int mainBefore = server.service().replayGuard().size();

        // Spam 20 unauthenticated registration attempts with fresh Ed25519 keys & bogus tokens
        for (int i = 0; i < 20; i++) {
            KeyPair fakeKp = Ed25519KeyManager.generateKeyPair();
            String fakeKeyId = Ed25519KeyManager.deriveKeyId(fakeKp.getPublic(), "srv");
            String body = toJson(new HubModels.ServerRegisterRequest(
                    "ys_join_invalid_" + i, fakeKeyId, "Spam-" + i, "c-spam",
                    Ed25519KeyManager.encodePublicKeyBase64(fakeKp.getPublic()),
                    "Paper", "1.21.11", "1.0.0", null, null
            ));
            RequestSigner.SignedHeaders signed = RequestSigner.signRequest(
                    fakeKp.getPrivate(), fakeKeyId, "POST", "/api/v1/servers/register", body.getBytes(StandardCharsets.UTF_8)
            );
            assertEquals(401, postJson("/api/v1/servers/register", body, signed.toHeaderMap()).statusCode());
        }
        assertEquals(mainBefore, server.service().replayGuard().size(),
                "Unauthenticated /servers/register traffic MUST NEVER touch main replayGuard");
        assertEquals(0, server.service().registerReplayGuard().size(),
                "Unauthorized /servers/register traffic MUST be rejected BEFORE registerReplayGuard");

        // UX polish: submitting default "MyMinecraftServer" adopts invite's serverName, and valid reg still does not touch main replayGuard
        HubModels.ServerInviteResponse invite = fromJson(
                postJson("/api/v1/servers/invite",
                        toJson(new HubModels.ServerInviteRequest("Yunqi-Towny", "cluster-towny", GovernanceRole.MEMBER_SERVER)),
                        bearer(creds.ownerToken())).body(),
                HubModels.ServerInviteResponse.class
        );
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        String pubB64 = Ed25519KeyManager.encodePublicKeyBase64(kp.getPublic());
        String regBody = toJson(new HubModels.ServerRegisterRequest(
                invite.enrollmentToken(), keyId, "MyMinecraftServer", "", pubB64, "Paper", "1.21.11", "1.0.0", null, null
        ));
        RequestSigner.SignedHeaders regSig = RequestSigner.signRequest(
                kp.getPrivate(), keyId, "POST", "/api/v1/servers/register", regBody.getBytes(StandardCharsets.UTF_8)
        );
        HttpResponse<String> regResp = postJson("/api/v1/servers/register", regBody, regSig.toHeaderMap());
        assertEquals(201, regResp.statusCode(), regResp.body());
        HubModels.ServerRegisterResponse registered = fromJson(regResp.body(), HubModels.ServerRegisterResponse.class);
        assertEquals("Yunqi-Towny", registered.server().serverName(),
                "Default 'MyMinecraftServer' should adopt invite serverName");
        assertEquals(mainBefore, server.service().replayGuard().size(),
                "Registration PoP MUST use separate registerReplayGuard, not main replayGuard");

        // proofSignature without proofTimestampSec -> 401; valid timestamped proofSignature works once and rejects replay with 409!
        KeyPair kp2 = Ed25519KeyManager.generateKeyPair();
        String keyId2 = Ed25519KeyManager.deriveKeyId(kp2.getPublic(), "srv");
        String pubB64_2 = Ed25519KeyManager.encodePublicKeyBase64(kp2.getPublic());
        String staleProofSig = Ed25519KeyManager.sign(kp2.getPrivate(), HubGovernanceService.REGISTER_POP_DOMAIN, keyId2 + "|");
        String noTsBody = toJson(new HubModels.ServerRegisterRequest(
                null, keyId2, "ProofNode", "cluster-proof", pubB64_2, "Paper", "1.21.11", "1.0.0", null, staleProofSig
        ));
        assertEquals(401, postJson("/api/v1/servers/register", noTsBody, bearer(creds.ownerToken())).statusCode());

        long tsNow = Instant.now().getEpochSecond();
        String validProofSig = Ed25519KeyManager.sign(
                kp2.getPrivate(), HubGovernanceService.REGISTER_POP_DOMAIN, keyId2 + "||" + tsNow
        );
        String validProofBody = toJson(new HubModels.ServerRegisterRequest(
                null, keyId2, "ProofNode", "cluster-proof", pubB64_2, "Paper", "1.21.11", "1.0.0", tsNow, validProofSig
        ));
        assertEquals(201, postJson("/api/v1/servers/register", validProofBody, bearer(creds.ownerToken())).statusCode());
        // Replay exact same proofSignature -> 409 Conflict!
        assertEquals(409, postJson("/api/v1/servers/register", validProofBody, bearer(creds.ownerToken())).statusCode());
    }

    @Test
    void p0InnocentSiblingsReceiveZeroEvasionRiskUntilOtherAccountSanctioned() throws Exception {
        TestServerNode node = enrollServer("Family-SMP", "cluster-family", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity siblingA = PlayerIdentity.online("aaaa0000-0000-0000-0000-000000000001", "SiblingAlice");
        PlayerIdentity siblingB = PlayerIdentity.online("aaaa0000-0000-0000-0000-000000000002", "SiblingBob");
        String sharedIpToken = CryptoUtils.sha256Hex("home-wifi-router-epoch-1");
        String sharedPrefixToken = CryptoUtils.sha256Hex("home-wifi-prefix-epoch-1");

        // Both innocent siblings join from the same residential IP token (with extended optional fields!)
        HubModels.EvasionTelemetryRequest evA = new HubModels.EvasionTelemetryRequest(
                sharedIpToken, siblingA.canonicalKey(), 4134, "RESIDENTIAL", "vanilla-1.21",
                Instant.now().getEpochSecond(), 100L, sharedPrefixToken, false, null, null
        );
        HubModels.EvasionTelemetryRequest evB = new HubModels.EvasionTelemetryRequest(
                sharedIpToken, siblingB.canonicalKey(), 4134, "RESIDENTIAL", "vanilla-1.21",
                Instant.now().getEpochSecond(), 100L, sharedPrefixToken, false, null, null
        );
        assertEquals(201, postSigned(node, "/api/v1/evasion/telemetry", toJson(evA)).statusCode());
        assertEquals(201, postSigned(node, "/api/v1/evasion/telemetry", toJson(evB)).statusCode());

        // Reject raw IP inside prefixTokenHex as well -> 400
        HubModels.EvasionTelemetryRequest rawPrefix = new HubModels.EvasionTelemetryRequest(
                sharedIpToken, siblingA.canonicalKey(), 4134, "RESIDENTIAL", "",
                Instant.now().getEpochSecond(), 100L, "198.51.100.0", false, null, null
        );
        assertEquals(400, postSigned(node, "/api/v1/evasion/telemetry", toJson(rawPrefix)).statusCode());

        // ZERO false positives on innocent siblings (neither is banned or confirmed severe/critical)
        HubModels.PlayerRiskLookupResponse riskA = fromJson(
                get("/api/v1/players/" + siblingA.uuid() + "/risk?namespace=MOJANG_ONLINE").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        HubModels.PlayerRiskLookupResponse riskB = fromJson(
                get("/api/v1/players/" + siblingB.uuid() + "/risk?namespace=MOJANG_ONLINE").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(0.0, riskA.profile().evasionRisk(), 1e-6, "Innocent sibling A MUST have evasionRisk == 0.0");
        assertEquals(0.0, riskB.profile().evasionRisk(), 1e-6, "Innocent sibling B MUST have evasionRisk == 0.0");
        assertEquals(WantedLevel.L0_CLEAN, riskA.profile().wantedLevel());
        assertEquals(WantedLevel.L0_CLEAN, riskB.profile().wantedLevel());

        // Now ban Sibling A -> Sibling B immediately shows positive evasion correlation; revoke ban -> drops back to 0.0!
        PunishmentSyncEvent banA = fromJson(
                postSigned(node, "/api/v1/punishments", toJson(new HubModels.PunishmentPublishRequest(
                        null, siblingA, EnforcementAction.TEMP_BAN, "Griefing", "", Instant.now().getEpochSecond() + 3600, null
                ))).body(),
                PunishmentSyncEvent.class
        );
        HubModels.PlayerRiskLookupResponse riskBAfterBan = fromJson(
                get("/api/v1/players/" + siblingB.uuid() + "/risk?namespace=MOJANG_ONLINE").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertTrue(riskBAfterBan.profile().evasionRisk() > 0.0,
                "Player sharing IP token with actively banned account should receive evasion correlation");

        assertEquals(200, postSigned(node, "/api/v1/punishments/" + banA.eventId() + "/revoke",
                toJson(new HubModels.PunishmentRevokeRequest("Cleared"))).statusCode());
        HubModels.PlayerRiskLookupResponse riskBAfterRevoke = fromJson(
                get("/api/v1/players/" + siblingB.uuid() + "/risk?namespace=MOJANG_ONLINE").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(0.0, riskBAfterRevoke.profile().evasionRisk(), 1e-6,
                "Revoking sibling ban must drop evasionRisk back to 0.0");
    }

    @Test
    void p0ReadEndpointPrivacyRedactionSecurityHeadersRedirectAndSseCap() throws Exception {
        TestServerNode node = enrollServer("Privacy-Node", "cluster-priv2", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity target = PlayerIdentity.online("bbbb1111-2222-3333-4444-555555555555", "SecretTarget");
        PlayerIdentity reporter = PlayerIdentity.online("bbbb9999-2222-3333-4444-555555555555", "Reporter");

        // Submit report + anomaly with exact base coordinates
        EvidenceBundle bundle = buildSignedBundle(node, target, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, false, "Secret base grief");
        HubModels.ReportSubmissionResponse submitted = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, target, false, "", false,
                        IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                        "Base grief", bundle
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );

        AnomalyAlert exactAnomaly = new AnomalyAlert(
                "alt_coords_1", node.keyId, target, false,
                IncidentCategory.TNT_ABUSE, Severity.SEVERE, 22.0, 90, 35.0,
                "world", 1234, 42, -5678, true, "Exact coords", Instant.now().getEpochSecond()
        );
        assertEquals(201, postSigned(node, "/api/v1/anomalies", toJson(exactAnomaly)).statusCode());
        // Duplicate alertId -> 409 Conflict!
        assertEquals(409, postSigned(node, "/api/v1/anomalies", toJson(exactAnomaly)).statusCode());

        // 1. Unauthenticated GET /api/v1/reports/{id} redacts raw contentJson while verification remains valid!
        HttpResponse<String> unauthDetailResp = get("/api/v1/reports/" + submitted.report().reportId());
        assertEquals(200, unauthDetailResp.statusCode());
        HubModels.ReportDetailResponse unauthDetail = fromJson(unauthDetailResp.body(), HubModels.ReportDetailResponse.class);
        assertTrue(unauthDetail.verification().valid());
        assertEquals(HubGovernanceService.REDACTED_ARTIFACT_CONTENT_JSON,
                unauthDetail.bundle().artifacts().get(0).contentJson(),
                "Unauthenticated GET /reports/{id} MUST redact raw artifact contentJson");

        // Authenticated Bearer admin receives full unredacted contentJson!
        HttpResponse<String> authDetailResp = getWithHeaders("/api/v1/reports/" + submitted.report().reportId(), bearer(creds.reviewerToken()));
        assertEquals(200, authDetailResp.statusCode());
        HubModels.ReportDetailResponse authDetail = fromJson(authDetailResp.body(), HubModels.ReportDetailResponse.class);
        assertTrue(authDetail.bundle().artifacts().get(0).contentJson().contains("\"tntPrimed\":180"));

        // 2. Unauthenticated GET /api/v1/anomalies coarse-masks x, y, z!
        List<AnomalyAlert> unauthAnoms = fromJsonList(
                get("/api/v1/anomalies?limit=10").body(),
                new TypeToken<List<AnomalyAlert>>() {}.getType()
        );
        AnomalyAlert masked = unauthAnoms.stream().filter(a -> "alt_coords_1".equals(a.alertId())).findFirst().orElseThrow();
        assertEquals(1024, masked.x());
        assertEquals(0, masked.y());
        assertEquals(-5888, masked.z());

        // Authenticated Bearer admin receives exact coordinates!
        List<AnomalyAlert> authAnoms = fromJsonList(
                getWithHeaders("/api/v1/anomalies?limit=10", bearer(creds.ownerToken())).body(),
                new TypeToken<List<AnomalyAlert>>() {}.getType()
        );
        AnomalyAlert exact = authAnoms.stream().filter(a -> "alt_coords_1".equals(a.alertId())).findFirst().orElseThrow();
        assertEquals(1234, exact.x());
        assertEquals(42, exact.y());
        assertEquals(-5678, exact.z());

        // 3. Signed query-string enforcement: signing without "?limit=10" MUST be rejected with 401; signing with "?limit=10" returns 200 + exact coords!
        RequestSigner.SignedHeaders badQuerySig = RequestSigner.signRequest(
                node.keyPair.getPrivate(), node.keyId, "GET", "/api/v1/anomalies", new byte[0]
        );
        assertEquals(401, getWithHeaders("/api/v1/anomalies?limit=10", badQuerySig.toHeaderMap()).statusCode(),
                "Query-stripping signature fallback MUST be rejected with 401");

        RequestSigner.SignedHeaders goodQuerySig = RequestSigner.signRequest(
                node.keyPair.getPrivate(), node.keyId, "GET", "/api/v1/anomalies?limit=10", new byte[0]
        );
        HttpResponse<String> signedAnomResp = getWithHeaders("/api/v1/anomalies?limit=10", goodQuerySig.toHeaderMap());
        assertEquals(200, signedAnomResp.statusCode());
        List<AnomalyAlert> serverAnoms = fromJsonList(signedAnomResp.body(), new TypeToken<List<AnomalyAlert>>() {}.getType());
        assertEquals(1234, serverAnoms.stream().filter(a -> "alt_coords_1".equals(a.alertId())).findFirst().orElseThrow().x());

        // 4. Security headers on Hub responses + X-YS-Idempotency-Key in Access-Control-Allow-Headers
        HttpResponse<String> healthResp = get("/api/v1/health");
        assertEquals("nosniff", healthResp.headers().firstValue("X-Content-Type-Options").orElse(""));
        assertEquals("DENY", healthResp.headers().firstValue("X-Frame-Options").orElse(""));
        assertEquals("no-referrer", healthResp.headers().firstValue("Referrer-Policy").orElse(""));
        assertTrue(healthResp.headers().firstValue("Access-Control-Allow-Headers").orElse("").contains("X-YS-Idempotency-Key"));

        // 5. Clean /appeals redirect -> /#/appeals
        HttpClient noRedirectHttp = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        HttpResponse<String> redirectResp = noRedirectHttp.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/appeals")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(302, redirectResp.statusCode());
        assertEquals("/#/appeals", redirectResp.headers().firstValue("Location").orElse(""));

        // 6. SSE subscriber cap rejects excess connections with 503!
        assertEquals(256, SseEventBroker.MAX_CLIENTS);
        Path capDir = tempDir.resolve("sse-cap-hub");
        HubConfig capCfg = HubConfig.forTest(capDir);
        SseEventBroker tinyBroker = new SseEventBroker(1);
        try (SentinelHubServer cappedServer = new SentinelHubServer(capCfg, new HubGovernanceService(capCfg, tinyBroker)).start()) {
            assertTrue(tinyBroker.tryReserveSlot(), "First slot should succeed");
            assertFalse(tinyBroker.tryReserveSlot(), "Second slot must be refused at cap=1");
            HttpResponse<String> overCap = http.send(
                    HttpRequest.newBuilder(URI.create(cappedServer.baseUrl() + "/api/v1/events/stream")).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(503, overCap.statusCode(), "Exceeding SSE client cap MUST return 503");
            tinyBroker.releaseUnusedSlot();
        }
    }

    @Test
    void p1NamespaceIsolationOfflineAnomalyAndAppealStateMachine() throws Exception {
        TestServerNode node = enrollServer("Iso-Node", "cluster-iso", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("00001111-2222-3333-4444-555566667777", "StaffRep");
        String sharedUuid = "deadbeef-1234-5678-9abc-def012345678";
        PlayerIdentity onlinePlayer = PlayerIdentity.online(sharedUuid, "DualName");
        PlayerIdentity offlinePlayer = PlayerIdentity.offline("cracked-srv", sharedUuid, "DualName");

        // 1. Offline report & offline anomaly MUST NOT pollute MOJANG_ONLINE risk or override MOJANG_ONLINE identity!
        EvidenceBundle offlineBnd = buildSignedBundle(node, offlinePlayer, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.CRITICAL, false, "Offline grief");
        assertEquals(201, postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                "rpt_off_1", reporter, offlinePlayer, false, "", false,
                IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.CRITICAL, EvidenceTier.E1_TELEMETRY, "Offline grief", offlineBnd
        ))).statusCode());

        // Offline anomaly is accepted for ops alerting
        AnomalyAlert offlineAnom = new AnomalyAlert(
                "alt_off_1", node.keyId, offlinePlayer, false,
                IncidentCategory.TNT_ABUSE, Severity.SEVERE, 30.0, 100, 40.0,
                "world", 10, 64, 10, true, "Offline server TNT", Instant.now().getEpochSecond()
        );
        assertEquals(201, postSigned(node, "/api/v1/anomalies", toJson(offlineAnom)).statusCode());

        // Querying MOJANG_ONLINE namespace returns L0_CLEAN with 0 reports!
        HubModels.PlayerRiskLookupResponse mojangOnly = fromJson(
                get("/api/v1/players/" + sharedUuid + "/risk?namespace=MOJANG_ONLINE").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(IdentityNamespace.MOJANG_ONLINE, mojangOnly.profile().identity().namespace());
        assertTrue(mojangOnly.reports().isEmpty());
        assertEquals(WantedLevel.L0_CLEAN, mojangOnly.profile().wantedLevel());
        assertEquals(0.0, mojangOnly.profile().dynamicRisk(), 1e-6);

        // Even when BOTH MOJANG_ONLINE and newer OFFLINE_LOCAL reports exist, plain lookup NEVER lets OFFLINE_LOCAL override MOJANG_ONLINE!
        EvidenceBundle onlineBnd = buildSignedBundle(node, onlinePlayer, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false, "Online theft");
        assertEquals(201, postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                "rpt_on_1", reporter, onlinePlayer, false, "", false,
                IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Online theft", onlineBnd
        ))).statusCode());
        HubModels.PlayerRiskLookupResponse defaultLookup = fromJson(
                get("/api/v1/players/" + sharedUuid + "/risk").body(),
                HubModels.PlayerRiskLookupResponse.class
        );
        assertEquals(IdentityNamespace.MOJANG_ONLINE, defaultLookup.profile().identity().namespace());
        assertEquals(1, defaultLookup.reports().size());
        assertEquals("rpt_on_1", defaultLookup.reports().get(0).reportId());

        // 2. Appeal state machine:
        //    (a) Reject appeals on REJECTED reports with 400
        EvidenceBundle rejBnd = buildSignedBundle(node, onlinePlayer, IncidentCategory.OTHER, Severity.MINOR, false, "To reject");
        HubModels.ReportSubmissionResponse toReject = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, onlinePlayer, false, "", false,
                        IncidentCategory.OTHER, Severity.MINOR, EvidenceTier.E1_TELEMETRY, "Weak claim", rejBnd
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        assertEquals(200, postJson("/api/v1/reports/" + toReject.report().reportId() + "/vote",
                toJson(new HubModels.VoteSubmissionRequest("REJECT", Severity.MINOR, EvidenceTier.E1_TELEMETRY, "Insufficient")),
                bearer(creds.reviewerToken())).statusCode());
        assertEquals(400, postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(toReject.report().reportId(), toReject.appealToken(), "Appeal rejected")),
                Map.of()).statusCode(), "Appealing a REJECTED report MUST return 400");

        //    (b) Unreviewed OPEN report -> appeal -> UPHOLD restores OPEN (does NOT auto-confirm to CONFIRMED!)
        EvidenceBundle openBnd = buildSignedBundle(node, onlinePlayer, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false, "Unreviewed");
        HubModels.ReportSubmissionResponse unreviewed = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, onlinePlayer, false, "", false,
                        IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Unreviewed", openBnd
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        AppealCase openAppeal = fromJson(postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(unreviewed.report().reportId(), unreviewed.appealToken(), "Unreviewed appeal")),
                Map.of()).body(), AppealCase.class);
        HubModels.AppealResolveResponse upheldOpen = fromJson(postJson("/api/v1/appeals/" + openAppeal.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("UPHOLD", "Still needs peer review")),
                bearer(creds.reviewerToken())).body(), HubModels.AppealResolveResponse.class);
        assertEquals(ReportStatus.OPEN, upheldOpen.report().status(),
                "UPHOLD on an unreviewed OPEN report MUST restore OPEN, NOT auto-confirm to CONFIRMED");

        //    (c) Steward-escalated (non-privileged, rivalCluster=true) report preserves Steward requirement across APPEALED!
        EvidenceBundle rivalBnd = buildSignedBundle(node, onlinePlayer, IncidentCategory.HARASSMENT_RAID, Severity.SEVERE, false, "Rival dispute");
        HubModels.ReportSubmissionResponse rivalSub = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, onlinePlayer, false, "", true,
                        IncidentCategory.HARASSMENT_RAID, Severity.SEVERE, EvidenceTier.E1_TELEMETRY, "Rival dispute", rivalBnd
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        assertEquals(ReportStatus.ESCALATED_STEWARD, rivalSub.report().status());
        AppealCase rivalAppeal = fromJson(postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(rivalSub.report().reportId(), rivalSub.appealToken(), "Rival appeal")),
                Map.of()).body(), AppealCase.class);
        // Ordinary REVIEWER MUST be rejected with 403 even though report status is now APPEALED and targetIsPrivileged == false!
        assertEquals(403, postJson("/api/v1/appeals/" + rivalAppeal.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("UPHOLD", "Reviewer attempt")),
                bearer(creds.reviewerToken())).statusCode(),
                "Steward-escalated report MUST still require STEWARD/OWNER after becoming APPEALED");
        // Independent OWNER/STEWARD resolves -> 200 and UPHOLD restores ESCALATED_STEWARD!
        HttpResponse<String> stewardResolve = postJson("/api/v1/appeals/" + rivalAppeal.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("UPHOLD", "Steward upheld")),
                bearer(creds.ownerToken()));
        assertEquals(200, stewardResolve.statusCode(), stewardResolve.body());
        assertEquals(ReportStatus.ESCALATED_STEWARD,
                fromJson(stewardResolve.body(), HubModels.AppealResolveResponse.class).report().status());

        //    (d) Previously CONFIRMED report -> appeal -> UPHOLD restores CONFIRMED; appealing OVERTURNED report returns 400!
        EvidenceBundle confBnd = buildSignedBundle(node, onlinePlayer, IncidentCategory.CONTAINER_THEFT, Severity.SEVERE, false, "Confirmed before appeal");
        HubModels.ReportSubmissionResponse confSub = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, onlinePlayer, false, "", false,
                        IncidentCategory.CONTAINER_THEFT, Severity.SEVERE, EvidenceTier.E1_TELEMETRY, "Confirmed case", confBnd
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        assertEquals(200, postJson("/api/v1/reports/" + confSub.report().reportId() + "/vote",
                toJson(new HubModels.VoteSubmissionRequest("CONFIRM", Severity.SEVERE, EvidenceTier.E2_PEER_VERIFIED, "Verified")),
                bearer(creds.reviewerToken())).statusCode());
        AppealCase confAppeal = fromJson(postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(confSub.report().reportId(), confSub.appealToken(), "Dispute confirmed")),
                Map.of()).body(), AppealCase.class);
        assertEquals(0.0, server.service().evaluatePlayerRisk(onlinePlayer.uuid()).profile().dynamicRisk());
        HubModels.AppealResolveResponse upheldConf = fromJson(postJson("/api/v1/appeals/" + confAppeal.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("UPHOLD", "Evidence stands")),
                bearer(creds.reviewerToken())).body(), HubModels.AppealResolveResponse.class);
        assertEquals(ReportStatus.CONFIRMED, upheldConf.report().status(),
                "UPHOLD on previously CONFIRMED report MUST restore CONFIRMED");
        assertTrue(server.service().evaluatePlayerRisk(onlinePlayer.uuid()).profile().dynamicRisk() > 0.0);

        // Now overturn via a second appeal and verify subsequent appeal on OVERTURNED returns 400
        AppealCase ovAppeal = fromJson(postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(confSub.report().reportId(), confSub.appealToken(), "New exonerating evidence")),
                Map.of()).body(), AppealCase.class);
        assertEquals(200, postJson("/api/v1/appeals/" + ovAppeal.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("OVERTURN", "Exonerated")),
                bearer(creds.ownerToken())).statusCode());
        assertEquals(400, postJson("/api/v1/appeals",
                toJson(new HubModels.AppealSubmitRequest(confSub.report().reportId(), confSub.appealToken(), "After overturn")),
                Map.of()).statusCode(), "Appealing an OVERTURNED report MUST return 400");
    }

    @Test
    void bugAAppealOverturnNeverRevokesOtherPlayersPunishmentEvenWithSameOrEmptyBundleSha() throws Exception {
        TestServerNode node = enrollServer("Isolation-Node", "cluster-bug-a", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("aaaa1111-1111-4111-8111-111111111111", "StaffRep");
        PlayerIdentity playerA = PlayerIdentity.online("aaaa2222-2222-4222-8222-222222222222", "PlayerA");
        PlayerIdentity playerB = PlayerIdentity.online("bbbb3333-3333-4333-8333-333333333333", "PlayerB");

        // 1. Submit a signed report targeting Player B
        EvidenceBundle bundleB = buildSignedBundle(
                node, playerB, IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, false, "Player B case"
        );
        HubModels.ReportSubmissionResponse submittedB = fromJson(
                postSigned(node, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, playerB, false, "", false,
                        IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                        "Player B case", bundleB
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        String bundleShaB = submittedB.report().bundleSha256();
        assertFalse(bundleShaB.isBlank());

        // 2. Publish punishments:
        //    (a) Player B linked to bundleShaB (SHOULD be revoked when Player B's appeal is overturned)
        //    (b) Player A erroneously carrying the same bundleShaB (MUST NEVER be revoked!)
        //    (c) Player A with empty bundleSha256 "" (MUST NEVER be revoked!)
        long exp = Instant.now().getEpochSecond() + 86_400;
        PunishmentSyncEvent punBLinked = fromJson(
                postSigned(node, "/api/v1/punishments", toJson(new HubModels.PunishmentPublishRequest(
                        "pun_b_linked", playerB, EnforcementAction.TEMP_BAN, "Linked to B report", bundleShaB, exp, null
                ))).body(),
                PunishmentSyncEvent.class
        );
        PunishmentSyncEvent punACollision = fromJson(
                postSigned(node, "/api/v1/punishments", toJson(new HubModels.PunishmentPublishRequest(
                        "pun_a_collision", playerA, EnforcementAction.TEMP_BAN, "Separate A ban", bundleShaB, exp, null
                ))).body(),
                PunishmentSyncEvent.class
        );
        PunishmentSyncEvent punAEmpty = fromJson(
                postSigned(node, "/api/v1/punishments", toJson(new HubModels.PunishmentPublishRequest(
                        "pun_a_empty", playerA, EnforcementAction.DENY_JOIN, "Separate A ban no bundle", "", exp, null
                ))).body(),
                PunishmentSyncEvent.class
        );

        // Direct DB guard: blank bundleSha256 must never revoke empty-bundle punishments
        assertEquals(0, server.service().database().revokePunishmentsByBundleSha(
                "", playerA.uuid(), "Blank bundle should no-op", Instant.now().getEpochSecond()
        ));

        // 3. Player B appeals and wins OVERTURN
        AppealCase appealB = fromJson(
                postJson("/api/v1/appeals",
                        toJson(new HubModels.AppealSubmitRequest(submittedB.report().reportId(), submittedB.appealToken(), "I am innocent")),
                        Map.of()).body(),
                AppealCase.class
        );
        HttpResponse<String> resolveResp = postJson(
                "/api/v1/appeals/" + appealB.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("OVERTURN", "Exonerated Player B")),
                bearer(creds.ownerToken())
        );
        assertEquals(200, resolveResp.statusCode(), resolveResp.body());

        // 4. Verify ONLY Player B's linked punishment was auto-revoked; BOTH of Player A's punishments stay active!
        PunishmentSyncEvent afterB = server.service().database().findPunishmentById(punBLinked.eventId()).orElseThrow();
        PunishmentSyncEvent afterACollision = server.service().database().findPunishmentById(punACollision.eventId()).orElseThrow();
        PunishmentSyncEvent afterAEmpty = server.service().database().findPunishmentById(punAEmpty.eventId()).orElseThrow();

        assertTrue(afterB.revoked(), "Player B's punishment linked to overturned report MUST be auto-revoked");
        assertTrue(afterB.revokedReason() != null && afterB.revokedReason().contains(appealB.appealId()));
        assertFalse(afterACollision.revoked(),
                "Appeal overturn for Player B MUST NEVER revoke Player A's punishment even if bundleSha256 matches!");
        assertFalse(afterAEmpty.revoked(),
                "Appeal overturn for Player B MUST NEVER revoke Player A's empty-bundle punishment!");
    }

    @Test
    void bugBColdStartServerCredibilitySmoothlyDecaysWithoutCrateringToZeroAndPreservesSlashing() throws Exception {
        TestServerNode freshNode = enrollServer("Fresh-SMP", "cluster-fresh", GovernanceRole.MEMBER_SERVER);
        PlayerIdentity reporter = PlayerIdentity.online("cccc1111-1111-4111-8111-111111111111", "Mod");

        // Brand-new server starts at 0.60 credibility
        ServerNodeInfo initial = server.service().database().findServerByKeyId(freshNode.keyId).orElseThrow().info();
        assertEquals(0.60, initial.credibilityScore(), 1e-6);

        // 1. First appeal is OVERTURNED (0 upheld, 1 overturned, totalAdjudicated=1):
        //    Credibility must smoothly dip from 0.60 — NEVER crater to 0.00!
        PlayerIdentity target1 = PlayerIdentity.online(UUID.randomUUID().toString(), "PlayerOne");
        EvidenceBundle bnd1 = buildSignedBundle(freshNode, target1, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false, "Case 1");
        HubModels.ReportSubmissionResponse sub1 = fromJson(
                postSigned(freshNode, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, target1, false, "", false,
                        IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Case 1", bnd1
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        AppealCase apl1 = fromJson(
                postJson("/api/v1/appeals",
                        toJson(new HubModels.AppealSubmitRequest(sub1.report().reportId(), sub1.appealToken(), "Misunderstanding")),
                        Map.of()).body(),
                AppealCase.class
        );
        assertEquals(200, postJson(
                "/api/v1/appeals/" + apl1.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("OVERTURN", "Overturned first case")),
                bearer(creds.ownerToken())
        ).statusCode());

        ServerNodeInfo afterFirstOverturn = server.service().database().findServerByKeyId(freshNode.keyId).orElseThrow().info();
        assertFalse(afterFirstOverturn.slashed(), "Single overturn must not trigger rogue-owner circuit breaker");
        assertEquals(0.0, afterFirstOverturn.appealSurvivalRate(), 1e-6);
        assertTrue(afterFirstOverturn.credibilityScore() > 0.30 && afterFirstOverturn.credibilityScore() < 0.60,
                "Cold-start credibility after 0/1 must smoothly dip from 0.60 (not crater to 0.00), got "
                        + afterFirstOverturn.credibilityScore());

        // 2. Second appeal is UPHELD (1 upheld, 1 overturned, totalAdjudicated=2): credibility recovers smoothly
        PlayerIdentity target2 = PlayerIdentity.online(UUID.randomUUID().toString(), "PlayerTwo");
        EvidenceBundle bnd2 = buildSignedBundle(freshNode, target2, IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, false, "Case 2");
        HubModels.ReportSubmissionResponse sub2 = fromJson(
                postSigned(freshNode, "/api/v1/reports", toJson(new HubModels.ReportSubmissionRequest(
                        null, reporter, target2, false, "", false,
                        IncidentCategory.CONTAINER_THEFT, Severity.MODERATE, EvidenceTier.E1_TELEMETRY, "Case 2", bnd2
                ))).body(),
                HubModels.ReportSubmissionResponse.class
        );
        AppealCase apl2 = fromJson(
                postJson("/api/v1/appeals",
                        toJson(new HubModels.AppealSubmitRequest(sub2.report().reportId(), sub2.appealToken(), "Dispute 2")),
                        Map.of()).body(),
                AppealCase.class
        );
        assertEquals(200, postJson(
                "/api/v1/appeals/" + apl2.appealId() + "/resolve",
                toJson(new HubModels.AppealResolveRequest("UPHOLD", "Evidence confirmed")),
                bearer(creds.ownerToken())
        ).statusCode());

        ServerNodeInfo afterSecondUphold = server.service().database().findServerByKeyId(freshNode.keyId).orElseThrow().info();
        assertFalse(afterSecondUphold.slashed());
        assertEquals(0.5, afterSecondUphold.appealSurvivalRate(), 1e-6);
        assertTrue(afterSecondUphold.credibilityScore() > afterFirstOverturn.credibilityScore(),
                "Upheld appeal should improve cold-start credibility (" + afterSecondUphold.credibilityScore()
                        + " > " + afterFirstOverturn.credibilityScore() + ")");

        // 3. Direct formula invariants: monotonicity, Wilson transition, and immediate zeroing on tamper/circuit breaker
        cn.yunqimc.sentinel.risk.CredibilityGovernanceEngine eng = new cn.yunqimc.sentinel.risk.CredibilityGovernanceEngine();
        double c0of1 = HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 0, 1, 20.0, 1.0, false);
        double c1of1 = HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 1, 1, 20.0, 1.0, false);
        double c0of2 = HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 0, 2, 20.0, 1.0, false);
        double c0of4 = HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 0, 4, 20.0, 1.0, false);
        double c0of5 = HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 0, 5, 20.0, 1.0, false);
        assertTrue(c1of1 > c0of1 && c0of1 > c0of2 && c0of2 > c0of4 && c0of4 > c0of5 && c0of5 > 0.25,
                "Cold-start credibility must decay smoothly and monotonically across consecutive overturns");

        // At totalAdjudicated >= 10, matches strict Wilson computeServerCredibility exactly
        double c9of10 = HubGovernanceService.computeSmoothedServerCredibility(eng, 0.9, 9, 10, 30.0, 1.0, false);
        assertEquals(eng.computeServerCredibility(0.9, 9, 10, 30.0, 1.0), c9of10, 1e-9);

        // Cryptographic tamper (slashFactor=0.0) MUST immediately return 0.0 even during cold start!
        assertEquals(0.0, HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 1, 1, 30.0, 0.0, true), 1e-9);
        // Active circuit breaker (slashed=true, slashFactor<1.0) MUST bypass cold-start smoothing!
        assertEquals(eng.computeServerCredibility(1.0, 0, 1, 20.0, 0.25),
                HubGovernanceService.computeSmoothedServerCredibility(eng, 1.0, 0, 1, 20.0, 0.25, true), 1e-9);
    }

    // ---- Test Helpers ----

    private record TestServerNode(
            KeyPair keyPair,
            String keyId,
            String publicKeyBase64,
            String clusterId,
            String usedInviteToken
    ) {}

    private TestServerNode enrollServer(String serverName, String clusterId, GovernanceRole role) throws Exception {
        String inviteBody = toJson(new HubModels.ServerInviteRequest(serverName, clusterId, role));
        HttpResponse<String> inviteResp = postJson("/api/v1/servers/invite", inviteBody, bearer(creds.ownerToken()));
        assertEquals(201, inviteResp.statusCode(), inviteResp.body());
        HubModels.ServerInviteResponse invite = fromJson(inviteResp.body(), HubModels.ServerInviteResponse.class);

        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        String keyId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        String pubB64 = Ed25519KeyManager.encodePublicKeyBase64(kp.getPublic());

        String regBody = toJson(new HubModels.ServerRegisterRequest(
                invite.enrollmentToken(),
                keyId,
                serverName,
                clusterId,
                pubB64,
                "Paper",
                "1.21.11",
                "1.0.0",
                null,
                null
        ));
        RequestSigner.SignedHeaders signed = RequestSigner.signRequest(
                kp.getPrivate(), keyId, "POST", "/api/v1/servers/register", regBody.getBytes(StandardCharsets.UTF_8)
        );
        HttpResponse<String> regResp = postJson("/api/v1/servers/register", regBody, signed.toHeaderMap());
        assertEquals(201, regResp.statusCode(), regResp.body());
        HubModels.ServerRegisterResponse registered = fromJson(regResp.body(), HubModels.ServerRegisterResponse.class);
        assertEquals(keyId, registered.server().keyId());
        assertEquals(clusterId, registered.server().operatorClusterId());
        return new TestServerNode(kp, keyId, pubB64, clusterId, invite.enrollmentToken());
    }

    private EvidenceBundle buildSignedBundle(
            TestServerNode node,
            PlayerIdentity subject,
            IncidentCategory category,
            Severity severity,
            boolean targetIsPrivileged,
            String summary
    ) {
        long now = Instant.now().getEpochSecond();
        EvidenceArtifact artifact = EvidenceBundleCrypto.createArtifact(
                "art-1",
                "application/json",
                List.of("ip_address"),
                "{\"tntPrimed\":180,\"blocksDestroyed\":640,\"world\":\"world\"}"
        );
        EvidenceBundle unsigned = new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION,
                "bnd_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12),
                node.keyId,
                "0".repeat(64),
                now,
                subject,
                category,
                severity,
                EvidenceTier.E1_TELEMETRY,
                now - 60,
                now,
                targetIsPrivileged,
                summary,
                List.of(artifact),
                "",
                null
        );
        return EvidenceBundleCrypto.signBundle(node.keyPair.getPrivate(), unsigned);
    }

    private HttpResponse<String> get(String path) throws Exception {
        return getWithHeaders(path, Map.of());
    }

    private HttpResponse<String> getWithHeaders(String path, Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .GET()
                .timeout(Duration.ofSeconds(10));
        headers.forEach(builder::header);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> postJson(String path, String json, Map<String, String> headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(10));
        headers.forEach(builder::header);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> postSigned(TestServerNode node, String path, String json) throws Exception {
        RequestSigner.SignedHeaders signed = RequestSigner.signRequest(
                node.keyPair.getPrivate(),
                node.keyId,
                "POST",
                path,
                json.getBytes(StandardCharsets.UTF_8)
        );
        return postJson(path, json, signed.toHeaderMap());
    }

    private static Map<String, String> bearer(String token) {
        return Map.of("Authorization", "Bearer " + token);
    }

    private static String toJson(Object obj) {
        return SentinelGson.compact().toJson(obj);
    }

    private static <T> T fromJson(String json, Class<T> clazz) {
        return SentinelGson.compact().fromJson(json, clazz);
    }

    private static <T> List<T> fromJsonList(String json, Type listType) {
        return SentinelGson.compact().fromJson(json, listType);
    }
}
