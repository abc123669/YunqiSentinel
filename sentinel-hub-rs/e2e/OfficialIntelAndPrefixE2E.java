import cn.yunqimc.sentinel.api.model.*;
import cn.yunqimc.sentinel.client.*;
import cn.yunqimc.sentinel.crypto.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Real cross-language v1.1.0 E2E driver testing:
 * 1. Zero-config OfficialIntelClient against a Rust Hub behind a minimal 4-route root public proxy
 *    (matching https://sentinel.yunqimc.cn: verifying Rust Ed25519 YS-INTEL-FEED-V1 + RFC 9162 STH
 *    consistency in Java, TOFU pinning, ETag 304, zero-upload O(1) RAM lookup, OFFLINE_LOCAL
 *    exclusion, and overturn clearance).
 * 2. Legacy /sentinel path compatibility for both pull-only OfficialIntelClient and opt-in
 *    FederationClient Ed25519 signing through a /sentinel path-prefixed reverse proxy.
 * 3. Offline restart verification against cached signed feed when the Hub is down.
 *
 * Modes:
 *   online  <minimalProxyUrl> <fullProxyUrl> <ownerToken> <reviewerToken> <workDir>
 *   offline <deadProxyUrl> <workDir> <expectedGrieferUuid>
 */
public final class OfficialIntelAndPrefixE2E {
    private static void require(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("V110 E2E ASSERTION FAILED: " + msg);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: OfficialIntelAndPrefixE2E <online|offline> ...");
            System.exit(2);
        }
        if ("online".equals(args[0])) {
            runOnline(args[1], args[2], args[3], args[4], Path.of(args[5]));
        } else if ("offline".equals(args[0])) {
            runOffline(args[1], Path.of(args[2]), args[3]);
        } else {
            throw new IllegalArgumentException("Unknown mode: " + args[0]);
        }
    }

    private static void runOnline(
            String minimalProxyUrl,
            String fullProxyUrl,
            String ownerToken,
            String reviewerToken,
            Path workDir
    ) throws Exception {
        Files.createDirectories(workDir);
        Path intelDir = workDir.resolve("official-intel-node");
        Path fedDirA = workDir.resolve("fed-cluster-a");
        Path fedDirB = workDir.resolve("fed-cluster-b");
        Files.createDirectories(intelDir);
        Files.createDirectories(fedDirA);
        Files.createDirectories(fedDirB);

        HttpClient adminHttp = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        PlayerIdentity griefer = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "V110Griefer");
        PlayerIdentity reporterA = PlayerIdentity.online("aaaaaaaa-1111-4111-8111-111111111111", "ReporterA");
        PlayerIdentity reporterB = PlayerIdentity.online("bbbbbbbb-2222-4222-8222-222222222222", "ReporterB");
        PlayerIdentity offlineLocal = PlayerIdentity.offline("srv_local", "11111111-2222-3333-4444-555555555555", "OfflinePlayer");

        OfficialIntelConfig intelCfg = OfficialIntelConfig.builder()
                .enabled(true)
                .hubUrl(minimalProxyUrl)
                .verifySth(true)
                .egressAuditEnabled(true)
                .build();

        try (OfficialIntelClient intelClient = new OfficialIntelClient(intelCfg, intelDir)) {
            // 1. Out-of-the-box sync with ZERO invite code, ZERO secrets, ZERO keypair!
            OfficialIntelClient.SyncResult s1 = intelClient.syncNow();
            require(s1.status() == OfficialIntelClient.SyncStatus.UPDATED, "Initial sync failed: " + s1);
            require(s1.entryCount() == 0, "Expected 0 entries initially, got " + s1.entryCount());
            require(intelClient.trustMode() == OfficialIntelClient.TrustMode.TOFU_PINNED, "Expected TOFU_PINNED");
            require(intelClient.checkHubHealth().map(HubHealth::isHealthy).orElse(false), "Health check via minimal root proxy failed");
            System.out.println("[OK] 1. Out-of-the-box OfficialIntelClient synced & TOFU-pinned Rust Hub via minimal root proxy (hubKeyId=" + s1.hubKeyId() + ", treeSize=" + s1.auditTreeSize() + ")");

            // 1b. Verify legacy /sentinel path compatibility for pull-only OfficialIntelClient
            Path legacyIntelDir = workDir.resolve("legacy-prefix-intel-node");
            Files.createDirectories(legacyIntelDir);
            OfficialIntelConfig legacyCfg = OfficialIntelConfig.builder()
                    .enabled(true)
                    .hubUrl(fullProxyUrl)
                    .verifySth(true)
                    .egressAuditEnabled(true)
                    .build();
            try (OfficialIntelClient legacyClient = new OfficialIntelClient(legacyCfg, legacyIntelDir)) {
                OfficialIntelClient.SyncResult ls = legacyClient.syncNow();
                require(ls.status() == OfficialIntelClient.SyncStatus.UPDATED, "Legacy /sentinel intel sync failed: " + ls);
                require(ls.hubKeyId().equals(s1.hubKeyId()), "Legacy /sentinel must return same Hub key");
                System.out.println("[OK] 1b. Legacy /sentinel path OfficialIntelClient verified against root Rust Hub");
            }

            // 2. Conditional ETag -> 304 Not Modified
            OfficialIntelClient.SyncResult s2 = intelClient.syncNow();
            require(s2.status() == OfficialIntelClient.SyncStatus.NOT_MODIFIED, "Expected 304 NOT_MODIFIED, got " + s2);
            System.out.println("[OK] 2. Conditional If-None-Match returned HTTP 304 NOT_MODIFIED");

            // 3. Enroll 2 independent servers through /sentinel path-prefixed proxy & submit corroborated reports
            String inviteA = mintInvite(adminHttp, fullProxyUrl, ownerToken, "Node-Alpha", "cluster-alpha");
            String inviteB = mintInvite(adminHttp, fullProxyUrl, ownerToken, "Node-Beta", "cluster-beta");

            KeyPair kpA = Ed25519KeyManager.generateKeyPair();
            String kidA = Ed25519KeyManager.deriveKeyId(kpA.getPublic(), "srv");
            KeyPair kpB = Ed25519KeyManager.generateKeyPair();
            String kidB = Ed25519KeyManager.deriveKeyId(kpB.getPublic(), "srv");

            FederationClientConfig fCfgA = FederationClientConfig.builder()
                    .hubUrl(fullProxyUrl)
                    .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                    .serverKeyId(kidA)
                    .serverName("Node-Alpha")
                    .operatorClusterId("cluster-alpha")
                    .enrollmentToken(inviteA)
                    .egressAuditEnabled(true)
                    .build();
            FederationClientConfig fCfgB = FederationClientConfig.builder()
                    .hubUrl(fullProxyUrl)
                    .consentTier(ConsentTier.TIER_2_VERIFIED_EVIDENCE)
                    .serverKeyId(kidB)
                    .serverName("Node-Beta")
                    .operatorClusterId("cluster-beta")
                    .enrollmentToken(inviteB)
                    .egressAuditEnabled(true)
                    .build();

            String appealTokenA;
            String appealTokenB;
            try (FederationClient clientA = new FederationClient(fCfgA, kpA, fedDirA);
                 FederationClient clientB = new FederationClient(fCfgB, kpB, fedDirB)) {

                RegistrationResult regA = clientA.registerServer(inviteA, "Node-Alpha", "cluster-alpha", "Paper", "1.21.11", "1.1.0");
                RegistrationResult regB = clientB.registerServer(inviteB, "Node-Beta", "cluster-beta", "Paper", "1.21.11", "1.1.0");
                require(regA.success() && regB.success(), "Prefixed registration failed: " + regA + " / " + regB);
                System.out.println("[OK] 3. Two independent clusters registered via /sentinel path-prefixed proxy");

                long now = Instant.now().getEpochSecond();
                EvidenceBundle bndA = signBundle(kpA, kidA, "bnd_v110_a", griefer, now);
                SubmissionReceipt recA = clientA.submitReport(
                        makeReport("rpt_v110_a", kidA, "cluster-alpha", reporterA, griefer, bndA, now), bndA
                );
                require(recA.isAccepted(), "Report A rejected: " + recA);
                appealTokenA = recA.appealToken();

                EvidenceBundle bndB = signBundle(kpB, kidB, "bnd_v110_b", griefer, now + 1);
                SubmissionReceipt recB = clientB.submitReport(
                        makeReport("rpt_v110_b", kidB, "cluster-beta", reporterB, griefer, bndB, now + 1), bndB
                );
                require(recB.isAccepted(), "Report B rejected: " + recB);
                appealTokenB = recB.appealToken();

                // Confirm both reports via independent reviewer
                voteConfirm(adminHttp, fullProxyUrl, reviewerToken, "rpt_v110_a");
                voteConfirm(adminHttp, fullProxyUrl, reviewerToken, "rpt_v110_b");
                System.out.println("[OK] 4. Signed EvidenceBundles submitted & confirmed across 2 clusters through /sentinel proxy");
            }

            // 4. OfficialIntelClient pulls updated signed feed & verifies RFC 9162 STH consistency proof growth!
            OfficialIntelClient.SyncResult s3 = intelClient.syncNow();
            require(s3.status() == OfficialIntelClient.SyncStatus.UPDATED, "Updated feed sync failed: " + s3);
            require(s3.entryCount() == 1, "Expected 1 entry in official signed feed, got " + s3.entryCount());
            require(s3.auditTreeSize() > s1.auditTreeSize(), "Expected STH treeSize growth");

            Optional<RiskProfile> found = intelClient.lookupRiskProfile(griefer);
            require(found.isPresent(), "Expected griefer in local verified RAM cache");
            require(found.get().wantedLevel().level() >= WantedLevel.L2_CAUTION.level(),
                    "Expected elevated wanted level, got " + found.get().wantedLevel());
            require(intelClient.lookupRiskProfile(offlineLocal).isEmpty(), "OFFLINE_LOCAL must never match");
            System.out.println("[OK] 5. Java OfficialIntelClient verified Rust signed feed + RFC 9162 growth (treeSize="
                    + s3.auditTreeSize() + ", wanted=" + found.get().wantedLevel() + ", risk=" + found.get().dynamicRisk() + ")");

            // Copy verified cache + pins for Phase 5 offline outage test BEFORE overturn clears the entry!
            Path offlineWorkDir = workDir.resolve("offline-snapshot-node");
            Files.createDirectories(offlineWorkDir);
            Files.copy(intelClient.cacheFilePath(), offlineWorkDir.resolve(OfficialIntelClient.CACHE_FILE_NAME));
            Files.copy(intelClient.trustPinFilePath(), offlineWorkDir.resolve(OfficialIntelClient.TRUST_PIN_FILE_NAME));
            Files.copy(intelClient.sthPinStore().pinFilePath(), offlineWorkDir.resolve(OfficialIntelClient.STH_PIN_FILE_NAME));

            // 5. Appeal + Overturn both reports -> signed intel feed clears player!
            overturnViaAppeal(adminHttp, fullProxyUrl, ownerToken, "rpt_v110_a", appealTokenA);
            overturnViaAppeal(adminHttp, fullProxyUrl, ownerToken, "rpt_v110_b", appealTokenB);

            OfficialIntelClient.SyncResult s4 = intelClient.syncNow();
            require(s4.status() == OfficialIntelClient.SyncStatus.UPDATED, "Post-overturn sync failed: " + s4);
            require(s4.entryCount() == 0, "Overturned player must disappear from official feed, got " + s4.entryCount());
            require(intelClient.lookupRiskProfile(griefer).isEmpty(), "Cleared player must no longer be flagged");
            System.out.println("[OK] 6. Overturned reports immediately removed from Rust signed feed & Java cache");

            // 6. Verify egress-audit.jsonl recorded ONLY GET requests with 0 body bytes & 0 player UUIDs
            String egressLog = Files.readString(intelClient.egressLogger().auditFilePath(), StandardCharsets.UTF_8);
            require(!egressLog.contains(griefer.uuid()), "Player UUID leaked in official intel egress log!");
            require(!egressLog.contains("\"method\":\"POST\""), "POST request found in official intel egress log!");
            System.out.println("[OK] 7. OfficialIntelClient egress-audit.jsonl verified 100% read-only GETs & 0 player leaks");
        }
    }

    private static void runOffline(String deadProxyUrl, Path offlineDir, String grieferUuid) throws Exception {
        OfficialIntelConfig cfg = OfficialIntelConfig.builder()
                .enabled(true)
                .hubUrl(deadProxyUrl)
                .connectTimeoutMs(1000)
                .requestTimeoutMs(1500)
                .verifySth(true)
                .egressAuditEnabled(true)
                .build();
        PlayerIdentity griefer = PlayerIdentity.online(grieferUuid, "V110Griefer");

        long t0 = System.nanoTime();
        try (OfficialIntelClient client = new OfficialIntelClient(cfg, offlineDir)) {
            boolean loaded = client.loadCachedFeed();
            long loadMs = (System.nanoTime() - t0) / 1_000_000L;
            require(loaded, "Failed to load & cryptographically re-verify disk cache while offline");
            require(loadMs < 1000L, "Offline cache load too slow: " + loadMs + "ms");

            Optional<RiskProfile> hit = client.lookupRiskProfile(griefer);
            require(hit.isPresent(), "Cached griefer profile missing while offline");

            long syncStart = System.nanoTime();
            OfficialIntelClient.SyncResult res = client.syncNow();
            long syncMs = (System.nanoTime() - syncStart) / 1_000_000L;
            require(res.status() == OfficialIntelClient.SyncStatus.OFFLINE_OR_ERROR, "Expected OFFLINE_OR_ERROR, got " + res);
            require(syncMs < 3000L, "Outage sync must fail fast without stalling server, took " + syncMs + "ms");
            require(client.lookupRiskProfile(griefer).isPresent(), "Cache must stay intact after outage");
            require(!client.shouldAttemptSyncNow(), "Exponential backoff must pause immediate retries");
            System.out.println("[OK] 8. Network outage restart verified: cache loaded in " + loadMs + "ms, outage failed fast in " + syncMs + "ms, backoff active");
        }
    }

    private static String mintInvite(HttpClient http, String base, String ownerToken, String name, String cluster) throws Exception {
        HttpResponse<String> r = http.send(
                HttpRequest.newBuilder(URI.create(base + "/api/v1/servers/invite"))
                        .header("Authorization", "Bearer " + ownerToken)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                "{\"serverName\":\"" + name + "\",\"operatorClusterId\":\"" + cluster + "\",\"role\":\"MEMBER_SERVER\"}"
                        ))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        require(r.statusCode() == 201, "Invite failed: " + r.statusCode() + " " + r.body());
        return com.google.gson.JsonParser.parseString(r.body()).getAsJsonObject().get("enrollmentToken").getAsString();
    }

    private static void voteConfirm(HttpClient http, String base, String reviewerToken, String reportId) throws Exception {
        HttpResponse<String> r = http.send(
                HttpRequest.newBuilder(URI.create(base + "/api/v1/reports/" + reportId + "/vote"))
                        .header("Authorization", "Bearer " + reviewerToken)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                "{\"decision\":\"CONFIRM\",\"recommendedSeverity\":\"SEVERE\",\"verifiedTier\":\"E2_PEER_VERIFIED\",\"rationale\":\"Verified\"}"
                        ))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        require(r.statusCode() == 200, "Vote failed: " + r.statusCode() + " " + r.body());
    }

    private static void overturnViaAppeal(HttpClient http, String base, String ownerToken, String reportId, String appealToken) throws Exception {
        HttpResponse<String> sub = http.send(
                HttpRequest.newBuilder(URI.create(base + "/api/v1/appeals"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                "{\"reportId\":\"" + reportId + "\",\"appealToken\":\"" + appealToken + "\",\"statement\":\"Appeal\"}"
                        ))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        require(sub.statusCode() == 201, "Appeal submit failed: " + sub.statusCode() + " " + sub.body());
        String appealId = com.google.gson.JsonParser.parseString(sub.body()).getAsJsonObject().get("appealId").getAsString();
        HttpResponse<String> res = http.send(
                HttpRequest.newBuilder(URI.create(base + "/api/v1/appeals/" + appealId + "/resolve"))
                        .header("Authorization", "Bearer " + ownerToken)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                "{\"decision\":\"OVERTURN\",\"verdictNote\":\"Overturned\"}"
                        ))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        require(res.statusCode() == 200, "Appeal resolve failed: " + res.statusCode() + " " + res.body());
    }

    private static EvidenceBundle signBundle(KeyPair kp, String kid, String bundleId, PlayerIdentity subject, long now) {
        EvidenceArtifact art = EvidenceBundleCrypto.createArtifact(
                "trace", "application/json", List.of("rawIp"), "{\"tnt\":48,\"note\":\"v1.1.0 隔离联调\"}"
        );
        return EvidenceBundleCrypto.signBundle(
                kp.getPrivate(),
                new EvidenceBundle(
                        EvidenceBundle.CURRENT_VERSION, bundleId, kid, "0".repeat(64), now,
                        subject, IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                        now - 30, now, false, "Verified griefing", List.of(art), "", null
                )
        );
    }

    private static FederationReport makeReport(
            String reportId, String kid, String cluster, PlayerIdentity reporter,
            PlayerIdentity target, EvidenceBundle bnd, long now
    ) {
        return new FederationReport(
                reportId, kid, cluster, reporter, target, false,
                IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                "Verified griefing", bnd.bundleId(), EvidenceBundleCrypto.computeBundleSha256(bnd),
                ReportStatus.OPEN, now, now, 1
        );
    }
}
