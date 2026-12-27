import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.*;
import cn.yunqimc.sentinel.client.*;
import cn.yunqimc.sentinel.crypto.*;

import java.net.InetAddress;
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
import java.util.Map;
import java.util.Optional;

/**
 * Real cross-language integration driver: runs the unmodified Java FederationClient,
 * Ed25519KeyManager, EvidenceBundleCrypto, MerkleAuditLog, SthPinStore, and IpPseudonymizer
 * against a live Rust yunqisentinel-hub process over HTTP.
 *
 * Usage: java -cp ... JavaClientRustHubE2E <hubUrl> <ownerToken> <reviewerToken> <enrollToken> <workDir>
 */
public final class JavaClientRustHubE2E {
    private static void require(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("E2E ASSERTION FAILED: " + msg);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.err.println("Usage: JavaClientRustHubE2E <hubUrl> <ownerToken> <reviewerToken> <enrollToken> <workDir>");
            System.exit(2);
        }
        String hubUrl = args[0];
        String ownerToken = args[1];
        String reviewerToken = args[2];
        String enrollToken = args[3];
        Path workDir = Path.of(args[4]);
        Files.createDirectories(workDir);

        // Generate real Java Ed25519 server keypair
        KeyPair serverKp = Ed25519KeyManager.generateKeyPair();
        String serverKeyId = Ed25519KeyManager.deriveKeyId(serverKp.getPublic(), "srv");

        FederationClientConfig cfg = FederationClientConfig.builder()
                .hubUrl(hubUrl)
                .consentTier(ConsentTier.TIER_3_EVASION_TELEMETRY)
                .serverKeyId(serverKeyId)
                .serverName("Paper-Live-Node-01")
                .operatorClusterId("cluster-primary")
                .enrollmentToken(enrollToken)
                .egressAuditEnabled(true)
                .build();

        HttpClient adminHttp = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

        try (FederationClient client = new FederationClient(cfg, serverKp, workDir)) {
            // 1. Health check
            HubHealth health = client.checkHealth().orElseThrow(() -> new AssertionError("checkHealth empty"));
            require(health.isHealthy(), "Hub health not OK: " + health.status());
            require(health.hubKeyId() != null && health.hubKeyId().startsWith("hub_"), "Invalid hubKeyId");
            PublicKey hubPubKey = Ed25519KeyManager.decodePublicKeyBase64(health.hubPublicKeyBase64());
            System.out.println("[OK] 1. Java FederationClient.checkHealth() -> hubKeyId=" + health.hubKeyId() + ", treeSize=" + health.treeSize());

            // 2. Register server with Java Ed25519 Proof-of-Possession
            RegistrationResult reg = client.registerServer(
                    enrollToken, "Paper-Live-Node-01", "cluster-primary", "Paper", "1.21.11", "1.0.0"
            );
            require(reg.success() && reg.httpStatus() == 201, "registerServer failed: " + reg);
            require(serverKeyId.equals(reg.serverKeyId()), "serverKeyId mismatch");
            System.out.println("[OK] 2. Java FederationClient.registerServer() -> HTTP 201, keyId=" + reg.serverKeyId());

            // 3. Bootstrap STH pin and verify Rust Hub Ed25519 STH signature in Java!
            SthVerificationResult sthBoot = client.fetchAuditHeadAndVerifyConsistency(hubPubKey);
            require(sthBoot.verified() && sthBoot.status() == SthVerificationResult.Status.BOOTSTRAPPED,
                    "STH bootstrap failed: " + sthBoot);
            System.out.println("[OK] 3. Java SthPinStore verified Rust STH signature (BOOTSTRAPPED, treeSize=" + sthBoot.latestSth().treeSize() + ")");

            // 4. Dual-stack IPv4/IPv6 IPDB lookups
            IpRiskVerdict cf4 = client.lookupIp("1.1.1.1").orElseThrow();
            require(!cf4.ipv6() && cf4.categories().contains(IpCategory.TRUSTED_CDN) && cf4.riskScore() == 0, "CF v4 mismatch: " + cf4);
            IpRiskVerdict cf6 = client.lookupIp("2606:4700:4700::1111").orElseThrow();
            require(cf6.ipv6() && cf6.categories().contains(IpCategory.TRUSTED_CDN) && cf6.riskScore() == 0, "CF v6 mismatch: " + cf6);
            IpRiskVerdict cgnat = client.lookupIp("100.64.1.5").orElseThrow();
            require(cgnat.sharedNetwork() && cgnat.categories().contains(IpCategory.MOBILE_CGNAT), "CGNAT mismatch: " + cgnat);
            System.out.println("[OK] 4. Java FederationClient.lookupIp() IPv4/IPv6/CGNAT verified");

            // 5. Submit Java-signed EvidenceBundle (RFC 8785 JCS + RFC 9162 Merkle + Ed25519) -> verified by Rust Hub!
            PlayerIdentity griefer = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "JavaE2EGriefer");
            PlayerIdentity reporter = PlayerIdentity.online("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "JavaReporter");
            long now = Instant.now().getEpochSecond();
            EvidenceArtifact art = EvidenceBundleCrypto.createArtifact(
                    "forensic-trace", "application/json", List.of("ip_address"),
                    "{\"tntPrimed\":96,\"world\":\"world\",\"note\":\"中文取证测试 🔥\"}"
            );
            EvidenceBundle signedBundle = EvidenceBundleCrypto.signBundle(
                    serverKp.getPrivate(),
                    new EvidenceBundle(
                            EvidenceBundle.CURRENT_VERSION,
                            "bnd_java_e2e_01",
                            serverKeyId,
                            "0".repeat(64),
                            now,
                            griefer,
                            IncidentCategory.TNT_ABUSE,
                            Severity.SEVERE,
                            EvidenceTier.E1_TELEMETRY,
                            now - 60,
                            now,
                            false,
                            "Java plugin signed TNT evidence",
                            List.of(art),
                            "",
                            null
                    )
            );
            FederationReport reportDto = new FederationReport(
                    "rpt_java_e2e_01", serverKeyId, "cluster-primary", reporter, griefer,
                    false, IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                    "Java plugin signed TNT evidence", signedBundle.bundleId(),
                    EvidenceBundleCrypto.computeBundleSha256(signedBundle),
                    ReportStatus.OPEN, now, now, 1
            );
            SubmissionReceipt repReceipt = client.submitReport(reportDto, signedBundle);
            require(repReceipt.isAccepted(), "submitReport failed: " + repReceipt);
            require(repReceipt.appealToken() != null && repReceipt.appealToken().startsWith("YS-APL-"),
                    "Missing appealToken: " + repReceipt);
            System.out.println("[OK] 5. Java EvidenceBundle (UTF-8 + emoji + JCS + Merkle + Ed25519) accepted by Rust Hub! appealToken=" + repReceipt.appealToken());

            // 6. Submit AnomalyAlert with Java-signed bundle
            AnomalyAlert anomaly = new AnomalyAlert(
                    "alt_java_e2e_01", serverKeyId, griefer, false,
                    IncidentCategory.TNT_ABUSE, Severity.SEVERE, 24.5, 96, 31.2,
                    "world", 420, 65, -310, false, "Java anomaly", now
            );
            SubmissionReceipt anoReceipt = client.submitAnomalyAlert(anomaly, signedBundle);
            require(anoReceipt.isAccepted(), "submitAnomalyAlert failed: " + anoReceipt);
            System.out.println("[OK] 6. Java FederationClient.submitAnomalyAlert() accepted");

            // 7. Publish Java-signed PunishmentSyncEvent -> fetch -> revoke
            String punId = "pun_java_e2e_01";
            Map<String, Object> signablePun = new LinkedHashMap<>();
            signablePun.put("eventId", punId);
            signablePun.put("serverKeyId", serverKeyId);
            signablePun.put("operatorClusterId", "cluster-primary");
            signablePun.put("target", griefer);
            signablePun.put("action", EnforcementAction.TEMP_BAN.name());
            signablePun.put("reason", "Confirmed Java E2E TNT grief");
            signablePun.put("bundleSha256", EvidenceBundleCrypto.computeBundleSha256(signedBundle));
            signablePun.put("issuedAtEpochSec", now);
            signablePun.put("expiresAtEpochSec", now + 86400L);
            String punSig = Ed25519KeyManager.sign(
                    serverKp.getPrivate(), "YS-PUNISHMENT-V1", CanonicalJson.canonicalizeUtf8(signablePun)
            );
            PunishmentSyncEvent pun = new PunishmentSyncEvent(
                    punId, serverKeyId, "cluster-primary", griefer, EnforcementAction.TEMP_BAN,
                    "Confirmed Java E2E TNT grief", EvidenceBundleCrypto.computeBundleSha256(signedBundle),
                    now, now + 86400L, false, null, punSig
            );
            require(client.publishPunishment(pun), "publishPunishment failed");
            List<PunishmentSyncEvent> polled = client.fetchPunishmentsSince(0);
            require(polled.stream().anyMatch(p -> punId.equals(p.eventId())), "Published punishment missing from feed");
            require(client.revokePunishment(punId, "Java E2E cleanup"), "revokePunishment failed");
            System.out.println("[OK] 7. Java signed PunishmentSyncEvent publish/poll/revoke verified");

            // 8. Tier 3 pseudonymized evasion telemetry
            try (IpPseudonymizer pseudo = new IpPseudonymizer()) {
                EvasionTelemetryEvent ev = EvasionTelemetryEvent.fromPseudonymizer(
                        serverKeyId, griefer, InetAddress.getByName("198.51.100.77"), pseudo,
                        4134, IpCategory.MOBILE_CGNAT, true, "paper-1.21.11|vanilla"
                );
                require(client.sendEvasionTelemetry(ev), "sendEvasionTelemetry failed");
            }
            System.out.println("[OK] 8. Java Tier-3 IpPseudonymizer evasion telemetry verified");

            // 9. Player risk lookup (online has risk, offline stays empty with zero egress)
            RiskProfile riskBefore = client.lookupPlayerRisk(griefer).orElseThrow();
            require(riskBefore.dynamicRisk() > 0.0, "Expected non-zero dynamicRisk, got " + riskBefore);
            PlayerIdentity offline = PlayerIdentity.offline("srv_local", "11111111-2222-3333-4444-555555555555", "Local");
            require(client.lookupPlayerRisk(offline).isEmpty(), "OFFLINE_LOCAL must never be queried");
            System.out.println("[OK] 9. Java FederationClient.lookupPlayerRisk() -> dynamicRisk=" + riskBefore.dynamicRisk() + ", wanted=" + riskBefore.wantedLevel());

            // 10. Reviewer vote + public appeal + Owner overturn -> risk drops to L0_CLEAN
            HttpResponse<String> voteResp = adminHttp.send(
                    HttpRequest.newBuilder(URI.create(hubUrl + "/api/v1/reports/rpt_java_e2e_01/vote"))
                            .header("Authorization", "Bearer " + reviewerToken)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"decision\":\"CONFIRM\",\"recommendedSeverity\":\"SEVERE\",\"verifiedTier\":\"E2_PEER_VERIFIED\",\"rationale\":\"Java E2E verified\"}"
                            ))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            require(voteResp.statusCode() == 200, "Reviewer vote failed: " + voteResp.statusCode() + " " + voteResp.body());

            AppealCase appeal = client.submitAppeal("rpt_java_e2e_01", repReceipt.appealToken(), griefer, "Java E2E appeal")
                    .orElseThrow(() -> new AssertionError("submitAppeal empty"));
            HttpResponse<String> resolveResp = adminHttp.send(
                    HttpRequest.newBuilder(URI.create(hubUrl + "/api/v1/appeals/" + appeal.appealId() + "/resolve"))
                            .header("Authorization", "Bearer " + ownerToken)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"decision\":\"OVERTURN\",\"verdictNote\":\"Java E2E overturn\"}"
                            ))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            require(resolveResp.statusCode() == 200, "Appeal resolve failed: " + resolveResp.statusCode() + " " + resolveResp.body());

            client.invalidateRiskCache(griefer);
            RiskProfile riskAfter = client.lookupPlayerRisk(griefer).orElseThrow();
            require(riskAfter.wantedLevel() == WantedLevel.L0_CLEAN && riskAfter.dynamicRisk() == 0.0,
                    "Expected L0_CLEAN after overturn, got " + riskAfter);
            System.out.println("[OK] 10. Vote + Java submitAppeal + Owner OVERTURN -> risk dropped to L0_CLEAN");

            // 11. RFC 9162 consistency proof growth verified by Java SthPinStore!
            SthVerificationResult sthGrown = client.fetchAuditHeadAndVerifyConsistency(hubPubKey);
            require(sthGrown.verified()
                            && sthGrown.status() == SthVerificationResult.Status.CONSISTENT_GROWTH
                            && sthGrown.consistencyProofChecked(),
                    "RFC 9162 consistency growth verification failed: " + sthGrown);
            System.out.println("[OK] 11. Java SthPinStore verified Rust RFC 9162 consistency proof (CONSISTENT_GROWTH, treeSize=" + sthGrown.latestSth().treeSize() + ")");

            // 12. Verify Java EgressTransparencyLogger scrubbed secrets
            String egressRaw = Files.readString(client.egressLogger().auditFilePath(), StandardCharsets.UTF_8);
            require(!egressRaw.contains(enrollToken), "Enrollment token leaked to egress log");
            require(!egressRaw.contains(repReceipt.appealToken()), "Appeal token leaked to egress log");
            System.out.println("[OK] 12. Java EgressTransparencyLogger verified 0 secret leaks");
        }

        System.out.println("\nALL 12 REAL JAVA-PLUGIN <-> RUST-HUB E2E CHECKS PASSED!");
    }
}
