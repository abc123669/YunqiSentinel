package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.AuditLogEntry;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.GovernanceRole;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IntelFeedEntry;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.ReviewVote;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.SignedIntelFeed;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.crypto.CanonicalJson;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.crypto.IntelFeedCrypto;
import cn.yunqimc.sentinel.crypto.MerkleAuditLog;
import cn.yunqimc.sentinel.crypto.ReplayGuard;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpAddressUtil;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import cn.yunqimc.sentinel.ipdb.OpenFeedCatalog;
import cn.yunqimc.sentinel.risk.AdjudicatedIncident;
import cn.yunqimc.sentinel.risk.CircuitBreakerVerdict;
import cn.yunqimc.sentinel.risk.CredibilityGovernanceEngine;
import cn.yunqimc.sentinel.risk.RecusalDecision;
import cn.yunqimc.sentinel.risk.RiskScoringEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * Core orchestration engine for the YunqiSentinel Federation Hub.
 *
 * <p>Enforces every cryptographic, anti-abuse, recusal, circuit-breaker, privacy, and transparency
 * invariant with zero shortcuts.
 */
public final class HubGovernanceService implements AutoCloseable {
    public static final String REGISTER_POP_DOMAIN = "YS-REGISTER-V1";
    public static final String VOTE_DOMAIN = "YS-VOTE-V1";
    public static final String PUNISHMENT_DOMAIN = "YS-PUNISHMENT-V1";
    public static final String REDACTED_ARTIFACT_CONTENT_JSON =
            "{\"redacted\":\"Sign in with Reviewer/Admin Bearer token to inspect raw forensic payload\"}";
    public static final int REGISTER_REPLAY_MAX_ENTRIES = 4_096;

    private static final Logger LOG = LoggerFactory.getLogger(HubGovernanceService.class);
    private static final long EVASION_TTL_SECONDS = 30L * 24L * 3600L;
    private static final long INVITE_TTL_SECONDS = 7L * 24L * 3600L;
    private static final long BOOTSTRAP_INVITE_TTL_SECONDS = 30L * 24L * 3600L;
    private static final int COARSE_COORD_GRID = 256;
    private static final char[] APPEAL_TOKEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern OPAQUE_TOKEN_PATTERN = Pattern.compile("^[0-9a-fA-F_-]{32,128}$");
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$"
    );

    private volatile HubConfig config;
    private final HubDatabase db;
    private final Ed25519KeyManager.LoadedKeyPair hubIdentity;
    private final MerkleAuditLog auditLog;
    private final IpIntelService ipIntelService;
    private final RiskScoringEngine riskEngine;
    private final CredibilityGovernanceEngine credibilityEngine;
    private final SseEventBroker sseBroker;
    private final ReplayGuard replayGuard;
    private final ReplayGuard registerReplayGuard;
    private final ConcurrentHashMap<String, Long> registerProofSeen = new ConcurrentHashMap<>();
    private final AtomicBoolean auditChainValid = new AtomicBoolean(false);
    private final long startedAtEpochSec;
    private final Object auditLock = new Object();
    private String lastVerifiedAuditHash = MerkleAuditLog.GENESIS_PREV_HASH;
    private long lastVerifiedAuditSeq = -1L;
    private final AtomicReference<IpIntelService.RefreshReport> lastIpRefreshReport = new AtomicReference<>();
    private final HubModels.BootstrapCredentials bootstrapCredentials;

    public HubGovernanceService(HubConfig config) {
        this(config, new SseEventBroker());
    }

    public HubGovernanceService(HubConfig config, SseEventBroker sseBroker) {
        this.config = Objects.requireNonNull(config, "config");
        this.sseBroker = Objects.requireNonNull(sseBroker, "sseBroker");
        this.startedAtEpochSec = Instant.now().getEpochSecond();

        this.hubIdentity = Ed25519KeyManager.loadOrGenerate(
                config.keyFile(),
                "hub",
                config.keyPassphrase().toCharArray()
        );
        this.db = new HubDatabase(config);
        this.riskEngine = new RiskScoringEngine();
        this.credibilityEngine = new CredibilityGovernanceEngine();
        this.replayGuard = new ReplayGuard();
        this.registerReplayGuard = new ReplayGuard(
                Clock.systemUTC(),
                ReplayGuard.DEFAULT_MAX_SKEW_SEC,
                ReplayGuard.DEFAULT_NONCE_TTL_SEC,
                REGISTER_REPLAY_MAX_ENTRIES
        );

        OpenFeedCatalog.CatalogConfig catalogConfig = new OpenFeedCatalog.CatalogConfig(
                config.githubMirrorPrefix(),
                Map.of(),
                config.enableLargeAsnFeed()
        );
        this.ipIntelService = new IpIntelService(config.ipdbCacheDir(), catalogConfig);
        this.lastIpRefreshReport.set(ipIntelService.loadFromCacheAndSeed());

        // Hydrate MerkleAuditLog from durable audit_log table and verify full linear chain once on startup
        List<AuditLogEntry> persistedEntries = db.loadAllAuditEntries();
        this.auditLog = MerkleAuditLog.load(persistedEntries);
        this.auditChainValid.set(true);
        if (!persistedEntries.isEmpty()) {
            AuditLogEntry tail = persistedEntries.get(persistedEntries.size() - 1);
            this.lastVerifiedAuditSeq = tail.seq();
            this.lastVerifiedAuditHash = tail.entryHash().toLowerCase(Locale.ROOT);
        } else {
            Map<String, Object> genesisPayload = new LinkedHashMap<>();
            genesisPayload.put("hubName", config.hubName());
            genesisPayload.put("hubKeyId", hubIdentity.keyId());
            genesisPayload.put("version", HubConfig.HUB_VERSION);
            appendAuditEntry(
                    hubIdentity.keyId(),
                    "HUB_INITIALIZED",
                    CryptoUtils.sha256Hex(hubIdentity.keyId()),
                    genesisPayload
            );
        }

        this.bootstrapCredentials = bootstrapIfFirstRun();
        purgeExpiredEvasionSignals();
    }

    public HubConfig config() {
        return config;
    }

    public void updateEffectivePort(int boundPort) {
        this.config = this.config.withEffectivePort(boundPort);
    }

    public Ed25519KeyManager.LoadedKeyPair hubIdentity() {
        return hubIdentity;
    }

    public SseEventBroker sseBroker() {
        return sseBroker;
    }

    public ReplayGuard replayGuard() {
        return replayGuard;
    }

    public ReplayGuard registerReplayGuard() {
        return registerReplayGuard;
    }

    public IpIntelService ipIntelService() {
        return ipIntelService;
    }

    public Optional<HubModels.BootstrapCredentials> bootstrapCredentials() {
        return Optional.ofNullable(bootstrapCredentials);
    }

    public HubDatabase database() {
        return db;
    }

    // ---- Bootstrap & Token Management ----

    private HubModels.BootstrapCredentials bootstrapIfFirstRun() {
        if (db.countApiTokens() > 0) {
            return null;
        }
        long now = nowEpochSec();
        String ownerToken = "ys_owner_" + CryptoUtils.randomNonceBase64Url(24);
        String reviewerToken = "ys_rev_" + CryptoUtils.randomNonceBase64Url(24);
        String enrollToken = "ys_join_" + CryptoUtils.randomNonceBase64Url(24);
        String reviewerKeyId = "rev_" + CryptoUtils.sha256Hex(reviewerToken).substring(0, 12);

        db.insertApiToken(new HubModels.ApiTokenRecord(
                CryptoUtils.sha256Hex(ownerToken),
                GovernanceRole.OWNER,
                hubIdentity.keyId(),
                "hub-steward-council",
                "Hub Owner",
                now
        ));
        db.insertApiToken(new HubModels.ApiTokenRecord(
                CryptoUtils.sha256Hex(reviewerToken),
                GovernanceRole.REVIEWER,
                reviewerKeyId,
                "independent-review-council",
                "Bootstrap Reviewer",
                now
        ));
        db.insertEnrollmentToken(new HubModels.EnrollmentTokenRecord(
                CryptoUtils.sha256Hex(enrollToken),
                "Primary-Server",
                "cluster-primary",
                GovernanceRole.MEMBER_SERVER,
                false,
                now + BOOTSTRAP_INVITE_TTL_SECONDS,
                now
        ));

        HubModels.BootstrapCredentials creds = new HubModels.BootstrapCredentials(
                hubIdentity.keyId(),
                hubIdentity.publicKeyBase64(),
                ownerToken,
                reviewerToken,
                enrollToken,
                "Primary-Server",
                "cluster-primary"
        );
        writeAndPrintBootstrapCredentials(creds);
        return creds;
    }

    /**
     * Programmatic helper for issuing additional scoped API bearer tokens (e.g., for reviewers/stewards in tests or CLI).
     */
    public String issueApiToken(GovernanceRole role, String actorKeyId, String clusterId, String displayName) {
        Objects.requireNonNull(role, "role");
        String prefix = switch (role) {
            case OWNER -> "ys_owner_";
            case STEWARD -> "ys_steward_";
            case REVIEWER -> "ys_rev_";
            case MODERATOR -> "ys_mod_";
            case MEMBER_SERVER -> "ys_srv_";
            case READONLY -> "ys_ro_";
        };
        String rawToken = prefix + CryptoUtils.randomNonceBase64Url(24);
        db.insertApiToken(new HubModels.ApiTokenRecord(
                CryptoUtils.sha256Hex(rawToken),
                role,
                (actorKeyId == null || actorKeyId.isBlank()) ? ("actor_" + CryptoUtils.sha256Hex(rawToken).substring(0, 12)) : actorKeyId.trim(),
                (clusterId == null || clusterId.isBlank()) ? "independent-review-council" : clusterId.trim(),
                (displayName == null || displayName.isBlank()) ? role.name() : displayName.trim(),
                nowEpochSec()
        ));
        return rawToken;
    }

    private void writeAndPrintBootstrapCredentials(HubModels.BootstrapCredentials creds) {
        String content = """
                ======================================================================
                YunqiSentinel Federation Hub - Bootstrap Credentials (SAVE SECURELY!)
                ======================================================================
                Hub Name        : %s
                Hub Key ID      : %s
                Hub Public Key  : %s

                [Owner Bearer Token - Full Admin / Steward / WebUI Sign-In]
                %s

                [Independent Reviewer Bearer Token - Review & Appeal Adjudication]
                %s

                [Initial Server Enrollment Token - 1-Line Join Command]
                Token   : %s
                Command : /ys join %s %s
                ======================================================================
                NOTE: Only SHA-256 hashes of these tokens are stored in the Hub DB.
                """.formatted(
                config.hubName(),
                creds.hubKeyId(),
                creds.hubPublicKeyBase64(),
                creds.ownerToken(),
                creds.reviewerToken(),
                creds.initialEnrollmentToken(),
                config.publicUrl(),
                creds.initialEnrollmentToken()
        );
        try {
            Path file = config.bootstrapCredentialsFile();
            Files.writeString(file, content, StandardCharsets.UTF_8);
            HubConfig.setOwnerOnlyPermissions(file);
        } catch (IOException e) {
            LOG.warn("Could not write bootstrap credentials file: {}", e.getMessage());
        }
        System.out.println(content);
    }

    // ---- Authentication Helpers ----

    public Optional<HubModels.AuthPrincipal> authenticateBearerToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return Optional.empty();
        }
        String hash = CryptoUtils.sha256Hex(rawToken.trim());
        return db.findApiTokenByHash(hash).map(rec -> new HubModels.AuthPrincipal(
                HubModels.AuthKind.BEARER_TOKEN,
                rec.role(),
                rec.actorKeyId(),
                rec.clusterId(),
                rec.displayName(),
                null
        ));
    }

    public PublicKey lookupServerPublicKey(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return null;
        }
        return db.findServerByKeyId(keyId.trim())
                .filter(rec -> !isServerPermanentlyRevoked(rec))
                .map(rec -> Ed25519KeyManager.decodePublicKeyBase64(rec.info().publicKeyBase64()))
                .orElse(null);
    }

    public boolean isServerPermanentlyRevoked(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return false;
        }
        return db.findServerByKeyId(keyId.trim())
                .map(HubGovernanceService::isServerPermanentlyRevoked)
                .orElse(false);
    }

    public Optional<HubModels.AuthPrincipal> resolveServerPrincipal(String keyId) {
        Optional<HubModels.ServerRecord> opt = db.findServerByKeyId(keyId);
        if (opt.isEmpty()) {
            return Optional.empty();
        }
        HubModels.ServerRecord rec = opt.get();
        if (isServerPermanentlyRevoked(rec)) {
            throw HubException.forbidden("Server key revoked");
        }
        db.updateServerLastSeen(keyId, nowEpochSec());
        return Optional.of(new HubModels.AuthPrincipal(
                HubModels.AuthKind.ED25519_SERVER,
                rec.role(),
                rec.info().keyId(),
                rec.info().operatorClusterId(),
                rec.info().serverName(),
                rec.info()
        ));
    }

    private static boolean isServerPermanentlyRevoked(HubModels.ServerRecord rec) {
        return rec != null && rec.info().slashed() && rec.slashFactor() <= 0.0;
    }

    // ---- Health ----

    public HubModels.HubHealthResponse getHealth() {
        DualStackIpIndex index = ipIntelService.currentIndex();
        int loadedRanges = index.ipv4CidrCount()
                + index.ipv6CidrCount()
                + index.ipv4AsnRangeCount()
                + index.ipv6AsnRangeCount();
        long now = nowEpochSec();
        return new HubModels.HubHealthResponse(
                "OK",
                HubConfig.HUB_VERSION,
                hubIdentity.keyId(),
                config.hubName(),
                hubIdentity.publicKeyBase64(),
                auditLog.treeSize(),
                auditLog.rootHashHex(),
                db.countServers(),
                db.countOpenReports(),
                db.countPendingAppeals(),
                loadedRanges,
                Math.max(0L, now - startedAtEpochSec)
        );
    }

    // ---- Server Enrollment & Registration ----

    public List<ServerNodeInfo> listServers() {
        List<HubModels.ServerRecord> records = db.listServerRecords();
        List<ServerNodeInfo> out = new ArrayList<>(records.size());
        for (HubModels.ServerRecord r : records) {
            out.add(r.info());
        }
        return out;
    }

    public HubModels.ServerInviteResponse createServerInvite(
            HubModels.AuthPrincipal caller,
            HubModels.ServerInviteRequest req
    ) {
        requireRole(caller, GovernanceRole.STEWARD);
        if (req == null) {
            throw HubException.badRequest("Request body is required");
        }
        String serverName = (req.serverName() == null || req.serverName().isBlank())
                ? "Member-Server"
                : req.serverName().trim();
        String clusterId = (req.operatorClusterId() == null || req.operatorClusterId().isBlank())
                ? "cluster-" + UUID.randomUUID().toString().substring(0, 8)
                : req.operatorClusterId().trim();
        GovernanceRole role = req.role() == null ? GovernanceRole.MEMBER_SERVER : req.role();
        if (role == GovernanceRole.OWNER) {
            throw HubException.forbidden("Cannot mint server enrollment tokens with OWNER role");
        }
        if (role == GovernanceRole.STEWARD && caller.role() != GovernanceRole.OWNER) {
            throw HubException.forbidden("Only OWNER may enroll STEWARD nodes");
        }

        long now = nowEpochSec();
        String rawToken = "ys_join_" + CryptoUtils.randomNonceBase64Url(24);
        db.insertEnrollmentToken(new HubModels.EnrollmentTokenRecord(
                CryptoUtils.sha256Hex(rawToken),
                serverName,
                clusterId,
                role,
                false,
                now + INVITE_TTL_SECONDS,
                now
        ));

        String hubUrl = config.publicUrl();
        String oneLine = "/ys join " + hubUrl + " " + rawToken;
        return new HubModels.ServerInviteResponse(rawToken, oneLine, hubUrl);
    }

    /**
     * Registers a Minecraft server node after verifying BOTH authorization (single-use enrollment token
     * OR Steward/Owner bearer token) AND cryptographic Ed25519 Proof-of-Possession over its public key.
     */
    public HubModels.ServerRegisterResponse registerServer(
            HubModels.ServerRegisterRequest req,
            HubModels.AuthPrincipal bearerCaller,
            String method,
            String path,
            byte[] rawBody,
            Map<String, String> headers
    ) {
        if (req == null || req.publicKeyBase64() == null || req.publicKeyBase64().isBlank()) {
            throw HubException.badRequest("publicKeyBase64 is required");
        }

        PublicKey serverPubKey;
        try {
            serverPubKey = Ed25519KeyManager.decodePublicKeyBase64(req.publicKeyBase64());
        } catch (RuntimeException e) {
            throw HubException.badRequest("Invalid Ed25519 publicKeyBase64: " + e.getMessage());
        }
        String canonicalPubB64 = Ed25519KeyManager.encodePublicKeyBase64(serverPubKey);

        // Derive or validate keyId binding to the exact Ed25519 public key
        String effectiveKeyId;
        if (req.keyId() == null || req.keyId().isBlank()) {
            effectiveKeyId = Ed25519KeyManager.deriveKeyId(serverPubKey, "srv");
        } else {
            effectiveKeyId = req.keyId().trim();
            int sep = effectiveKeyId.indexOf('_');
            if (sep <= 0) {
                throw HubException.badRequest("Invalid keyId format (expected '<prefix>_<16hex>')");
            }
            String prefix = effectiveKeyId.substring(0, sep);
            if ("hub".equalsIgnoreCase(prefix)) {
                throw HubException.badRequest("Key ID prefix 'hub_' is reserved for Hub identity keys");
            }
            String expectedKeyId = Ed25519KeyManager.deriveKeyId(serverPubKey, prefix);
            if (!expectedKeyId.equals(effectiveKeyId)) {
                throw HubException.badRequest("keyId does not match publicKeyBase64 fingerprint (expected " + expectedKeyId + ")");
            }
        }

        // STEP 1: Validate authorization BEFORE running replay/signature cache checks (prevents unauth ReplayGuard poisoning!)
        long now = nowEpochSec();
        boolean usingEnrollmentToken = req.enrollmentToken() != null && !req.enrollmentToken().isBlank();
        String enrollmentTokenHash = null;
        if (usingEnrollmentToken) {
            enrollmentTokenHash = CryptoUtils.sha256Hex(req.enrollmentToken().trim());
            if (db.peekValidEnrollmentToken(enrollmentTokenHash, now).isEmpty()) {
                throw HubException.unauthorized("Invalid, expired, or already-used enrollment token");
            }
        } else if (bearerCaller != null && bearerCaller.role().isAtLeast(GovernanceRole.STEWARD)) {
            // Admin-authorized direct enrollment
        } else {
            throw HubException.unauthorized("Valid enrollmentToken or STEWARD/OWNER Bearer token is required");
        }

        // Reject permanently revoked server keys before consuming tokens or recording replay nonces
        Optional<HubModels.ServerRecord> existingOpt = db.findServerByKeyId(effectiveKeyId);
        if (existingOpt.isPresent() && isServerPermanentlyRevoked(existingOpt.get())) {
            throw HubException.forbidden("Server key revoked");
        }

        // STEP 2: Verify Proof-of-Possession using dedicated bounded registerReplayGuard (isolated from main replayGuard)
        boolean popVerified = false;
        boolean hasSignedHeaders = headers != null
                && headers.keySet().stream().anyMatch(k -> k != null && k.equalsIgnoreCase("X-YS-Signature"));
        if (hasSignedHeaders) {
            ReplayGuard.VerifyResult res = registerReplayGuard.verifyHeaders(
                    method,
                    path,
                    rawBody,
                    headers,
                    id -> effectiveKeyId.equals(id) ? serverPubKey : null
            );
            if (!res.accepted()) {
                if (res.reason() == ReplayGuard.RejectReason.REPLAY_DETECTED) {
                    throw HubException.conflict("Registration request replay detected: " + res.detail());
                }
                if (res.reason() == ReplayGuard.RejectReason.REPLAY_CACHE_FULL) {
                    throw HubException.tooManyRequests("Registration replay cache capacity reached");
                }
                throw HubException.unauthorized("Ed25519 Proof-of-Possession header verification failed: " + res.detail());
            }
            popVerified = true;
        } else if (req.proofSignature() != null && !req.proofSignature().isBlank()) {
            if (req.proofTimestampSec() == null) {
                throw HubException.unauthorized("proofTimestampSec is required with proofSignature");
            }
            long skew = Math.abs(now - req.proofTimestampSec());
            if (skew > ReplayGuard.DEFAULT_MAX_SKEW_SEC) {
                throw HubException.unauthorized(
                        "proofTimestampSec skew " + skew + "s exceeds ±" + ReplayGuard.DEFAULT_MAX_SKEW_SEC + "s"
                );
            }
            String tokenPart = req.enrollmentToken() == null ? "" : req.enrollmentToken().trim();
            String payloadKeyIdTs = effectiveKeyId + "|" + tokenPart + "|" + req.proofTimestampSec();
            String payloadPubTs = canonicalPubB64 + "|" + tokenPart + "|" + req.proofTimestampSec();
            popVerified = Ed25519KeyManager.verify(serverPubKey, REGISTER_POP_DOMAIN, payloadKeyIdTs, req.proofSignature())
                    || Ed25519KeyManager.verify(serverPubKey, REGISTER_POP_DOMAIN, payloadPubTs, req.proofSignature());
            if (!popVerified) {
                throw HubException.unauthorized("Invalid Ed25519 Proof-of-Possession signature");
            }
            recordRegisterProofReplayOrThrow(effectiveKeyId, req.proofTimestampSec(), req.proofSignature().trim(), now);
        }
        if (!popVerified) {
            throw HubException.unauthorized("Ed25519 Proof-of-Possession signature (X-YS-* headers or proofSignature) is required");
        }

        // STEP 3: Atomically consume single-use enrollment token ONLY after authorization & PoP succeed
        HubModels.EnrollmentTokenRecord consumedInvite = null;
        if (usingEnrollmentToken) {
            consumedInvite = db.consumeEnrollmentToken(enrollmentTokenHash, now)
                    .orElseThrow(() -> HubException.unauthorized("Invalid, expired, or already-used enrollment token"));
        }

        String submittedName = req.serverName() == null ? "" : req.serverName().trim();
        boolean adoptInviteName = submittedName.isEmpty() || "MyMinecraftServer".equalsIgnoreCase(submittedName);
        String inviteName = consumedInvite != null ? consumedInvite.serverName() : null;
        String serverName = adoptInviteName
                ? firstNonBlank(inviteName, submittedName, effectiveKeyId)
                : submittedName;
        String clusterId = consumedInvite != null
                ? firstNonBlank(consumedInvite.operatorClusterId(), req.operatorClusterId(), effectiveKeyId)
                : firstNonBlank(req.operatorClusterId(), effectiveKeyId, effectiveKeyId);
        GovernanceRole role = consumedInvite != null ? consumedInvite.role() : GovernanceRole.MEMBER_SERVER;
        boolean isSteward = role.isAtLeast(GovernanceRole.STEWARD);

        String platform = firstNonBlank(req.platform(), "Paper", "Paper");
        String platformVersion = firstNonBlank(req.platformVersion(), "1.21.x", "1.21.x");
        String pluginVersion = firstNonBlank(req.pluginVersion(), HubConfig.HUB_VERSION, HubConfig.HUB_VERSION);

        // Preserve existing governance stats & slashing status if re-registering an existing keyId
        HubModels.ServerRecord record;
        if (existingOpt.isPresent()) {
            HubModels.ServerRecord prev = existingOpt.get();
            ServerNodeInfo updatedInfo = new ServerNodeInfo(
                    effectiveKeyId,
                    serverName,
                    prev.info().operatorClusterId(),
                    canonicalPubB64,
                    platform,
                    platformVersion,
                    pluginVersion,
                    prev.info().credibilityScore(),
                    prev.info().appealSurvivalRate(),
                    prev.info().slashed(),
                    prev.info().steward() || isSteward,
                    prev.info().registeredAtEpochSec(),
                    now
            );
            record = new HubModels.ServerRecord(
                    updatedInfo,
                    prev.upheldAppeals(),
                    prev.overturnedAppeals(),
                    prev.totalAdjudicated(),
                    prev.rejectedReports(),
                    prev.totalReports(),
                    prev.slashFactor(),
                    prev.role()
            );
        } else {
            double initialCred = isSteward ? 0.85 : 0.60;
            ServerNodeInfo newInfo = new ServerNodeInfo(
                    effectiveKeyId,
                    serverName,
                    clusterId,
                    canonicalPubB64,
                    platform,
                    platformVersion,
                    pluginVersion,
                    initialCred,
                    1.0,
                    false,
                    isSteward,
                    now,
                    now
            );
            record = new HubModels.ServerRecord(newInfo, 0, 0, 0, 0, 0, 1.0, role);
        }

        db.upsertServer(record);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("keyId", effectiveKeyId);
        auditPayload.put("operatorClusterId", record.info().operatorClusterId());
        auditPayload.put("platform", platform);
        auditPayload.put("steward", record.info().steward());
        appendAuditEntry(
                effectiveKeyId,
                "SERVER_REGISTERED",
                CryptoUtils.sha256Hex(effectiveKeyId),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("keyId", effectiveKeyId);
        ssePayload.put("serverName", record.info().serverName());
        ssePayload.put("operatorClusterId", record.info().operatorClusterId());
        ssePayload.put("platform", platform);
        ssePayload.put("steward", record.info().steward());
        sseBroker.broadcast(SseEventBroker.EVT_SERVER_REGISTERED, ssePayload);

        return new HubModels.ServerRegisterResponse(
                record.info(),
                hubIdentity.keyId(),
                config.hubName(),
                hubIdentity.publicKeyBase64(),
                issueSignedTreeHead()
        );
    }

    // ---- Reports & Signed Evidence Bundles ----

    public List<FederationReport> listReports(ReportStatus statusFilter, String targetFilter, int limit) {
        return db.listReports(statusFilter, targetFilter, limit);
    }

    public HubModels.ReportSubmissionResponse submitReport(
            HubModels.AuthPrincipal caller,
            HubModels.ReportSubmissionRequest req
    ) {
        requireRole(caller, GovernanceRole.MEMBER_SERVER);
        if (req == null) {
            throw HubException.badRequest("Report payload is required");
        }

        EvidenceBundle bundle = req.bundle();
        PlayerIdentity target = req.target() != null ? req.target() : (bundle != null ? bundle.subject() : null);
        if (target == null) {
            throw HubException.badRequest("target identity is required");
        }
        PlayerIdentity reporter = req.reporter() != null
                ? req.reporter()
                : new PlayerIdentity(IdentityNamespace.OFFLINE_LOCAL, caller.actorKeyId(), caller.displayName(), caller.actorKeyId());
        IncidentCategory category = req.category() != null
                ? req.category()
                : (bundle != null && bundle.category() != null ? bundle.category() : IncidentCategory.OTHER);
        Severity severity = req.severity() != null
                ? req.severity()
                : (bundle != null && bundle.proposedSeverity() != null ? bundle.proposedSeverity() : Severity.MODERATE);
        EvidenceTier requestedTier = req.evidenceTier() != null
                ? req.evidenceTier()
                : (bundle != null && bundle.evidenceTier() != null ? bundle.evidenceTier() : EvidenceTier.E0_ASSERTION);
        boolean targetIsPrivileged = req.targetIsPrivileged() != null
                ? req.targetIsPrivileged()
                : (bundle != null && bundle.targetIsPrivileged());
        String reason = firstNonBlank(req.reason(), bundle != null ? bundle.summary() : null, "Incident report submitted");

        String reportId = (req.reportId() == null || req.reportId().isBlank())
                ? "rpt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
                : req.reportId().trim();
        if (db.findReportById(reportId).isPresent()) {
            throw HubException.conflict("Duplicate reportId: " + reportId);
        }

        // Strict origin binding: signed EvidenceBundles may ONLY be submitted by the cryptographically
        // authenticated Ed25519 server that owns bundle.serverKeyId() (prevents cross-node frame-up!).
        final String serverKeyId;
        if (bundle != null) {
            String bundleServerKeyId = bundle.serverKeyId() == null ? "" : bundle.serverKeyId().trim();
            if (bundleServerKeyId.isEmpty()) {
                throw HubException.badRequest("EvidenceBundle serverKeyId is required");
            }
            if (caller.kind() != HubModels.AuthKind.ED25519_SERVER
                    || !caller.actorKeyId().equals(bundleServerKeyId)) {
                throw HubException.forbidden(
                        "Authenticated Ed25519 server keyId must match EvidenceBundle serverKeyId"
                );
            }
            serverKeyId = bundleServerKeyId;
        } else {
            serverKeyId = caller.actorKeyId();
        }

        Optional<HubModels.ServerRecord> serverRecOpt = db.findServerByKeyId(serverKeyId);
        String operatorClusterId = serverRecOpt.map(s -> s.info().operatorClusterId()).orElse(caller.clusterId());
        double serverCredibility = serverRecOpt.map(s -> s.info().credibilityScore()).orElse(0.60);

        // Enforce cryptographic EvidenceBundle verification & strictly cap server-assigned evidence tiers
        EvidenceBundleCrypto.VerificationResult verification;
        String bundleId = "";
        String bundleSha256 = "";
        EvidenceTier tier;

        if (bundle != null) {
            HubModels.ServerRecord signingServer = serverRecOpt
                    .orElseThrow(() -> HubException.badRequest("Bundle serverKeyId is not a registered server: " + serverKeyId));
            PublicKey serverPubKey = Ed25519KeyManager.decodePublicKeyBase64(signingServer.info().publicKeyBase64());
            verification = EvidenceBundleCrypto.verifyBundle(bundle, serverPubKey);

            if (!verification.valid()) {
                // Trigger Rogue-Server Tamper Circuit Breaker ONLY on the authenticated caller itself!
                CircuitBreakerVerdict breaker = triggerTamperCircuitBreaker(caller, signingServer, verification.reason());
                Map<String, Object> extra = new LinkedHashMap<>();
                extra.put("verification", verification);
                extra.put("circuitBreakerTriggered", breaker.triggered());
                extra.put("circuitBreaker", breaker);
                throw HubException.badRequest("Tampered or invalid EvidenceBundle rejected: " + verification.reason(), extra);
            }

            // Ensure signed bundle subject matches reported target
            if (bundle.subject() != null && !bundle.subject().canonicalKey().equals(target.canonicalKey())) {
                throw HubException.badRequest("EvidenceBundle subject does not match report target");
            }

            bundleId = (bundle.bundleId() == null || bundle.bundleId().isBlank())
                    ? "bnd_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
                    : bundle.bundleId().trim();
            bundleSha256 = verification.bundleSha256();
            db.insertEvidenceBundle(bundleId, bundleSha256, serverKeyId, bundle, true, nowEpochSec());

            // Cap server-submitted reports with a verified bundle to at most E1_TELEMETRY;
            // ONLY independent peer review (voteOnReport) may promote to E2/E3!
            tier = (requestedTier == EvidenceTier.E0_ASSERTION || !hasTargetEvidence(bundle, target))
                    ? EvidenceTier.E0_ASSERTION
                    : EvidenceTier.E1_TELEMETRY;
        } else {
            // Without a verified bundle, ALWAYS cap to E0_ASSERTION!
            tier = EvidenceTier.E0_ASSERTION;
            verification = EvidenceBundleCrypto.VerificationResult.invalid("No EvidenceBundle attached (E0 assertion)", "");
        }

        // Conflict-of-interest & privileged-target automatic Steward escalation
        RecusalDecision recusal = credibilityEngine.checkConflictOfInterest(
                operatorClusterId,
                req.targetAffiliationClusterId(),
                targetIsPrivileged
        );
        boolean rivalConflict = Boolean.TRUE.equals(req.rivalCluster());
        boolean escalateToSteward = recusal.escalateToStewards() || rivalConflict;
        boolean requiresSteward = escalateToSteward || targetIsPrivileged;
        ReportStatus initialStatus = escalateToSteward ? ReportStatus.ESCALATED_STEWARD : ReportStatus.OPEN;

        long now = nowEpochSec();
        String appealToken = generateAppealToken();

        FederationReport report = new FederationReport(
                reportId,
                serverKeyId,
                operatorClusterId,
                reporter,
                target,
                targetIsPrivileged,
                category,
                severity,
                tier,
                reason,
                bundleId,
                bundleSha256,
                initialStatus,
                now,
                now,
                1
        );
        db.insertReport(new HubModels.ReportRecord(report, appealToken, serverCredibility, requiresSteward, null));

        // Recompute corroborating clusters across active reports for this player
        int clusters = Math.max(1, db.countDistinctActiveClustersForTarget(target.canonicalKey()));
        if (clusters > 1) {
            db.updateCorroboratingClustersForTarget(target.canonicalKey(), clusters, now);
            report = new FederationReport(
                    report.reportId(), report.serverKeyId(), report.operatorClusterId(),
                    report.reporter(), report.target(), report.targetIsPrivileged(),
                    report.category(), report.severity(), report.evidenceTier(),
                    report.reason(), report.bundleId(), report.bundleSha256(),
                    report.status(), report.createdAtEpochSec(), now, clusters
            );
        }

        // Increment submitting server totalReports counter
        serverRecOpt.ifPresent(s -> db.upsertServer(new HubModels.ServerRecord(
                new ServerNodeInfo(
                        s.info().keyId(), s.info().serverName(), s.info().operatorClusterId(),
                        s.info().publicKeyBase64(), s.info().platform(), s.info().platformVersion(),
                        s.info().pluginVersion(), s.info().credibilityScore(), s.info().appealSurvivalRate(),
                        s.info().slashed(), s.info().steward(), s.info().registeredAtEpochSec(), now
                ),
                s.upheldAppeals(), s.overturnedAppeals(), s.totalAdjudicated(),
                s.rejectedReports(), s.totalReports() + 1, s.slashFactor(), s.role()
        )));

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("reportId", reportId);
        auditPayload.put("serverKeyId", serverKeyId);
        auditPayload.put("operatorClusterId", operatorClusterId);
        auditPayload.put("category", category.name());
        auditPayload.put("severity", severity.name());
        auditPayload.put("evidenceTier", tier.name());
        auditPayload.put("bundleSha256", bundleSha256);
        auditPayload.put("status", initialStatus.name());
        auditPayload.put("targetIsPrivileged", targetIsPrivileged);
        appendAuditEntry(
                serverKeyId,
                "EVIDENCE_SUBMIT",
                CryptoUtils.sha256Hex(target.canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("reportId", reportId);
        ssePayload.put("serverKeyId", serverKeyId);
        ssePayload.put("operatorClusterId", operatorClusterId);
        ssePayload.put("targetName", target.username().isEmpty() ? target.uuid() : target.username());
        ssePayload.put("category", category.name());
        ssePayload.put("severity", severity.name());
        ssePayload.put("evidenceTier", tier.name());
        ssePayload.put("status", initialStatus.name());
        ssePayload.put("reason", reason);
        sseBroker.broadcast(SseEventBroker.EVT_REPORT_CREATED, ssePayload);

        return new HubModels.ReportSubmissionResponse(report, appealToken, verification, escalateToSteward);
    }

    public HubModels.ReportDetailResponse getReportDetail(String reportId) {
        return getReportDetail(reportId, true);
    }

    public HubModels.ReportDetailResponse getReportDetail(String reportId, boolean authenticated) {
        HubModels.ReportRecord rec = db.findReportById(reportId)
                .orElseThrow(() -> HubException.notFound("Report not found: " + reportId));
        FederationReport report = rec.report();
        EvidenceBundle bundle = db.findEvidenceBundleById(report.bundleId()).orElse(null);
        List<ReviewVote> votes = db.listVotesForReport(reportId);

        EvidenceBundleCrypto.VerificationResult verification;
        if (bundle == null) {
            verification = EvidenceBundleCrypto.VerificationResult.invalid(
                    "No signed evidence bundle attached",
                    report.bundleSha256()
            );
        } else {
            // Look up raw stored public key for historical evidence signature verification
            PublicKey pub = db.findServerByKeyId(bundle.serverKeyId())
                    .map(s -> Ed25519KeyManager.decodePublicKeyBase64(s.info().publicKeyBase64()))
                    .orElse(null);
            verification = EvidenceBundleCrypto.verifyBundle(bundle, pub);
        }

        EvidenceBundle responseBundle = (!authenticated && bundle != null) ? redactBundleArtifacts(bundle) : bundle;
        return new HubModels.ReportDetailResponse(report, responseBundle, votes, verification);
    }

    private static EvidenceBundle redactBundleArtifacts(EvidenceBundle bundle) {
        List<EvidenceArtifact> original = bundle.artifacts();
        List<EvidenceArtifact> redacted = new ArrayList<>(original == null ? 0 : original.size());
        if (original != null) {
            for (EvidenceArtifact art : original) {
                redacted.add(new EvidenceArtifact(
                        art.id(),
                        art.mediaType(),
                        art.sha256Hex(),
                        art.sizeBytes(),
                        art.redactedFields(),
                        REDACTED_ARTIFACT_CONTENT_JSON
                ));
            }
        }
        return new EvidenceBundle(
                bundle.bundleVersion(),
                bundle.bundleId(),
                bundle.serverKeyId(),
                bundle.prevServerBundleSha256(),
                bundle.createdAtEpochSec(),
                bundle.subject(),
                bundle.category(),
                bundle.proposedSeverity(),
                bundle.evidenceTier(),
                bundle.windowStartEpochSec(),
                bundle.windowEndEpochSec(),
                bundle.targetIsPrivileged(),
                bundle.summary(),
                List.copyOf(redacted),
                bundle.artifactMerkleRoot(),
                bundle.serverSignature()
        );
    }

    public HubModels.VoteSubmissionResponse voteOnReport(
            HubModels.AuthPrincipal caller,
            String reportId,
            HubModels.VoteSubmissionRequest req
    ) {
        requireRole(caller, GovernanceRole.REVIEWER);
        if (req == null || req.decision() == null || req.decision().isBlank()) {
            throw HubException.badRequest("decision (CONFIRM | REJECT | ESCALATE) is required");
        }
        String decision = req.decision().trim().toUpperCase(Locale.ROOT);
        if (!decision.equals("CONFIRM") && !decision.equals("REJECT") && !decision.equals("ESCALATE")) {
            throw HubException.badRequest("Invalid decision: must be CONFIRM, REJECT, or ESCALATE");
        }

        HubModels.ReportRecord record = db.findReportById(reportId)
                .orElseThrow(() -> HubException.notFound("Report not found: " + reportId));
        FederationReport report = record.report();

        // HARD RECUSAL: Reviewer from the same operator cluster or same server key CANNOT vote!
        if (caller.clusterId().equalsIgnoreCase(report.operatorClusterId())
                || caller.actorKeyId().equalsIgnoreCase(report.serverKeyId())) {
            throw HubException.forbidden(
                    "Conflict of Interest: reviewer from cluster '" + caller.clusterId()
                            + "' is strictly recused from voting on reports submitted by their own cluster."
            );
        }

        // Privileged / Steward-escalated reports require independent STEWARD or OWNER authority
        if ((report.status() == ReportStatus.ESCALATED_STEWARD || record.requiresSteward() || report.targetIsPrivileged())
                && !caller.role().isAtLeast(GovernanceRole.STEWARD)) {
            throw HubException.forbidden(
                    "Escalated or privileged-target reports require independent STEWARD or OWNER governance authority."
            );
        }

        if (report.status() == ReportStatus.APPEALED) {
            throw HubException.conflict("Resolve the pending appeal before voting");
        }
        if (report.status() == ReportStatus.OVERTURNED) {
            throw HubException.conflict("Cannot vote on an already overturned report");
        }
        if (db.hasReviewerVoted(reportId, caller.actorKeyId())) {
            throw HubException.conflict("Reviewer " + caller.actorKeyId() + " has already voted on report " + reportId);
        }

        Severity recSeverity = req.recommendedSeverity() != null ? req.recommendedSeverity() : report.severity();
        EvidenceTier verifiedTier = req.verifiedTier() != null
                ? req.verifiedTier()
                : (report.bundleId().isBlank() ? report.evidenceTier() : EvidenceTier.E2_PEER_VERIFIED);
        String rationale = req.rationale() == null ? "" : req.rationale().trim();
        long now = nowEpochSec();
        String voteId = "vot_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);

        Map<String, Object> signableVote = new LinkedHashMap<>();
        signableVote.put("voteId", voteId);
        signableVote.put("reportId", reportId);
        signableVote.put("reviewerKeyId", caller.actorKeyId());
        signableVote.put("reviewerClusterId", caller.clusterId());
        signableVote.put("decision", decision);
        signableVote.put("recommendedSeverity", recSeverity.name());
        signableVote.put("verifiedTier", verifiedTier.name());
        signableVote.put("rationale", rationale);
        signableVote.put("votedAtEpochSec", now);
        String voteSig = Ed25519KeyManager.sign(
                hubIdentity.privateKey(),
                VOTE_DOMAIN,
                CanonicalJson.canonicalizeUtf8(signableVote)
        );

        ReviewVote vote = new ReviewVote(
                voteId,
                reportId,
                caller.actorKeyId(),
                caller.clusterId(),
                decision,
                recSeverity,
                verifiedTier,
                rationale,
                now,
                voteSig
        );
        db.insertReviewVote(vote);

        // Recompute report status & evidence tier based on independent quorum votes
        List<ReviewVote> allVotes = db.listVotesForReport(reportId);
        Set<String> confirmReviewers = new HashSet<>();
        Set<String> rejectReviewers = new HashSet<>();
        for (ReviewVote v : allVotes) {
            if ("CONFIRM".equalsIgnoreCase(v.decision())) {
                confirmReviewers.add(v.reviewerKeyId());
            } else if ("REJECT".equalsIgnoreCase(v.decision())) {
                rejectReviewers.add(v.reviewerKeyId());
            }
        }

        ReportStatus newStatus = report.status();
        Severity newSeverity = report.severity();
        EvidenceTier newTier = report.evidenceTier();
        boolean nextRequiresSteward = record.requiresSteward();

        if ("ESCALATE".equals(decision)) {
            newStatus = ReportStatus.ESCALATED_STEWARD;
            nextRequiresSteward = true;
        } else if ("CONFIRM".equals(decision)) {
            int required = config.reviewQuorum();
            if (confirmReviewers.size() >= required || caller.role().isAtLeast(GovernanceRole.STEWARD)) {
                newStatus = ReportStatus.CONFIRMED;
                newSeverity = recSeverity;
                if (hasStoredEvidence(report)) {
                    newTier = verifiedTier == EvidenceTier.E3_CORROBORATED && hasIndependentConfirmation(report)
                            ? EvidenceTier.E3_CORROBORATED : EvidenceTier.E2_PEER_VERIFIED;
                } else {
                    newTier = EvidenceTier.E0_ASSERTION;
                }
            } else {
                newStatus = ReportStatus.UNDER_REVIEW;
            }
        } else if ("REJECT".equals(decision)) {
            int required = config.reviewQuorum();
            if (rejectReviewers.size() >= required || caller.role().isAtLeast(GovernanceRole.STEWARD)) {
                newStatus = ReportStatus.REJECTED;
                recordRejectedReportOnServer(report.serverKeyId());
            } else {
                newStatus = ReportStatus.UNDER_REVIEW;
            }
        }

        db.updateReportStateWithGovernance(
                reportId, newStatus, newSeverity, newTier, nextRequiresSteward, record.priorStatus(), now
        );
        int activeClusters = db.countDistinctActiveClustersForTarget(report.target().canonicalKey());
        if (activeClusters > 0) {
            db.updateCorroboratingClustersForTarget(report.target().canonicalKey(), activeClusters, now);
        }

        FederationReport updatedReport = db.findReportById(reportId)
                .map(HubModels.ReportRecord::report)
                .orElse(report);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("voteId", voteId);
        auditPayload.put("reportId", reportId);
        auditPayload.put("reviewerKeyId", caller.actorKeyId());
        auditPayload.put("reviewerClusterId", caller.clusterId());
        auditPayload.put("decision", decision);
        auditPayload.put("newStatus", newStatus.name());
        auditPayload.put("newTier", newTier.name());
        appendAuditEntry(
                caller.actorKeyId(),
                "REVIEW_VOTE",
                CryptoUtils.sha256Hex(report.target().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("voteId", voteId);
        ssePayload.put("reportId", reportId);
        ssePayload.put("decision", decision);
        ssePayload.put("status", newStatus.name());
        ssePayload.put("evidenceTier", newTier.name());
        ssePayload.put("reviewerKeyId", caller.actorKeyId());
        sseBroker.broadcast(SseEventBroker.EVT_REVIEW_VOTED, ssePayload);

        return new HubModels.VoteSubmissionResponse(vote, updatedReport);
    }

    // A signature authenticates the sender, not the claim. Spatial fallback may contain only bystanders.
    private static final Set<String> TELEMETRY_COUNTERS = Set.of("tnt", "tntPrimed", "tntPlacedOrPrimed",
            "npcOrEntitySpawns", "dangerousCommandsExecuted", "blocksDestroyed", "containersEmptied");

    private static boolean hasTargetEvidence(EvidenceBundle bundle, PlayerIdentity target) {
        if (target.uuid().isBlank() || bundle.subject() == null
                || !target.canonicalKey().equals(bundle.subject().canonicalKey())
                || bundle.evidenceTier() == null || bundle.evidenceTier() == EvidenceTier.E0_ASSERTION
                || bundle.artifacts() == null) {
            return false;
        }
        for (EvidenceArtifact artifact : bundle.artifacts()) {
            if (artifact == null || artifact.id() == null || artifact.contentJson() == null
                    || artifact.id().trim().equalsIgnoreCase("report-metadata")) {
                continue;
            }
            com.google.gson.JsonElement data;
            try {
                data = com.google.gson.JsonParser.parseString(artifact.contentJson());
            } catch (com.google.gson.JsonParseException invalid) {
                continue;
            }
            if (data.isJsonArray()) {
                for (var row : data.getAsJsonArray()) {
                    if (row.isJsonObject() && matchesActor(row.getAsJsonObject(), target)) return true;
                }
            } else if (data.isJsonObject()) {
                var obj = data.getAsJsonObject();
                if (obj.has("actorId") || obj.has("causeId")) {
                    if (matchesActor(obj, target)) return true;
                    continue;
                }
                // Aggregate telemetry is scoped by the signed subject, never by the request username.
                for (String field : TELEMETRY_COUNTERS) {
                    var value = obj.get(field);
                    if (value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber()
                            && Double.isFinite(value.getAsDouble()) && value.getAsDouble() > 0) return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesActor(com.google.gson.JsonObject row, PlayerIdentity target) {
        var action = row.get("action");
        if (action == null || !action.isJsonPrimitive() || !action.getAsJsonPrimitive().isString()
                || action.getAsString().isBlank() || "PLAYER_JOIN".equalsIgnoreCase(action.getAsString().trim())
                || "PLAYER_QUIT".equalsIgnoreCase(action.getAsString().trim())) return false;
        for (String key : List.of("actorId", "causeId")) {
            var id = row.get(key);
            if (id != null && id.isJsonPrimitive() && id.getAsJsonPrimitive().isString()
                    && (target.canonicalKey().equals(id.getAsString())
                    || target.uuid().equalsIgnoreCase(id.getAsString()))) return true;
        }
        return false;
    }

    // Recheck historical bundles: older versions promoted any signed metadata to E1+.
    private boolean hasStoredEvidence(FederationReport report) {
        return report.evidenceTier() != EvidenceTier.E0_ASSERTION && !report.bundleId().isBlank()
                && db.findEvidenceBundleById(report.bundleId())
                .filter(b -> report.serverKeyId().equals(b.serverKeyId()) && hasTargetEvidence(b, report.target()))
                .isPresent();
    }

    private boolean hasIndependentConfirmation(FederationReport report) {
        String key = report.target().canonicalKey();
        return db.findReportsForPlayer(key).stream().map(HubModels.ReportRecord::report)
                .anyMatch(other -> other.status() == ReportStatus.CONFIRMED
                        && key.equals(other.target().canonicalKey())
                        && !report.operatorClusterId().equalsIgnoreCase(other.operatorClusterId())
                        && hasStoredEvidence(other));
    }

    // ---- Dynamic Player Risk Evaluation ----

    public HubModels.PlayerRiskLookupResponse evaluatePlayerRisk(String query) {
        return evaluatePlayerRisk(query, null);
    }

    public HubModels.PlayerRiskLookupResponse evaluatePlayerRisk(String query, IdentityNamespace namespaceFilter) {
        return evaluatePlayerRisk(query, namespaceFilter, false);
    }

    private HubModels.PlayerRiskLookupResponse evaluatePlayerRisk(
            String query, IdentityNamespace namespaceFilter, boolean feedOnly) {
        if (query == null || query.isBlank()) {
            throw HubException.badRequest("Player query (UUID or username) is required");
        }
        String trimmed = query.trim();
        IdentityNamespace effectiveNamespace = namespaceFilter;
        if (effectiveNamespace == null) {
            String lower = trimmed.toLowerCase(Locale.ROOT);
            if (lower.startsWith("mojang:")) {
                effectiveNamespace = IdentityNamespace.MOJANG_ONLINE;
            } else if (lower.startsWith("xuid:")) {
                effectiveNamespace = IdentityNamespace.BEDROCK_XUID;
            } else if (lower.startsWith("offline:")) {
                effectiveNamespace = IdentityNamespace.OFFLINE_LOCAL;
            }
        }

        // The database also matches usernames. A username must never shadow a UUID or canonical key.
        String lowerQuery = trimmed.toLowerCase(Locale.ROOT);
        boolean canonical = lowerQuery.startsWith("mojang:") || lowerQuery.startsWith("xuid:")
                || lowerQuery.startsWith("offline:");
        String lookup = canonical ? trimmed.substring(trimmed.lastIndexOf(':') + 1) : trimmed;
        java.util.function.Predicate<PlayerIdentity> matches = id -> canonical
                ? id.canonicalKey().equalsIgnoreCase(trimmed)
                : !UUID_PATTERN.matcher(trimmed).matches()
                || id.uuid().replace("-", "").equalsIgnoreCase(trimmed.replace("-", ""));
        List<HubModels.ReportRecord> rawReports = db.findReportsForPlayer(trimmed).stream()
                .filter(rr -> matches.test(rr.report().target())).toList();
        List<PunishmentSyncEvent> rawPunishments = db.findPunishmentsForPlayer(lookup).stream()
                .filter(event -> matches.test(event.target())).toList();

        List<HubModels.ReportRecord> reportRecords;
        List<PunishmentSyncEvent> punishments;
        if (effectiveNamespace != null) {
            final IdentityNamespace ns = effectiveNamespace;
            reportRecords = rawReports.stream()
                    .filter(rr -> rr.report().target().namespace() == ns)
                    .toList();
            punishments = rawPunishments.stream()
                    .filter(p -> p.target().namespace() == ns)
                    .toList();
        } else {
            // Never let OFFLINE_LOCAL reports/punishments override or pollute MOJANG_ONLINE / BEDROCK_XUID identities
            boolean hasFederatable = rawReports.stream().anyMatch(rr -> rr.report().target().isFederatable())
                    || rawPunishments.stream().anyMatch(p -> p.target().isFederatable());
            if (hasFederatable) {
                reportRecords = rawReports.stream()
                        .filter(rr -> rr.report().target().isFederatable())
                        .toList();
                punishments = rawPunishments.stream()
                        .filter(p -> p.target().isFederatable())
                        .toList();
            } else {
                reportRecords = rawReports;
                punishments = rawPunishments;
            }
        }

        PlayerIdentity identity = resolveIdentity(trimmed, effectiveNamespace, reportRecords, punishments);
        String identityKey = identity.canonicalKey();
        if (reportRecords.stream().anyMatch(rr -> !identityKey.equals(rr.report().target().canonicalKey()))
                || punishments.stream().anyMatch(p -> !identityKey.equals(p.target().canonicalKey()))) {
            throw HubException.badRequest("Ambiguous player identity; specify UUID or canonical key");
        }
        Map<String, HubModels.ServerRecord> serverMap = new HashMap<>();
        for (HubModels.ServerRecord sr : db.listServerRecords()) {
            serverMap.put(sr.info().keyId(), sr);
        }
        Map<String, GovernanceRole> apiTokenRoles = db.findAllApiTokenRoles();

        List<FederationReport> reports = new ArrayList<>(reportRecords.size());
        List<AdjudicatedIncident> incidents = new ArrayList<>();
        Set<String> confirmedClusters = new HashSet<>();
        List<HubModels.ReportRecord> eligible = new ArrayList<>();
        for (HubModels.ReportRecord rr : reportRecords) {
            FederationReport r = rr.report();
            boolean confirmed = r.status() == ReportStatus.CONFIRMED && hasStoredEvidence(r);
            if (confirmed || !feedOnly) reports.add(r);
            if (confirmed) {
                eligible.add(rr);
                confirmedClusters.add(r.operatorClusterId().trim().toLowerCase(Locale.ROOT));
            }
        }
        for (HubModels.ReportRecord rr : eligible) {
            FederationReport r = rr.report();

            List<ReviewVote> votes = db.listVotesForReport(r.reportId());
            int independentConfirms = 0;
            int stewardConfirms = 0;
            for (ReviewVote v : votes) {
                if ("CONFIRM".equalsIgnoreCase(v.decision())
                        && !v.reviewerClusterId().equalsIgnoreCase(r.operatorClusterId())) {
                    independentConfirms++;
                    if (hasStewardAuthority(v.reviewerKeyId(), serverMap, apiTokenRoles)) {
                        stewardConfirms++;
                    }
                }
            }

            // Respect current server slashing immediately if a server has been slashed
            double cred = rr.serverCredibilityAtTime();
            HubModels.ServerRecord liveServer = serverMap.get(r.serverKeyId());
            if (liveServer != null) {
                if (liveServer.info().slashed()) {
                    cred = Math.min(cred, liveServer.info().credibilityScore());
                } else if (cred <= 0.0) {
                    cred = liveServer.info().credibilityScore();
                }
            }

            EvidenceTier tier = r.evidenceTier();
            if (tier == EvidenceTier.E3_CORROBORATED && confirmedClusters.size() < 2) {
                tier = EvidenceTier.E2_PEER_VERIFIED;
            }
            boolean emergencyApproved = r.severity() == Severity.CRITICAL && stewardConfirms >= 2;

            incidents.add(new AdjudicatedIncident(
                    r.reportId(),
                    r.serverKeyId(),
                    r.operatorClusterId(),
                    r.category(),
                    r.severity(),
                    tier,
                    cred,
                    r.createdAtEpochSec(),
                    !r.target().isFederatable(),
                    false,
                    independentConfirms,
                    emergencyApproved
            ));
        }

        double evasionRisk = computeConservativeEvasionRisk(identity);
        RiskProfile profile = riskEngine.evaluate(
                identity,
                incidents,
                List.of(),
                evasionRisk,
                nowEpochSec()
        );

        return new HubModels.PlayerRiskLookupResponse(profile, reports, punishments);
    }

    public record SignedIntelFeedEnvelope(SignedIntelFeed feed, String etag) {}

    public synchronized SignedIntelFeedEnvelope getSignedIntelFeed() {
        long now = nowEpochSec();
        List<String> keys = db.listActiveFederatableTargetKeys();
        List<IntelFeedEntry> entries = new ArrayList<>(keys.size());
        for (String key : keys) {
            HubModels.PlayerRiskLookupResponse lookup = evaluatePlayerRisk(key, null, true);
            RiskProfile profile = lookup.profile();
            if (lookup.reports().isEmpty() || profile == null || profile.identity() == null || !profile.identity().isFederatable()) {
                continue;
            }
            if (profile.wantedLevel() == WantedLevel.L0_CLEAN && profile.dynamicRisk() <= 0.0) {
                continue;
            }
            String latestReportId = lookup.reports().get(0).reportId();
            entries.add(new IntelFeedEntry(
                    profile.identity(),
                    profile.trustScore(),
                    profile.dynamicRisk(),
                    profile.federatedRisk(),
                    profile.evasionRisk(),
                    profile.wantedLevel(),
                    profile.activeStrikeCount(),
                    profile.corroboratingClusters(),
                    profile.evaluatedAtEpochSec(),
                    profile.explanations(),
                    latestReportId
            ));
        }

        long treeSize = auditLog.treeSize();
        String rootHash = auditLog.rootHashHex();
        SignedIntelFeed feed = IntelFeedCrypto.signFeed(
                hubIdentity.privateKey(),
                hubIdentity.publicKey(),
                hubOrigin(),
                hubIdentity.keyId(),
                config.hubName(),
                now,
                now + 86_400L,
                treeSize,
                rootHash,
                entries
        );
        String shortSha = feed.entriesSha256().substring(0, Math.min(16, feed.entriesSha256().length()));
        String etag = "\"ys-feed-" + treeSize + "-" + shortSha + "\"";
        return new SignedIntelFeedEnvelope(feed, etag);
    }

    private static boolean hasStewardAuthority(
            String reviewerKeyId,
            Map<String, HubModels.ServerRecord> serverMap,
            Map<String, GovernanceRole> apiTokenRoles
    ) {
        if (reviewerKeyId == null || reviewerKeyId.isBlank()) {
            return false;
        }
        GovernanceRole tokenRole = apiTokenRoles.get(reviewerKeyId);
        if (tokenRole != null && tokenRole.isAtLeast(GovernanceRole.STEWARD)) {
            return true;
        }
        HubModels.ServerRecord srv = serverMap.get(reviewerKeyId);
        return srv != null && !srv.info().slashed() && srv.role().isAtLeast(GovernanceRole.STEWARD);
    }

    private PlayerIdentity resolveIdentity(
            String query,
            IdentityNamespace namespaceFilter,
            List<HubModels.ReportRecord> reportRecords,
            List<PunishmentSyncEvent> punishments
    ) {
        // Always prefer federatable identities over OFFLINE_LOCAL when resolving
        for (HubModels.ReportRecord rr : reportRecords) {
            if (rr.report().target().isFederatable()) {
                return rr.report().target();
            }
        }
        for (PunishmentSyncEvent p : punishments) {
            if (p.target().isFederatable()) {
                return p.target();
            }
        }
        if (!reportRecords.isEmpty()) {
            return reportRecords.get(0).report().target();
        }
        if (!punishments.isEmpty()) {
            return punishments.get(0).target();
        }

        IdentityNamespace targetNs = (namespaceFilter != null) ? namespaceFilter : IdentityNamespace.MOJANG_ONLINE;
        String cleanQuery = query;
        String lower = query.toLowerCase(Locale.ROOT);
        if (lower.startsWith("mojang:")) {
            cleanQuery = query.substring("mojang:".length());
        } else if (lower.startsWith("xuid:")) {
            cleanQuery = query.substring("xuid:".length());
        } else if (lower.startsWith("offline:")) {
            int lastColon = query.lastIndexOf(':');
            if (lastColon >= 0) {
                cleanQuery = query.substring(lastColon + 1);
            }
        }

        if (UUID_PATTERN.matcher(cleanQuery).matches()) {
            String normalized = normalizeUuid(cleanQuery);
            return new PlayerIdentity(targetNs, normalized, "", targetNs == IdentityNamespace.OFFLINE_LOCAL ? "unknown" : "");
        }
        String syntheticUuid = UUID.nameUUIDFromBytes(("username:" + cleanQuery.toLowerCase(Locale.ROOT)).getBytes(StandardCharsets.UTF_8)).toString();
        return new PlayerIdentity(targetNs, syntheticUuid, cleanQuery, targetNs == IdentityNamespace.OFFLINE_LOCAL ? "unknown" : "");
    }

    private boolean hasSanction(String key, long now) {
        String uuid = key.substring(key.lastIndexOf(':') + 1);
        for (PunishmentSyncEvent event : db.findPunishmentsForPlayer(uuid)) {
            Long expiry = event.expiresAtEpochSec();
            if (!event.revoked() && key.equalsIgnoreCase(event.target().canonicalKey())
                    && (expiry == null || expiry <= 0 || expiry > now)
                    && (event.action() == EnforcementAction.DENY_JOIN || event.action() == EnforcementAction.TEMP_BAN
                    || event.action() == EnforcementAction.SOFT_QUARANTINE)) return true;
        }
        return db.findReportsForPlayer(key).stream().map(HubModels.ReportRecord::report)
                .anyMatch(r -> key.equalsIgnoreCase(r.target().canonicalKey()) && r.status() == ReportStatus.CONFIRMED
                        && (r.severity() == Severity.SEVERE || r.severity() == Severity.CRITICAL) && hasStoredEvidence(r));
    }

    private double computeConservativeEvasionRisk(PlayerIdentity identity) {
        if (identity == null || !identity.isFederatable()) {
            return 0.0;
        }
        long now = nowEpochSec();
        long cutoff = now - EVASION_TTL_SECONDS;
        List<HubDatabase.EvasionSignalRow> signals = db.findRecentEvasionSignalsForPlayer(identity.canonicalKey(), cutoff);
        if (signals.isEmpty()) {
            return 0.0;
        }
        double maxSignalScore = 0.0;
        Map<String, Boolean> sanctionedCache = new HashMap<>();
        for (HubDatabase.EvasionSignalRow sig : signals) {
            Set<String> correlatedPlayers = db.findDistinctPlayersByIpToken(sig.ipToken(), cutoff);
            int distinctAccounts = correlatedPlayers.size();
            if (distinctAccounts <= 1) {
                continue;
            }
            // Zero false-positive invariant for innocent siblings/dorms: ONLY score evasion correlation
            // if at least one OTHER account sharing this ipToken has an active ban/punishment OR
            // a confirmed SEVERE/CRITICAL report!
            boolean hasOtherSanctionedAccount = false;
            for (String otherKey : correlatedPlayers) {
                if (otherKey.equalsIgnoreCase(identity.canonicalKey())) {
                    continue;
                }
                boolean sanctioned = sanctionedCache.computeIfAbsent(
                        otherKey,
                        k -> hasSanction(k, now)
                );
                if (sanctioned) {
                    hasOtherSanctionedAccount = true;
                    break;
                }
            }
            if (!hasOtherSanctionedAccount) {
                continue;
            }
            IpCategory cat = parseIpCategoryOrDefault(sig.asnCategory(), IpCategory.UNKNOWN);
            // Cardinality dampening matches sentinel-risk BanEvasionCorrelator formula: 35 / (1 + 0.6 * max(0, N-2)^1.2) * m_asn
            double nExcess = Math.max(0.0, distinctAccounts - 2.0);
            double dampened = 35.0 / (1.0 + 0.6 * Math.pow(nExcess, 1.2)) * cat.evasionMultiplier();
            if (dampened > maxSignalScore) {
                maxSignalScore = dampened;
            }
        }
        return Math.min(35.0, maxSignalScore);
    }

    // ---- Appeals & Overturn Reversal ----

    public List<AppealCase> listAppeals(boolean includeTokens) {
        return db.listAppeals(includeTokens);
    }

    /**
     * Public appeal intake authenticated exclusively via {@code (reportId, appealToken)} —
     * players do NOT need an admin account to appeal a report.
     */
    public AppealCase submitAppeal(HubModels.AppealSubmitRequest req) {
        if (req == null
                || req.reportId() == null || req.reportId().isBlank()
                || req.appealToken() == null || req.appealToken().isBlank()
                || req.statement() == null || req.statement().isBlank()) {
            throw HubException.badRequest("reportId, appealToken, and statement are all required");
        }

        String reportId = req.reportId().trim();
        HubModels.ReportRecord reportRec = db.findReportById(reportId)
                .orElseThrow(() -> HubException.notFound("Report not found: " + reportId));

        if (!CryptoUtils.constantTimeEquals(reportRec.appealToken(), req.appealToken().trim())) {
            throw HubException.forbidden("Invalid appealToken for report " + reportId);
        }
        ReportStatus currentStatus = reportRec.report().status();
        if (currentStatus == ReportStatus.REJECTED || currentStatus == ReportStatus.OVERTURNED) {
            throw HubException.badRequest("Cannot submit appeal for report in terminal status " + currentStatus);
        }
        if (db.hasPendingAppealForReport(reportId)) {
            throw HubException.conflict("An open appeal already exists for report " + reportId);
        }

        long now = nowEpochSec();
        String appealId = "apl_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        AppealCase appeal = new AppealCase(
                appealId,
                reportId,
                reportRec.appealToken(),
                reportRec.report().target(),
                req.statement().trim(),
                "OPEN",
                null,
                null,
                now,
                0L
        );
        db.insertAppeal(appeal);

        FederationReport r = reportRec.report();
        boolean preserveRequiresSteward = reportRec.requiresSteward()
                || r.status() == ReportStatus.ESCALATED_STEWARD
                || r.targetIsPrivileged();
        ReportStatus savedPriorStatus = (r.status() != ReportStatus.APPEALED)
                ? r.status()
                : reportRec.priorStatus();
        db.updateReportStateWithGovernance(
                r.reportId(),
                ReportStatus.APPEALED,
                r.severity(),
                r.evidenceTier(),
                preserveRequiresSteward,
                savedPriorStatus,
                now
        );

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("appealId", appealId);
        auditPayload.put("reportId", reportId);
        auditPayload.put("status", "OPEN");
        appendAuditEntry(
                "player_appeal",
                "APPEAL_OPENED",
                CryptoUtils.sha256Hex(r.target().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("appealId", appealId);
        ssePayload.put("reportId", reportId);
        ssePayload.put("status", "OPEN");
        ssePayload.put("targetName", r.target().username().isEmpty() ? r.target().uuid() : r.target().username());
        sseBroker.broadcast(SseEventBroker.EVT_APPEAL_UPDATED, ssePayload);

        return appeal;
    }

    public HubModels.AppealResolveResponse resolveAppeal(
            HubModels.AuthPrincipal caller,
            String appealId,
            HubModels.AppealResolveRequest req
    ) {
        requireRole(caller, GovernanceRole.REVIEWER);
        if (req == null || req.decision() == null || req.decision().isBlank()) {
            throw HubException.badRequest("decision (OVERTURN | UPHOLD) is required");
        }
        String decision = req.decision().trim().toUpperCase(Locale.ROOT);
        if (!decision.equals("OVERTURN") && !decision.equals("UPHOLD")) {
            throw HubException.badRequest("Invalid appeal decision: must be OVERTURN or UPHOLD");
        }

        AppealCase existing = db.findAppealById(appealId)
                .orElseThrow(() -> HubException.notFound("Appeal not found: " + appealId));
        if (!isAppealPendingStatus(existing.status())) {
            throw HubException.conflict("Appeal " + appealId + " is already resolved (" + existing.status() + ")");
        }

        HubModels.ReportRecord reportRec = db.findReportById(existing.reportId())
                .orElseThrow(() -> HubException.notFound("Associated report not found: " + existing.reportId()));
        FederationReport report = reportRec.report();

        // HARD RECUSAL: Issuing cluster cannot adjudicate appeals against its own report!
        if (caller.clusterId().equalsIgnoreCase(report.operatorClusterId())
                || caller.actorKeyId().equalsIgnoreCase(report.serverKeyId())) {
            throw HubException.forbidden(
                    "Conflict of Interest: reviewers from cluster '" + caller.clusterId()
                            + "' cannot adjudicate appeals against their own cluster's reports."
            );
        }
        boolean requiresSteward = report.targetIsPrivileged()
                || reportRec.requiresSteward()
                || report.status() == ReportStatus.ESCALATED_STEWARD
                || reportRec.priorStatus() == ReportStatus.ESCALATED_STEWARD;
        if (requiresSteward && !caller.role().isAtLeast(GovernanceRole.STEWARD)) {
            throw HubException.forbidden(
                    "Appeals involving Steward-escalated or privileged-target reports require independent STEWARD or OWNER authority"
            );
        }

        long now = nowEpochSec();
        String verdictNote = req.verdictNote() == null ? "" : req.verdictNote().trim();
        String newAppealStatus = decision.equals("OVERTURN") ? "OVERTURNED" : "UPHELD";
        ReportStatus newReportStatus;
        if (decision.equals("OVERTURN")) {
            newReportStatus = ReportStatus.OVERTURNED;
        } else {
            ReportStatus prior = reportRec.priorStatus();
            if (prior == ReportStatus.CONFIRMED) {
                newReportStatus = ReportStatus.CONFIRMED;
            } else if (prior == ReportStatus.ESCALATED_STEWARD || requiresSteward) {
                newReportStatus = ReportStatus.ESCALATED_STEWARD;
            } else if (prior == ReportStatus.UNDER_REVIEW) {
                newReportStatus = ReportStatus.UNDER_REVIEW;
            } else {
                newReportStatus = ReportStatus.OPEN;
            }
        }

        db.updateAppealResolution(appealId, newAppealStatus, caller.actorKeyId(), verdictNote, now);
        db.updateReportStateWithGovernance(
                report.reportId(), newReportStatus, report.severity(), report.evidenceTier(), requiresSteward, null, now
        );

        CircuitBreakerVerdict breakerVerdict = new CircuitBreakerVerdict(false, false, 1.0, "No server breaker action");
        if (decision.equals("OVERTURN")) {
            // Auto-revoke ONLY linked punishment events tied to BOTH the overturned evidence bundle AND this report's target
            String targetUuid = report.target() != null ? report.target().uuid() : "";
            db.revokePunishmentsByBundleSha(
                    report.bundleSha256(),
                    targetUuid,
                    "Appeal overturned (" + appealId + ")",
                    now
            );
            int remainingClusters = db.countDistinctActiveClustersForTarget(report.target().canonicalKey());
            if (remainingClusters > 0) {
                db.updateCorroboratingClustersForTarget(report.target().canonicalKey(), remainingClusters, now);
            }
            breakerVerdict = recordAppealOutcomeOnServer(report.serverKeyId(), false);
        } else {
            breakerVerdict = recordAppealOutcomeOnServer(report.serverKeyId(), true);
        }

        AppealCase updatedAppeal = db.findAppealById(appealId).orElse(existing);
        FederationReport updatedReport = db.findReportById(report.reportId())
                .map(HubModels.ReportRecord::report)
                .orElse(report);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("appealId", appealId);
        auditPayload.put("reportId", report.reportId());
        auditPayload.put("decision", decision);
        auditPayload.put("reviewerKeyId", caller.actorKeyId());
        auditPayload.put("issuingServerKeyId", report.serverKeyId());
        auditPayload.put("circuitBreakerTriggered", breakerVerdict.triggered());
        appendAuditEntry(
                caller.actorKeyId(),
                "APPEAL_VERDICT",
                CryptoUtils.sha256Hex(report.target().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("appealId", appealId);
        ssePayload.put("reportId", report.reportId());
        ssePayload.put("decision", decision);
        ssePayload.put("status", newAppealStatus);
        sseBroker.broadcast(SseEventBroker.EVT_APPEAL_UPDATED, ssePayload);

        return new HubModels.AppealResolveResponse(updatedAppeal, updatedReport, breakerVerdict);
    }

    // ---- Cross-Server Punishment & Revocation Sync ----

    public List<PunishmentSyncEvent> listPunishments(long sinceEpochSec, int limit) {
        return db.listPunishments(Math.max(0L, sinceEpochSec), limit);
    }

    public PunishmentSyncEvent publishPunishment(
            HubModels.AuthPrincipal caller,
            HubModels.PunishmentPublishRequest req
    ) {
        requireRole(caller, GovernanceRole.MEMBER_SERVER);
        if (req == null || req.target() == null || req.action() == null) {
            throw HubException.badRequest("target and action are required");
        }

        // Never trust forged serverKeyId or operatorClusterId!
        if (req.serverKeyId() != null && !req.serverKeyId().isBlank()
                && !caller.actorKeyId().equals(req.serverKeyId().trim())) {
            throw HubException.forbidden("Punishment serverKeyId does not match authenticated caller");
        }
        if (req.operatorClusterId() != null && !req.operatorClusterId().isBlank()
                && !caller.clusterId().equalsIgnoreCase(req.operatorClusterId().trim())) {
            throw HubException.forbidden("Punishment operatorClusterId does not match authenticated caller cluster");
        }

        long now = nowEpochSec();
        String eventId = (req.eventId() == null || req.eventId().isBlank())
                ? "pun_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
                : req.eventId().trim();
        if (db.findPunishmentById(eventId).isPresent()) {
            throw HubException.conflict("Duplicate punishment eventId: " + eventId);
        }

        String reason = req.reason() == null ? "" : req.reason().trim();
        String bundleSha = req.bundleSha256() == null ? "" : req.bundleSha256().trim();
        long issuedAt;
        if (req.issuedAtEpochSec() != null) {
            if (req.issuedAtEpochSec() <= 0L || req.issuedAtEpochSec() > now + 300L) {
                throw HubException.badRequest("Invalid issuedAtEpochSec timestamp");
            }
            issuedAt = req.issuedAtEpochSec();
        } else {
            issuedAt = now;
        }

        Map<String, Object> signable = new LinkedHashMap<>();
        signable.put("eventId", eventId);
        signable.put("serverKeyId", caller.actorKeyId());
        signable.put("operatorClusterId", caller.clusterId());
        signable.put("target", req.target());
        signable.put("action", req.action().name());
        signable.put("reason", reason);
        signable.put("bundleSha256", bundleSha);
        signable.put("issuedAtEpochSec", issuedAt);
        signable.put("expiresAtEpochSec", req.expiresAtEpochSec());
        byte[] canonicalBytes = CanonicalJson.canonicalizeUtf8(signable);

        String signature = req.signature();
        if (signature != null && !signature.isBlank()) {
            signature = signature.trim();
            PublicKey verifyKey;
            if (caller.kind() == HubModels.AuthKind.ED25519_SERVER) {
                verifyKey = lookupServerPublicKey(caller.actorKeyId());
                if (verifyKey == null) {
                    throw HubException.forbidden("Server key revoked or not registered");
                }
            } else {
                verifyKey = hubIdentity.publicKey();
            }
            if (!Ed25519KeyManager.verify(verifyKey, PUNISHMENT_DOMAIN, canonicalBytes, signature)) {
                throw HubException.badRequest("Invalid Ed25519 signature over canonical punishment payload");
            }
        } else {
            signature = Ed25519KeyManager.sign(
                    hubIdentity.privateKey(),
                    PUNISHMENT_DOMAIN,
                    canonicalBytes
            );
        }

        PunishmentSyncEvent event = new PunishmentSyncEvent(
                eventId,
                caller.actorKeyId(),
                caller.clusterId(),
                req.target(),
                req.action(),
                reason,
                bundleSha,
                issuedAt,
                req.expiresAtEpochSec(),
                false,
                null,
                signature
        );
        db.insertPunishment(event, now);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("eventId", eventId);
        auditPayload.put("serverKeyId", caller.actorKeyId());
        auditPayload.put("operatorClusterId", caller.clusterId());
        auditPayload.put("action", req.action().name());
        auditPayload.put("bundleSha256", bundleSha);
        appendAuditEntry(
                caller.actorKeyId(),
                "PUNISHMENT_ISSUED",
                CryptoUtils.sha256Hex(req.target().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("eventId", eventId);
        ssePayload.put("action", req.action().name());
        ssePayload.put("targetName", req.target().username().isEmpty() ? req.target().uuid() : req.target().username());
        ssePayload.put("reason", reason);
        ssePayload.put("revoked", false);
        sseBroker.broadcast(SseEventBroker.EVT_PUNISHMENT_SYNCED, ssePayload);

        return event;
    }

    public PunishmentSyncEvent revokePunishment(
            HubModels.AuthPrincipal caller,
            String eventId,
            HubModels.PunishmentRevokeRequest req
    ) {
        requireRole(caller, GovernanceRole.MEMBER_SERVER);
        PunishmentSyncEvent existing = db.findPunishmentById(eventId)
                .orElseThrow(() -> HubException.notFound("Punishment event not found: " + eventId));

        boolean isIssuingCluster = caller.actorKeyId().equals(existing.serverKeyId())
                || caller.clusterId().equalsIgnoreCase(existing.operatorClusterId());
        if (!isIssuingCluster && !caller.role().isAtLeast(GovernanceRole.MODERATOR)) {
            throw HubException.forbidden("Only the issuing server/cluster or a MODERATOR+ may revoke this punishment");
        }

        String reason = (req == null || req.reason() == null || req.reason().isBlank())
                ? "Revoked by " + caller.displayName()
                : req.reason().trim();
        long now = nowEpochSec();
        db.revokePunishment(eventId, reason, now);

        PunishmentSyncEvent updated = db.findPunishmentById(eventId).orElse(existing);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("eventId", eventId);
        auditPayload.put("revokedBy", caller.actorKeyId());
        auditPayload.put("reason", reason);
        appendAuditEntry(
                caller.actorKeyId(),
                "PUNISHMENT_REVOKED",
                CryptoUtils.sha256Hex(existing.target().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("eventId", eventId);
        ssePayload.put("action", EnforcementAction.UNBAN_REVOKE.name());
        ssePayload.put("targetName", existing.target().username().isEmpty() ? existing.target().uuid() : existing.target().username());
        ssePayload.put("reason", reason);
        ssePayload.put("revoked", true);
        sseBroker.broadcast(SseEventBroker.EVT_PUNISHMENT_SYNCED, ssePayload);

        return updated;
    }

    // ---- Anomaly Alerts ----

    public List<AnomalyAlert> listAnomalies(int limit) {
        return listAnomalies(limit, true);
    }

    public List<AnomalyAlert> listAnomalies(int limit, boolean authenticated) {
        List<AnomalyAlert> raw = db.listAnomalies(limit);
        if (authenticated || raw.isEmpty()) {
            return raw;
        }
        List<AnomalyAlert> masked = new ArrayList<>(raw.size());
        for (AnomalyAlert a : raw) {
            masked.add(new AnomalyAlert(
                    a.alertId(),
                    a.serverKeyId(),
                    a.actor(),
                    a.actorIsPrivileged(),
                    a.category(),
                    a.severity(),
                    a.ratePerSecond(),
                    a.eventCount(),
                    a.serverMspt(),
                    a.world(),
                    coarseMaskCoord(a.x()),
                    0,
                    coarseMaskCoord(a.z()),
                    a.brakeTriggered(),
                    a.description(),
                    a.detectedAtEpochSec()
            ));
        }
        return masked;
    }

    private static int coarseMaskCoord(int coord) {
        return Math.floorDiv(coord, COARSE_COORD_GRID) * COARSE_COORD_GRID;
    }

    public AnomalyAlert submitAnomaly(
            HubModels.AuthPrincipal caller,
            AnomalyAlert rawAlert,
            EvidenceBundle optionalBundle
    ) {
        requireRole(caller, GovernanceRole.MEMBER_SERVER);
        if (rawAlert == null || rawAlert.actor() == null) {
            throw HubException.badRequest("AnomalyAlert with actor identity is required");
        }

        long now = nowEpochSec();
        String alertId = (rawAlert.alertId() == null || rawAlert.alertId().isBlank())
                ? "alt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
                : rawAlert.alertId().trim();
        if (db.existsAnomalyById(alertId)) {
            throw HubException.conflict("Duplicate anomaly alertId: " + alertId);
        }

        String bundleId = null;
        if (optionalBundle != null) {
            String signingKeyId = optionalBundle.serverKeyId() == null ? "" : optionalBundle.serverKeyId().trim();
            if (signingKeyId.isEmpty()) {
                throw HubException.badRequest("EvidenceBundle serverKeyId is required");
            }
            // STRICT anti-frame-up check: NEVER verify/slash third-party servers on another caller's behalf!
            if (caller.kind() != HubModels.AuthKind.ED25519_SERVER
                    || !caller.actorKeyId().equals(signingKeyId)) {
                throw HubException.forbidden(
                        "Authenticated Ed25519 server keyId must match EvidenceBundle serverKeyId"
                );
            }
            HubModels.ServerRecord signingServer = db.findServerByKeyId(signingKeyId)
                    .orElseThrow(() -> HubException.badRequest("Unknown EvidenceBundle serverKeyId: " + signingKeyId));
            PublicKey pub = Ed25519KeyManager.decodePublicKeyBase64(signingServer.info().publicKeyBase64());
            EvidenceBundleCrypto.VerificationResult ver = EvidenceBundleCrypto.verifyBundle(optionalBundle, pub);
            if (!ver.valid()) {
                CircuitBreakerVerdict breaker = triggerTamperCircuitBreaker(caller, signingServer, ver.reason());
                throw HubException.badRequest(
                        "Anomaly EvidenceBundle verification failed: " + ver.reason(),
                        Map.of("verification", ver, "circuitBreakerTriggered", breaker.triggered())
                );
            }
            if (optionalBundle.subject() != null
                    && !optionalBundle.subject().canonicalKey().equals(rawAlert.actor().canonicalKey())) {
                throw HubException.badRequest("EvidenceBundle subject does not match anomaly actor");
            }
            bundleId = (optionalBundle.bundleId() == null || optionalBundle.bundleId().isBlank())
                    ? "bnd_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16)
                    : optionalBundle.bundleId().trim();
            db.insertEvidenceBundle(bundleId, ver.bundleSha256(), signingKeyId, optionalBundle, true, now);
        }

        AnomalyAlert stored = new AnomalyAlert(
                alertId,
                caller.actorKeyId(),
                rawAlert.actor(),
                rawAlert.actorIsPrivileged(),
                rawAlert.category() == null ? IncidentCategory.OTHER : rawAlert.category(),
                rawAlert.severity() == null ? Severity.SEVERE : rawAlert.severity(),
                rawAlert.ratePerSecond(),
                rawAlert.eventCount(),
                rawAlert.serverMspt(),
                rawAlert.world() == null ? "" : rawAlert.world(),
                rawAlert.x(),
                rawAlert.y(),
                rawAlert.z(),
                rawAlert.brakeTriggered(),
                rawAlert.description() == null ? "" : rawAlert.description(),
                rawAlert.detectedAtEpochSec() > 0 ? rawAlert.detectedAtEpochSec() : now
        );
        db.insertAnomaly(stored, bundleId);

        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("alertId", alertId);
        auditPayload.put("serverKeyId", caller.actorKeyId());
        auditPayload.put("category", stored.category().name());
        auditPayload.put("severity", stored.severity().name());
        auditPayload.put("actorIsPrivileged", stored.actorIsPrivileged());
        auditPayload.put("brakeTriggered", stored.brakeTriggered());
        auditPayload.put("eventCount", stored.eventCount());
        appendAuditEntry(
                caller.actorKeyId(),
                "ANOMALY_ALERT",
                CryptoUtils.sha256Hex(stored.actor().canonicalKey()),
                auditPayload
        );

        Map<String, Object> ssePayload = new LinkedHashMap<>();
        ssePayload.put("alertId", alertId);
        ssePayload.put("serverKeyId", caller.actorKeyId());
        ssePayload.put("category", stored.category().name());
        ssePayload.put("severity", stored.severity().name());
        ssePayload.put("description", stored.description());
        sseBroker.broadcast(SseEventBroker.EVT_ANOMALY_ALERT, ssePayload);

        return stored;
    }

    // ---- Tier 3 Evasion Telemetry (Zero Raw IPs, Hard 30d Purge) ----

    public HubModels.EvasionTelemetryResponse submitEvasionTelemetry(
            HubModels.AuthPrincipal caller,
            HubModels.EvasionTelemetryRequest req
    ) {
        requireRole(caller, GovernanceRole.MEMBER_SERVER);
        if (req == null) {
            throw HubException.badRequest("Evasion telemetry payload is required");
        }
        // Strictly reject raw IP fields or raw IP values inside ipToken!
        if ((req.rawIp() != null && !req.rawIp().isBlank()) || (req.ip() != null && !req.ip().isBlank())) {
            throw HubException.badRequest("Raw IP addresses are strictly forbidden in federation evasion telemetry; send rotating keyed ipToken only.");
        }
        if (req.ipToken() == null || req.ipToken().isBlank()) {
            throw HubException.badRequest("ipToken is required");
        }
        String ipToken = req.ipToken().trim();
        if (IpAddressUtil.parseOrNull(ipToken) != null
                || ipToken.indexOf('.') >= 0
                || ipToken.indexOf(':') >= 0
                || !OPAQUE_TOKEN_PATTERN.matcher(ipToken).matches()) {
            throw HubException.badRequest("Invalid ipToken: raw IP literals are prohibited; must be an opaque 32-128 char HMAC token");
        }
        if (req.prefixTokenHex() != null && !req.prefixTokenHex().isBlank()) {
            String prefixTok = req.prefixTokenHex().trim();
            if (IpAddressUtil.parseOrNull(prefixTok) != null
                    || prefixTok.indexOf('.') >= 0
                    || prefixTok.indexOf(':') >= 0
                    || !OPAQUE_TOKEN_PATTERN.matcher(prefixTok).matches()) {
                throw HubException.badRequest("Invalid prefixTokenHex: raw IP literals are prohibited; must be an opaque 32-128 char HMAC token");
            }
        }
        if (req.canonicalPlayerKey() == null || req.canonicalPlayerKey().isBlank()) {
            throw HubException.badRequest("canonicalPlayerKey is required");
        }

        IpCategory defaultCat = Boolean.TRUE.equals(req.sharedNetwork()) ? IpCategory.MOBILE_CGNAT : IpCategory.UNKNOWN;
        IpCategory asnCategory = parseIpCategoryOrDefault(req.asnCategory(), defaultCat);
        long now = nowEpochSec();
        long seenAt = (req.seenAtEpochSec() != null && req.seenAtEpochSec() > 0 && req.seenAtEpochSec() <= now + 300)
                ? req.seenAtEpochSec()
                : now;

        long cutoff = now - EVASION_TTL_SECONDS;
        int purged = db.purgeExpiredEvasionSignals(cutoff);

        if (seenAt >= cutoff) {
            String signalId = "ev_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
            db.insertEvasionSignal(new HubDatabase.EvasionSignalRow(
                    signalId,
                    caller.actorKeyId(),
                    ipToken,
                    req.canonicalPlayerKey().trim(),
                    req.asn() == null ? 0 : Math.max(0, req.asn()),
                    asnCategory.name(),
                    req.clientSig() == null ? "" : req.clientSig().trim(),
                    seenAt
            ));
        }

        int correlated = db.countDistinctPlayersByIpToken(ipToken, cutoff);
        return new HubModels.EvasionTelemetryResponse(true, purged, correlated);
    }

    public int purgeExpiredEvasionSignals() {
        return db.purgeExpiredEvasionSignals(nowEpochSec() - EVASION_TTL_SECONDS);
    }

    // ---- IPDB Intelligence ----

    public IpRiskVerdict lookupIp(String ip) {
        if (ip == null || ip.isBlank()) {
            throw HubException.badRequest("Query parameter 'ip' is required");
        }
        return ipIntelService.tryLookup(ip.trim())
                .orElseThrow(() -> HubException.badRequest("Invalid IPv4/IPv6 address literal: " + ip));
    }

    public HubModels.IpFeedsResponse getIpFeeds() {
        DualStackIpIndex index = ipIntelService.currentIndex();
        IpIntelService.RefreshReport report = lastIpRefreshReport.get();

        Map<String, IpIntelService.FeedRefreshResult> resultById = new HashMap<>();
        if (report != null) {
            for (IpIntelService.FeedRefreshResult r : report.feedResults()) {
                resultById.put(r.feedId(), r);
            }
        }

        List<HubModels.IpFeedInfo> feedInfos = new ArrayList<>();
        int seedCount = report != null ? report.seedEntries() : 0;
        long seedUpdated = report != null && report.completedAt() != null
                ? report.completedAt().getEpochSecond()
                : startedAtEpochSec;
        feedInfos.add(new HubModels.IpFeedInfo(
                "builtin_seed",
                "Built-in Seed & CN Accelerator Registry",
                "SEED_INTEL",
                "classpath://seed-ranges.txt",
                seedCount,
                "LOADED",
                seedUpdated,
                null
        ));

        for (OpenFeedCatalog.FeedDefinition def : OpenFeedCatalog.allFeeds()) {
            IpIntelService.FeedRefreshResult res = resultById.get(def.id());
            String category = def.category() != null ? def.category().name() : "ASN_MAP";
            int entries = res != null ? res.entryCount() : 0;
            String status;
            String error = null;
            Long updatedEpoch = null;
            if (res != null) {
                status = res.status().name();
                if (res.lastUpdatedAt() != null) {
                    updatedEpoch = res.lastUpdatedAt().getEpochSecond();
                }
                if (res.status() == IpIntelService.FeedRefreshStatus.FAILED) {
                    error = res.detail();
                }
            } else {
                status = def.enabledByDefault() ? "SEED_ONLY" : "OPTIONAL";
            }
            feedInfos.add(new HubModels.IpFeedInfo(
                    def.id(),
                    def.description(),
                    category,
                    def.url(),
                    entries,
                    status,
                    updatedEpoch,
                    error
            ));
        }

        int ipv4Entries = index.ipv4CidrCount();
        int ipv6Entries = index.ipv6CidrCount();
        int asnEntries = index.ipv4AsnRangeCount() + index.ipv6AsnRangeCount() + index.droppedAsnCount();
        int totalEntries = ipv4Entries + ipv6Entries + asnEntries;
        return new HubModels.IpFeedsResponse(totalEntries, ipv4Entries, ipv6Entries, asnEntries, feedInfos);
    }

    public Map<String, Object> refreshIpFeeds(HubModels.AuthPrincipal caller) {
        requireRole(caller, GovernanceRole.REVIEWER);
        IpIntelService.RefreshReport report = ipIntelService.refreshFeedsNow();
        lastIpRefreshReport.set(report);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("completedAtEpochSec", report.completedAt().getEpochSecond());
        out.put("elapsedMillis", report.elapsedMillis());
        out.put("seedEntries", report.seedEntries());
        out.put("feeds", getIpFeeds());
        return out;
    }

    public void refreshIpFeedsBackground() {
        ipIntelService.refreshFeedsAsync().whenComplete((report, err) -> {
            if (err != null) {
                LOG.warn("Background IPDB feed refresh failed: {}", err.getMessage());
            } else if (report != null) {
                lastIpRefreshReport.set(report);
                LOG.info("IPDB background refresh completed in {} ms (seed={}, feeds={})",
                        report.elapsedMillis(), report.seedEntries(), report.feedResults().size());
            }
        });
    }

    // ---- Transparency Audit Log (RFC 9162 Merkle Log) ----

    public SignedTreeHead issueSignedTreeHead() {
        return auditLog.issueSignedTreeHead(hubOrigin(), hubIdentity.privateKey());
    }

    public HubModels.AuditEntriesResponse getAuditEntries(int limit) {
        int clamped = Math.max(1, Math.min(limit, 500));
        long total = auditLog.treeSize();
        long fromIdx = Math.max(0L, total - clamped);
        List<AuditLogEntry> slice = new ArrayList<>((int) (total - fromIdx));
        for (long i = fromIdx; i < total; i++) {
            slice.add(auditLog.getEntry(i));
        }
        boolean valid = auditChainValid.get();
        SignedTreeHead sth = issueSignedTreeHead();
        return new HubModels.AuditEntriesResponse(sth, valid, List.copyOf(slice));
    }

    public HubModels.ConsistencyProofResponse getConsistencyProof(long fromSize, Long toSizeOpt) {
        long currentSize = auditLog.treeSize();
        long toSize = toSizeOpt == null ? currentSize : toSizeOpt;
        if (fromSize < 0 || toSize < 0 || fromSize > toSize || toSize > currentSize) {
            throw HubException.badRequest(
                    "Invalid consistency range: from=" + fromSize + ", to=" + toSize + ", treeSize=" + currentSize
            );
        }
        String firstRoot = auditLog.rootHashAt(fromSize);
        String secondRoot = auditLog.rootHashAt(toSize);
        List<String> proof = auditLog.generateConsistencyProof(fromSize, toSize);
        SignedTreeHead sth = issueSignedTreeHead();
        return new HubModels.ConsistencyProofResponse(fromSize, firstRoot, toSize, secondRoot, proof, sth);
    }

    public HubModels.InclusionProofResponse getInclusionProof(long index, Long treeSizeOpt) {
        long currentSize = auditLog.treeSize();
        long targetSize = treeSizeOpt == null ? currentSize : treeSizeOpt;
        if (targetSize <= 0 || targetSize > currentSize || index < 0 || index >= targetSize) {
            throw HubException.badRequest(
                    "Invalid inclusion proof params: index=" + index + ", treeSize=" + targetSize + ", current=" + currentSize
            );
        }
        List<String> proof = auditLog.generateInclusionProof(index, targetSize);
        String leafHashHex = CryptoUtils.toHex(auditLog.leafHashAt(index));
        String rootHex = auditLog.rootHashAt(targetSize);
        return new HubModels.InclusionProofResponse(index, targetSize, leafHashHex, rootHex, proof);
    }

    // ---- Internal Governance & Circuit Breaker Helpers ----

    private CircuitBreakerVerdict triggerTamperCircuitBreaker(
            HubModels.AuthPrincipal caller,
            HubModels.ServerRecord server,
            String tamperReason
    ) {
        if (caller == null
                || caller.kind() != HubModels.AuthKind.ED25519_SERVER
                || !caller.actorKeyId().equals(server.info().keyId())) {
            throw HubException.forbidden("Refusing to trigger tamper circuit breaker against third-party server");
        }
        double rejectionRate = server.totalReports() > 0
                ? (double) server.rejectedReports() / server.totalReports()
                : 0.0;
        CircuitBreakerVerdict verdict = credibilityEngine.evaluateRogueOwnerCircuitBreaker(
                server.overturnedAppeals(),
                server.totalAdjudicated(),
                0.0,
                rejectionRate,
                true
        );

        long now = nowEpochSec();
        ServerNodeInfo prev = server.info();
        ServerNodeInfo slashedInfo = new ServerNodeInfo(
                prev.keyId(),
                prev.serverName(),
                prev.operatorClusterId(),
                prev.publicKeyBase64(),
                prev.platform(),
                prev.platformVersion(),
                prev.pluginVersion(),
                0.0,
                prev.appealSurvivalRate(),
                true,
                false,
                prev.registeredAtEpochSec(),
                now
        );
        // Permanently revoked / slashed node MUST lose MEMBER_SERVER / STEWARD authority -> READONLY
        db.upsertServer(new HubModels.ServerRecord(
                slashedInfo,
                server.upheldAppeals(),
                server.overturnedAppeals(),
                server.totalAdjudicated(),
                server.rejectedReports() + 1,
                server.totalReports() + 1,
                verdict.newSlashFactor(),
                GovernanceRole.READONLY
        ));

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("serverKeyId", prev.keyId());
        payload.put("operatorClusterId", prev.operatorClusterId());
        payload.put("tamperReason", tamperReason);
        payload.put("permanentRevoke", verdict.permanentRevoke());
        payload.put("newSlashFactor", verdict.newSlashFactor());
        appendAuditEntry(
                hubIdentity.keyId(),
                "EVIDENCE_TAMPER_DETECTED",
                CryptoUtils.sha256Hex(prev.keyId()),
                payload
        );
        return verdict;
    }

    private CircuitBreakerVerdict recordAppealOutcomeOnServer(String serverKeyId, boolean upheld) {
        Optional<HubModels.ServerRecord> opt = db.findServerByKeyId(serverKeyId);
        if (opt.isEmpty()) {
            return new CircuitBreakerVerdict(false, false, 1.0, "Server not registered");
        }
        HubModels.ServerRecord prev = opt.get();
        int newUpheld = prev.upheldAppeals() + (upheld ? 1 : 0);
        int newOverturned = prev.overturnedAppeals() + (upheld ? 0 : 1);
        int newAdjudicated = prev.totalAdjudicated() + 1;
        double rejectionRate = prev.totalReports() > 0
                ? (double) prev.rejectedReports() / prev.totalReports()
                : 0.0;

        CircuitBreakerVerdict breaker = credibilityEngine.evaluateRogueOwnerCircuitBreaker(
                newOverturned,
                newAdjudicated,
                0.0,
                rejectionRate,
                false
        );

        double newSlashFactor = breaker.triggered()
                ? Math.min(prev.slashFactor(), breaker.newSlashFactor())
                : prev.slashFactor();
        boolean newSlashed = prev.info().slashed() || breaker.triggered();
        GovernanceRole nextRole = (newSlashed || breaker.permanentRevoke())
                ? GovernanceRole.READONLY
                : prev.role();

        double survivalRate = (double) newUpheld / newAdjudicated;
        double eigenScore = computeEigenTrustForServer(serverKeyId, prev.info().steward());
        double ageDays = Math.max(20.0, (nowEpochSec() - prev.info().registeredAtEpochSec()) / 86_400.0);
        double newCredibility = computeSmoothedServerCredibility(
                credibilityEngine,
                eigenScore,
                newUpheld,
                newAdjudicated,
                ageDays,
                newSlashFactor,
                newSlashed
        );

        ServerNodeInfo info = prev.info();
        ServerNodeInfo updatedInfo = new ServerNodeInfo(
                info.keyId(),
                info.serverName(),
                info.operatorClusterId(),
                info.publicKeyBase64(),
                info.platform(),
                info.platformVersion(),
                info.pluginVersion(),
                round3(newCredibility),
                round3(survivalRate),
                newSlashed,
                info.steward() && !newSlashed,
                info.registeredAtEpochSec(),
                nowEpochSec()
        );
        db.upsertServer(new HubModels.ServerRecord(
                updatedInfo,
                newUpheld,
                newOverturned,
                newAdjudicated,
                prev.rejectedReports(),
                prev.totalReports(),
                newSlashFactor,
                nextRole
        ));

        if (breaker.triggered()) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("serverKeyId", serverKeyId);
            payload.put("overturnedAppeals", newOverturned);
            payload.put("totalAdjudicated", newAdjudicated);
            payload.put("newSlashFactor", newSlashFactor);
            payload.put("reason", breaker.reason());
            appendAuditEntry(
                    hubIdentity.keyId(),
                    "CIRCUIT_BREAKER_SLASH",
                    CryptoUtils.sha256Hex(serverKeyId),
                    payload
            );
        }
        return breaker;
    }

    private void recordRejectedReportOnServer(String serverKeyId) {
        Optional<HubModels.ServerRecord> opt = db.findServerByKeyId(serverKeyId);
        if (opt.isEmpty()) {
            return;
        }
        HubModels.ServerRecord prev = opt.get();
        int newRejected = prev.rejectedReports() + 1;
        int totalReports = Math.max(newRejected, prev.totalReports());
        double rejectionRate = (double) newRejected / totalReports;
        double zScore = totalReports >= 5 ? Math.min(5.0, totalReports * 0.5) : 0.0;

        CircuitBreakerVerdict breaker = credibilityEngine.evaluateRogueOwnerCircuitBreaker(
                prev.overturnedAppeals(),
                prev.totalAdjudicated(),
                zScore,
                rejectionRate,
                false
        );

        double newSlash = breaker.triggered() ? Math.min(prev.slashFactor(), breaker.newSlashFactor()) : prev.slashFactor();
        boolean slashed = prev.info().slashed() || breaker.triggered();
        GovernanceRole nextRole = (slashed || breaker.permanentRevoke())
                ? GovernanceRole.READONLY
                : prev.role();
        ServerNodeInfo info = prev.info();
        double newCred = breaker.triggered() ? round3(info.credibilityScore() * newSlash) : info.credibilityScore();

        db.upsertServer(new HubModels.ServerRecord(
                new ServerNodeInfo(
                        info.keyId(), info.serverName(), info.operatorClusterId(),
                        info.publicKeyBase64(), info.platform(), info.platformVersion(),
                        info.pluginVersion(), newCred, info.appealSurvivalRate(),
                        slashed, info.steward() && !slashed, info.registeredAtEpochSec(), nowEpochSec()
                ),
                prev.upheldAppeals(), prev.overturnedAppeals(), prev.totalAdjudicated(),
                newRejected, totalReports, newSlash, nextRole
        ));
    }

    static final double COLD_START_PRIOR_UPHELD = 3.0;
    static final double COLD_START_PRIOR_TOTAL = 5.0; // Beta(3, 2) cold-start prior mean = 0.60
    static final int COLD_START_MIN_ADJUDICATED = 5;
    static final int WILSON_FULL_TRANSITION_ADJUDICATED = 10;

    /**
     * Recomputes server credibility with smooth cold-start Bayesian regularization when
     * {@code totalAdjudicated < 5}, preventing a new node from cratering to {@code 0.00} on a
     * single overturned appeal ({@code wilsonLowerBound(0, 1) == 0.0}).
     *
     * <p>For {@code totalAdjudicated >= 5}, smoothly blends Bayesian survival into the strict 95%
     * Wilson lower bound (reaching 100% Wilson by {@code totalAdjudicated >= 10}). Cryptographic
     * tampering ({@code slashFactor <= 0.0}) or an active rogue-owner circuit breaker
     * ({@code slashed == true} or {@code slashFactor < 1.0}) immediately bypasses cold-start
     * smoothing so malicious servers are slashed without cushion.
     */
    static double computeSmoothedServerCredibility(
            CredibilityGovernanceEngine engine,
            double eigenTrustScore,
            int upheldAppeals,
            int totalAdjudicated,
            double ageDays,
            double slashFactor,
            boolean slashed
    ) {
        double safeSlash = Double.isFinite(slashFactor) ? Math.max(0.0, Math.min(1.0, slashFactor)) : 0.0;
        if (safeSlash <= 0.0) {
            return 0.0;
        }
        double eigen = Double.isFinite(eigenTrustScore) ? Math.max(0.0, Math.min(1.0, eigenTrustScore)) : 0.0;
        if (eigen <= 0.0) {
            return 0.0;
        }
        if (slashed || safeSlash < 1.0 || totalAdjudicated <= 0) {
            return engine.computeServerCredibility(eigen, upheldAppeals, totalAdjudicated, ageDays, safeSlash);
        }

        double safeAge = (!Double.isFinite(ageDays) || ageDays < 0.0) ? 0.0 : ageDays;
        double maturity = Math.max(0.0, Math.min(1.0, safeAge / engine.parameters().maturityRampDays()));
        int clampedUpheld = Math.max(0, Math.min(upheldAppeals, totalAdjudicated));
        double bayesianSurvival = (clampedUpheld + COLD_START_PRIOR_UPHELD)
                / (totalAdjudicated + COLD_START_PRIOR_TOTAL);

        double effectiveSurvival;
        if (totalAdjudicated < COLD_START_MIN_ADJUDICATED) {
            effectiveSurvival = bayesianSurvival;
        } else if (totalAdjudicated < WILSON_FULL_TRANSITION_ADJUDICATED) {
            double wilson = engine.wilsonLowerBound(clampedUpheld, totalAdjudicated);
            double wilsonWeight = (double) (totalAdjudicated - (COLD_START_MIN_ADJUDICATED - 1))
                    / (WILSON_FULL_TRANSITION_ADJUDICATED - (COLD_START_MIN_ADJUDICATED - 1));
            effectiveSurvival = (1.0 - wilsonWeight) * bayesianSurvival + wilsonWeight * wilson;
        } else {
            effectiveSurvival = engine.wilsonLowerBound(clampedUpheld, totalAdjudicated);
        }

        double baseQuality = Math.sqrt(eigen * effectiveSurvival);
        return Math.max(0.0, Math.min(1.0, baseQuality * maturity * safeSlash));
    }

    private double computeEigenTrustForServer(String serverKeyId, boolean isSteward) {
        List<HubModels.ServerRecord> all = db.listServerRecords();
        List<String> ids = new ArrayList<>(all.size());
        Set<String> stewards = new HashSet<>();
        for (HubModels.ServerRecord r : all) {
            ids.add(r.info().keyId());
            if (r.info().steward()) {
                stewards.add(r.info().keyId());
            }
        }
        if (ids.isEmpty()) {
            return isSteward ? 1.0 : 0.70;
        }
        Map<String, Double> scores = credibilityEngine.computeEigenTrust(ids, Collections.emptyMap(), stewards, 20);
        double computed = scores.getOrDefault(serverKeyId, 0.5);
        return Math.max(isSteward ? 0.85 : 0.55, computed);
    }

    private void recordRegisterProofReplayOrThrow(
            String keyId,
            long proofTimestampSec,
            String proofSignature,
            long nowEpochSec
    ) {
        if (registerProofSeen.size() >= REGISTER_REPLAY_MAX_ENTRIES) {
            registerProofSeen.entrySet().removeIf(e -> e.getValue() == null || e.getValue() <= nowEpochSec);
        }
        String proofKey = CryptoUtils.sha256Hex(keyId + "|" + proofTimestampSec + "|" + proofSignature);
        long expiresAt = Math.max(
                nowEpochSec + ReplayGuard.DEFAULT_NONCE_TTL_SEC,
                proofTimestampSec + ReplayGuard.DEFAULT_MAX_SKEW_SEC + 1L
        );
        boolean[] replay = new boolean[1];
        boolean[] full = new boolean[1];
        registerProofSeen.compute(proofKey, (k, existingExpiry) -> {
            if (existingExpiry != null && existingExpiry > nowEpochSec) {
                replay[0] = true;
                return existingExpiry;
            }
            if (existingExpiry == null && registerProofSeen.size() >= REGISTER_REPLAY_MAX_ENTRIES) {
                full[0] = true;
                return null;
            }
            return expiresAt;
        });
        if (replay[0]) {
            throw HubException.conflict("Registration proofSignature replay detected");
        }
        if (full[0]) {
            throw HubException.tooManyRequests("Registration replay cache capacity reached");
        }
    }

    private AuditLogEntry appendAuditEntry(
            String actorKeyId,
            String eventType,
            String subjectHash,
            Map<String, Object> payload
    ) {
        String payloadJson = SentinelGson.compact().toJson(payload == null ? Map.of() : payload);
        synchronized (auditLock) {
            AuditLogEntry entry = auditLog.append(
                    actorKeyId,
                    eventType,
                    subjectHash,
                    payloadJson,
                    nowEpochSec(),
                    hubIdentity.privateKey()
            );
            db.insertAuditEntry(entry);
            boolean linkValid = entry.seq() == lastVerifiedAuditSeq + 1
                    && CryptoUtils.constantTimeEquals(lastVerifiedAuditHash, entry.prevEntryHash().toLowerCase(Locale.ROOT))
                    && CryptoUtils.constantTimeEquals(MerkleAuditLog.computeEntryHash(entry), entry.entryHash().toLowerCase(Locale.ROOT));
            if (linkValid) {
                lastVerifiedAuditSeq = entry.seq();
                lastVerifiedAuditHash = entry.entryHash().toLowerCase(Locale.ROOT);
            } else {
                auditChainValid.set(false);
            }
            return entry;
        }
    }

    private String hubOrigin() {
        return "yunqisentinel://" + hubIdentity.keyId();
    }

    private static void requireRole(HubModels.AuthPrincipal caller, GovernanceRole minRole) {
        if (caller == null) {
            throw HubException.unauthorized("Authentication required");
        }
        if (!caller.role().isAtLeast(minRole)) {
            throw HubException.forbidden("Insufficient governance role: requires " + minRole + ", caller has " + caller.role());
        }
    }

    private static String generateAppealToken() {
        StringBuilder sb = new StringBuilder("YS-APL-");
        for (int i = 0; i < 12; i++) {
            sb.append(APPEAL_TOKEN_ALPHABET[SECURE_RANDOM.nextInt(APPEAL_TOKEN_ALPHABET.length)]);
        }
        return sb.toString();
    }

    private static boolean isAppealPendingStatus(String status) {
        if (status == null) {
            return false;
        }
        String u = status.trim().toUpperCase(Locale.ROOT);
        return u.equals("OPEN") || u.equals("PENDING") || u.equals("APPEALED") || u.equals("UNDER_REVIEW");
    }

    private static IpCategory parseIpCategoryOrDefault(String raw, IpCategory fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return IpCategory.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private static String normalizeUuid(String raw) {
        String clean = raw.trim().toLowerCase(Locale.ROOT);
        if (clean.length() == 32 && clean.indexOf('-') < 0) {
            return clean.substring(0, 8) + "-"
                    + clean.substring(8, 12) + "-"
                    + clean.substring(12, 16) + "-"
                    + clean.substring(16, 20) + "-"
                    + clean.substring(20);
        }
        return clean;
    }

    private static String firstNonBlank(String a, String b, String fallback) {
        if (a != null && !a.isBlank()) {
            return a.trim();
        }
        if (b != null && !b.isBlank()) {
            return b.trim();
        }
        return fallback;
    }

    private static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }

    private static long nowEpochSec() {
        return Instant.now().getEpochSecond();
    }

    @Override
    public void close() {
        try {
            sseBroker.close();
        } finally {
            try {
                ipIntelService.close();
            } finally {
                db.close();
            }
        }
    }
}
