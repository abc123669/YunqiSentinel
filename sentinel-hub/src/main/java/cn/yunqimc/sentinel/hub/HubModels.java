package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.AuditLogEntry;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.GovernanceRole;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.ReviewVote;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.risk.CircuitBreakerVerdict;

import java.util.List;

/**
 * Exact REST &amp; SSE DTO contracts aligned 1:1 with {@code webui/src/types/api.ts}
 * and {@code sentinel-api} records.
 */
public final class HubModels {
    private HubModels() {}

    public enum AuthKind {
        BEARER_TOKEN,
        ED25519_SERVER
    }

    /**
     * Authenticated caller identity resolved from either Bearer token or Ed25519 signed request headers.
     */
    public record AuthPrincipal(
            AuthKind kind,
            GovernanceRole role,
            String actorKeyId,
            String clusterId,
            String displayName,
            ServerNodeInfo serverNode
    ) {}

    /**
     * First-run bootstrap credentials persisted hashed in DB and shown once on stdout / credentials file.
     */
    public record BootstrapCredentials(
            String hubKeyId,
            String hubPublicKeyBase64,
            String ownerToken,
            String reviewerToken,
            String initialEnrollmentToken,
            String initialServerName,
            String initialClusterId
    ) {}

    /**
     * Internal DB record for an API bearer token.
     */
    public record ApiTokenRecord(
            String tokenHash,
            GovernanceRole role,
            String actorKeyId,
            String clusterId,
            String displayName,
            long createdAtEpochSec
    ) {}

    /**
     * Internal DB record for a single-use server enrollment invite token.
     */
    public record EnrollmentTokenRecord(
            String tokenHash,
            String serverName,
            String operatorClusterId,
            GovernanceRole role,
            boolean used,
            long expiresAtEpochSec,
            long createdAtEpochSec
    ) {}

    /**
     * Internal DB record augmenting {@link ServerNodeInfo} with governance counters.
     */
    public record ServerRecord(
            ServerNodeInfo info,
            int upheldAppeals,
            int overturnedAppeals,
            int totalAdjudicated,
            int rejectedReports,
            int totalReports,
            double slashFactor,
            GovernanceRole role
    ) {}

    /**
     * Internal DB record augmenting {@link FederationReport} with its private appeal token,
     * credibility snapshot, sticky Steward-escalation requirement, and pre-appeal status.
     */
    public record ReportRecord(
            FederationReport report,
            String appealToken,
            double serverCredibilityAtTime,
            boolean requiresSteward,
            ReportStatus priorStatus
    ) {
        public ReportRecord(
                FederationReport report,
                String appealToken,
                double serverCredibilityAtTime
        ) {
            this(
                    report,
                    appealToken,
                    serverCredibilityAtTime,
                    report != null && (report.targetIsPrivileged() || report.status() == ReportStatus.ESCALATED_STEWARD),
                    null
            );
        }
    }

    // ---- Health & Auth Responses ----

    public record HubHealthResponse(
            String status,
            String version,
            String hubKeyId,
            String hubName,
            String hubPublicKeyBase64,
            long treeSize,
            String rootHashHex,
            int connectedServers,
            int openReports,
            int pendingAppeals,
            int ipdbLoadedRanges,
            long uptimeSec
    ) {}

    public record AuthVerifyResponse(
            GovernanceRole role,
            String actorKeyId,
            String displayName,
            String clusterId
    ) {}

    // ---- Server Enrollment & Registration ----

    public record ServerInviteRequest(
            String serverName,
            String operatorClusterId,
            GovernanceRole role
    ) {}

    public record ServerInviteResponse(
            String enrollmentToken,
            String oneLineJoinCommand,
            String hubUrl
    ) {}

    public record ServerRegisterRequest(
            String enrollmentToken,
            String keyId,
            String serverName,
            String operatorClusterId,
            String publicKeyBase64,
            String platform,
            String platformVersion,
            String pluginVersion,
            Long proofTimestampSec,
            String proofSignature
    ) {}

    public record ServerRegisterResponse(
            ServerNodeInfo server,
            String hubKeyId,
            String hubName,
            String hubPublicKeyBase64,
            SignedTreeHead sth
    ) {}

    // ---- Reports, Evidence & Quorum Voting ----

    public record ReportSubmissionRequest(
            String reportId,
            PlayerIdentity reporter,
            PlayerIdentity target,
            Boolean targetIsPrivileged,
            String targetAffiliationClusterId,
            Boolean rivalCluster,
            IncidentCategory category,
            Severity severity,
            EvidenceTier evidenceTier,
            String reason,
            EvidenceBundle bundle
    ) {}

    public record ReportSubmissionResponse(
            FederationReport report,
            String appealToken,
            EvidenceBundleCrypto.VerificationResult verification,
            boolean escalatedToSteward
    ) {}

    public record ReportDetailResponse(
            FederationReport report,
            EvidenceBundle bundle,
            List<ReviewVote> votes,
            EvidenceBundleCrypto.VerificationResult verification
    ) {}

    public record VoteSubmissionRequest(
            String decision,
            Severity recommendedSeverity,
            EvidenceTier verifiedTier,
            String rationale
    ) {}

    public record VoteSubmissionResponse(
            ReviewVote vote,
            FederationReport report
    ) {}

    // ---- Player Risk & Punishments ----

    public record PlayerRiskLookupResponse(
            RiskProfile profile,
            List<FederationReport> reports,
            List<PunishmentSyncEvent> punishments
    ) {}

    public record PunishmentPublishRequest(
            String eventId,
            String serverKeyId,
            String operatorClusterId,
            PlayerIdentity target,
            EnforcementAction action,
            String reason,
            String bundleSha256,
            Long issuedAtEpochSec,
            Long expiresAtEpochSec,
            String signature
    ) {
        public PunishmentPublishRequest(
                String eventId,
                PlayerIdentity target,
                EnforcementAction action,
                String reason,
                String bundleSha256,
                Long expiresAtEpochSec,
                String signature
        ) {
            this(eventId, null, null, target, action, reason, bundleSha256, null, expiresAtEpochSec, signature);
        }
    }

    public record PunishmentRevokeRequest(
            String reason
    ) {}

    // ---- Appeals ----

    public record AppealSubmitRequest(
            String reportId,
            String appealToken,
            String statement
    ) {}

    public record AppealResolveRequest(
            String decision,
            String verdictNote
    ) {}

    public record AppealResolveResponse(
            AppealCase appeal,
            FederationReport report,
            CircuitBreakerVerdict circuitBreaker
    ) {}

    // ---- Anomalies & Evasion Telemetry ----

    public record AnomalySubmitRequest(
            AnomalyAlert alert,
            EvidenceBundle bundle
    ) {}

    public record EvasionTelemetryRequest(
            String ipToken,
            String canonicalPlayerKey,
            Integer asn,
            String asnCategory,
            String clientSig,
            Long seenAtEpochSec,
            Long epochId,
            String prefixTokenHex,
            Boolean sharedNetwork,
            String rawIp,
            String ip
    ) {
        public EvasionTelemetryRequest(
                String ipToken,
                String canonicalPlayerKey,
                Integer asn,
                String asnCategory,
                String clientSig,
                Long seenAtEpochSec,
                String rawIp,
                String ip
        ) {
            this(ipToken, canonicalPlayerKey, asn, asnCategory, clientSig, seenAtEpochSec, null, null, null, rawIp, ip);
        }
    }

    public record EvasionTelemetryResponse(
            boolean accepted,
            int purgedExpired,
            int correlatedAccounts
    ) {}

    // ---- IPDB Feeds ----

    public record IpFeedInfo(
            String id,
            String name,
            String category,
            String url,
            int entries,
            String status,
            Long lastUpdatedEpochSec,
            String error
    ) {}

    public record IpFeedsResponse(
            int totalEntries,
            int ipv4Entries,
            int ipv6Entries,
            int asnEntries,
            List<IpFeedInfo> feeds
    ) {}

    // ---- Transparency Audit Log ----

    public record AuditEntriesResponse(
            SignedTreeHead sth,
            boolean chainValid,
            List<AuditLogEntry> entries
    ) {}

    public record ConsistencyProofResponse(
            long firstSize,
            String firstRootHashHex,
            long secondSize,
            String secondRootHashHex,
            List<String> proof,
            SignedTreeHead sth
    ) {}

    public record InclusionProofResponse(
            long index,
            long treeSize,
            String leafHashHex,
            String rootHashHex,
            List<String> proof
    ) {}
}
