/* Exact 1:1 TypeScript mirrors of sentinel-api Java records & sentinel-hub REST/SSE contracts */

export type IdentityNamespace = 'MOJANG_ONLINE' | 'BEDROCK_XUID' | 'OFFLINE_LOCAL';

export interface PlayerIdentity {
  namespace: IdentityNamespace;
  uuid: string;
  username: string;
  localServerId: string;
}

export type IncidentCategory =
  | 'GRIEF_MASS_DESTRUCTION'
  | 'TNT_ABUSE'
  | 'NPC_ENTITY_STORM'
  | 'ADMIN_POWER_ABUSE'
  | 'CONTAINER_THEFT'
  | 'BAN_EVASION'
  | 'EXPLOIT_CRASH'
  | 'CHEAT_COMBAT'
  | 'CHEAT_XRAY'
  | 'HARASSMENT_RAID'
  | 'FALSE_REPORT_ABUSE'
  | 'OTHER';

export type Severity = 'MINOR' | 'MODERATE' | 'SEVERE' | 'CRITICAL';

export type EvidenceTier =
  | 'E0_ASSERTION'
  | 'E1_TELEMETRY'
  | 'E2_PEER_VERIFIED'
  | 'E3_CORROBORATED';

export type ReportStatus =
  | 'OPEN'
  | 'UNDER_REVIEW'
  | 'CONFIRMED'
  | 'REJECTED'
  | 'APPEALED'
  | 'OVERTURNED'
  | 'ESCALATED_STEWARD';

export type WantedLevel =
  | 'L0_CLEAN'
  | 'L1_ADVISORY'
  | 'L2_CAUTION'
  | 'L3_WATCHLIST'
  | 'L4_WANTED'
  | 'L5_CRITICAL_THREAT';

export type EnforcementAction =
  | 'NONE'
  | 'STAFF_ALERT'
  | 'ELEVATED_MONITOR'
  | 'SOFT_QUARANTINE'
  | 'TEMP_BAN'
  | 'DENY_JOIN'
  | 'UNBAN_REVOKE';

export type GovernanceRole =
  | 'OWNER'
  | 'STEWARD'
  | 'REVIEWER'
  | 'MODERATOR'
  | 'MEMBER_SERVER'
  | 'READONLY';

export type IpCategory =
  | 'RESIDENTIAL'
  | 'MOBILE_CGNAT'
  | 'GAME_ACCELERATOR'
  | 'CN_CLOUD_RELAY'
  | 'DATACENTER'
  | 'VPN'
  | 'PROXY'
  | 'TOR_EXIT'
  | 'MALICIOUS_DROP'
  | 'TRUSTED_CDN'
  | 'PRIVATE_BOGON'
  | 'UNKNOWN';

export interface HubHealthResponse {
  status: string;
  version: string;
  hubKeyId: string;
  hubName: string;
  treeSize: number;
  rootHashHex: string;
  connectedServers: number;
  openReports: number;
  pendingAppeals: number;
  ipdbLoadedRanges: number;
  uptimeSec: number;
}

export interface FederationReport {
  reportId: string;
  serverKeyId: string;
  operatorClusterId: string;
  reporter: PlayerIdentity;
  target: PlayerIdentity;
  targetIsPrivileged: boolean;
  category: IncidentCategory;
  severity: Severity;
  evidenceTier: EvidenceTier;
  reason: string;
  bundleId: string;
  bundleSha256: string;
  status: ReportStatus;
  createdAtEpochSec: number;
  updatedAtEpochSec: number;
  corroboratingClusters: number;
}

export interface EvidenceArtifact {
  id: string;
  mediaType: string;
  sha256Hex: string;
  sizeBytes: number;
  redactedFields: string[];
  contentJson: string;
}

export interface EvidenceBundle {
  bundleVersion: string;
  bundleId: string;
  serverKeyId: string;
  prevServerBundleSha256: string;
  createdAtEpochSec: number;
  subject: PlayerIdentity;
  category: IncidentCategory;
  proposedSeverity: Severity;
  evidenceTier: EvidenceTier;
  windowStartEpochSec: number;
  windowEndEpochSec: number;
  targetIsPrivileged: boolean;
  summary: string;
  artifacts: EvidenceArtifact[];
  artifactMerkleRoot: string;
  serverSignature: string;
}

export interface ReviewVote {
  voteId: string;
  reportId: string;
  reviewerKeyId: string;
  reviewerClusterId: string;
  decision: 'CONFIRM' | 'REJECT' | 'ESCALATE' | string;
  recommendedSeverity: Severity;
  verifiedTier: EvidenceTier;
  rationale: string;
  votedAtEpochSec: number;
  signature: string;
}

export interface ReportDetailResponse {
  report: FederationReport;
  bundle: EvidenceBundle | null;
  votes: ReviewVote[];
  verification: {
    valid: boolean;
    reason: string;
    bundleSha256: string;
  };
}

export interface VoteSubmissionRequest {
  decision: 'CONFIRM' | 'REJECT' | 'ESCALATE';
  recommendedSeverity: Severity;
  verifiedTier: EvidenceTier;
  rationale: string;
}

export interface RiskProfile {
  identity: PlayerIdentity;
  trustScore: number;
  dynamicRisk: number;
  federatedRisk: number;
  localRisk: number;
  evasionRisk: number;
  velocityRisk: number;
  wantedLevel: WantedLevel;
  activeStrikeCount: number;
  corroboratingClusters: number;
  evaluatedAtEpochSec: number;
  explanations: string[];
}

export interface PunishmentSyncEvent {
  eventId: string;
  serverKeyId: string;
  operatorClusterId: string;
  target: PlayerIdentity;
  action: EnforcementAction;
  reason: string;
  bundleSha256: string;
  issuedAtEpochSec: number;
  expiresAtEpochSec?: number | null;
  revoked: boolean;
  revokedReason?: string | null;
  signature: string;
}

export interface PlayerRiskLookupResponse {
  profile: RiskProfile;
  reports: FederationReport[];
  punishments: PunishmentSyncEvent[];
}

export interface AppealCase {
  appealId: string;
  reportId: string;
  appealToken: string;
  appellant: PlayerIdentity;
  statement: string;
  status: string;
  reviewerKeyId?: string | null;
  verdictNote?: string | null;
  createdAtEpochSec: number;
  resolvedAtEpochSec: number;
}

export interface AppealSubmitRequest {
  reportId: string;
  appealToken: string;
  statement: string;
}

export interface AppealResolveRequest {
  decision: 'OVERTURN' | 'UPHOLD';
  verdictNote: string;
}

export interface IpRiskVerdict {
  normalizedPrefix: string;
  ipv6: boolean;
  asn: number;
  asnOrg: string;
  countryCode: string;
  categories: IpCategory[];
  riskScore: number;
  sharedNetwork: boolean;
  evasionWeightMultiplier: number;
  matchedFeeds: string[];
}

export interface IpFeedInfo {
  id?: string;
  name: string;
  category?: string;
  url?: string;
  source?: string;
  entries?: number;
  count?: number;
  ipv4Count?: number;
  ipv6Count?: number;
  status?: string;
  lastUpdatedEpochSec?: number;
  error?: string | null;
}

export interface IpFeedsResponse {
  totalEntries: number;
  ipv4Entries: number;
  ipv6Entries: number;
  asnEntries: number;
  feeds: IpFeedInfo[];
}

export interface ServerNodeInfo {
  keyId: string;
  serverName: string;
  operatorClusterId: string;
  publicKeyBase64: string;
  platform: string;
  platformVersion: string;
  pluginVersion: string;
  credibilityScore: number;
  appealSurvivalRate: number;
  slashed: boolean;
  steward: boolean;
  registeredAtEpochSec: number;
  lastSeenEpochSec: number;
}

export interface ServerInviteRequest {
  serverName: string;
  operatorClusterId: string;
  role: GovernanceRole;
}

export interface ServerInviteResponse {
  enrollmentToken: string;
  oneLineJoinCommand: string;
  hubUrl: string;
}

export interface SignedTreeHead {
  origin: string;
  treeSize: number;
  rootHashHex: string;
  timestampEpochSec: number;
  hubSignature: string;
  witnessSignatures: Record<string, string>;
}

export interface AuditLogEntry {
  seq: number;
  prevEntryHash: string;
  entryHash: string;
  actorKeyId: string;
  eventType: string;
  subjectHash: string;
  payloadJson: string;
  timestampEpochSec: number;
  actorSignature: string;
}

export interface AuditEntriesResponse {
  sth: SignedTreeHead | null;
  chainValid: boolean;
  entries: AuditLogEntry[];
}

export interface AuthVerifyResponse {
  role: GovernanceRole;
  actorKeyId: string;
  displayName: string;
}

export type SseEventType =
  | 'REPORT_CREATED'
  | 'REVIEW_VOTED'
  | 'APPEAL_UPDATED'
  | 'PUNISHMENT_SYNCED'
  | 'ANOMALY_ALERT'
  | 'SERVER_REGISTERED';

export interface LiveSecurityEvent {
  id: string;
  type: SseEventType | string;
  receivedAtMs: number;
  payload: Record<string, unknown>;
}
