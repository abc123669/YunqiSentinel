use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---- Core Enums (exact 1:1 with sentinel-api & webui/src/types/api.ts) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityNamespace {
    MojangOnline,
    BedrockXuid,
    OfflineLocal,
}

impl IdentityNamespace {
    pub fn is_federatable(self) -> bool {
        matches!(self, Self::MojangOnline | Self::BedrockXuid)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MojangOnline => "MOJANG_ONLINE",
            Self::BedrockXuid => "BEDROCK_XUID",
            Self::OfflineLocal => "OFFLINE_LOCAL",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MOJANG_ONLINE" => Some(Self::MojangOnline),
            "BEDROCK_XUID" => Some(Self::BedrockXuid),
            "OFFLINE_LOCAL" => Some(Self::OfflineLocal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentCategory {
    GriefMassDestruction,
    TntAbuse,
    NpcEntityStorm,
    AdminPowerAbuse,
    ContainerTheft,
    BanEvasion,
    ExploitCrash,
    CheatCombat,
    CheatXray,
    HarassmentRaid,
    FalseReportAbuse,
    Other,
}

impl IncidentCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GriefMassDestruction => "GRIEF_MASS_DESTRUCTION",
            Self::TntAbuse => "TNT_ABUSE",
            Self::NpcEntityStorm => "NPC_ENTITY_STORM",
            Self::AdminPowerAbuse => "ADMIN_POWER_ABUSE",
            Self::ContainerTheft => "CONTAINER_THEFT",
            Self::BanEvasion => "BAN_EVASION",
            Self::ExploitCrash => "EXPLOIT_CRASH",
            Self::CheatCombat => "CHEAT_COMBAT",
            Self::CheatXray => "CHEAT_XRAY",
            Self::HarassmentRaid => "HARASSMENT_RAID",
            Self::FalseReportAbuse => "FALSE_REPORT_ABUSE",
            Self::Other => "OTHER",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "GRIEF_MASS_DESTRUCTION" => Some(Self::GriefMassDestruction),
            "TNT_ABUSE" => Some(Self::TntAbuse),
            "NPC_ENTITY_STORM" => Some(Self::NpcEntityStorm),
            "ADMIN_POWER_ABUSE" => Some(Self::AdminPowerAbuse),
            "CONTAINER_THEFT" => Some(Self::ContainerTheft),
            "BAN_EVASION" => Some(Self::BanEvasion),
            "EXPLOIT_CRASH" => Some(Self::ExploitCrash),
            "CHEAT_COMBAT" => Some(Self::CheatCombat),
            "CHEAT_XRAY" => Some(Self::CheatXray),
            "HARASSMENT_RAID" => Some(Self::HarassmentRaid),
            "FALSE_REPORT_ABUSE" => Some(Self::FalseReportAbuse),
            "OTHER" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Minor,
    Moderate,
    Severe,
    Critical,
}

impl Severity {
    pub fn rank(self) -> i32 {
        match self {
            Self::Minor => 1,
            Self::Moderate => 2,
            Self::Severe => 3,
            Self::Critical => 4,
        }
    }

    pub fn base_weight(self) -> f64 {
        match self {
            Self::Minor => 8.0,
            Self::Moderate => 18.0,
            Self::Severe => 35.0,
            Self::Critical => 60.0,
        }
    }

    pub fn half_life_days(self) -> f64 {
        match self {
            Self::Minor => 30.0,
            Self::Moderate => 90.0,
            Self::Severe => 180.0,
            Self::Critical => 365.0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minor => "MINOR",
            Self::Moderate => "MODERATE",
            Self::Severe => "SEVERE",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MINOR" => Some(Self::Minor),
            "MODERATE" => Some(Self::Moderate),
            "SEVERE" => Some(Self::Severe),
            "CRITICAL" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceTier {
    #[serde(rename = "E0_ASSERTION")]
    E0Assertion,
    #[serde(rename = "E1_TELEMETRY")]
    E1Telemetry,
    #[serde(rename = "E2_PEER_VERIFIED")]
    E2PeerVerified,
    #[serde(rename = "E3_CORROBORATED")]
    E3Corroborated,
}

impl EvidenceTier {
    pub fn rank(self) -> i32 {
        match self {
            Self::E0Assertion => 0,
            Self::E1Telemetry => 1,
            Self::E2PeerVerified => 2,
            Self::E3Corroborated => 3,
        }
    }

    pub fn weight_multiplier(self) -> f64 {
        match self {
            Self::E0Assertion => 0.0,
            Self::E1Telemetry => 0.45,
            Self::E2PeerVerified => 0.80,
            Self::E3Corroborated => 1.00,
        }
    }

    pub fn is_at_least(self, other: Self) -> bool {
        self.rank() >= other.rank()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::E0Assertion => "E0_ASSERTION",
            Self::E1Telemetry => "E1_TELEMETRY",
            Self::E2PeerVerified => "E2_PEER_VERIFIED",
            Self::E3Corroborated => "E3_CORROBORATED",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "E0_ASSERTION" => Some(Self::E0Assertion),
            "E1_TELEMETRY" => Some(Self::E1Telemetry),
            "E2_PEER_VERIFIED" => Some(Self::E2PeerVerified),
            "E3_CORROBORATED" => Some(Self::E3Corroborated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReportStatus {
    Open,
    UnderReview,
    Confirmed,
    Rejected,
    Appealed,
    Overturned,
    EscalatedSteward,
}

impl ReportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::UnderReview => "UNDER_REVIEW",
            Self::Confirmed => "CONFIRMED",
            Self::Rejected => "REJECTED",
            Self::Appealed => "APPEALED",
            Self::Overturned => "OVERTURNED",
            Self::EscalatedSteward => "ESCALATED_STEWARD",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Some(Self::Open),
            "UNDER_REVIEW" => Some(Self::UnderReview),
            "CONFIRMED" => Some(Self::Confirmed),
            "REJECTED" => Some(Self::Rejected),
            "APPEALED" => Some(Self::Appealed),
            "OVERTURNED" => Some(Self::Overturned),
            "ESCALATED_STEWARD" => Some(Self::EscalatedSteward),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WantedLevel {
    #[serde(rename = "L0_CLEAN")]
    L0Clean,
    #[serde(rename = "L1_ADVISORY")]
    L1Advisory,
    #[serde(rename = "L2_CAUTION")]
    L2Caution,
    #[serde(rename = "L3_WATCHLIST")]
    L3Watchlist,
    #[serde(rename = "L4_WANTED")]
    L4Wanted,
    #[serde(rename = "L5_CRITICAL_THREAT")]
    L5CriticalThreat,
}

impl WantedLevel {
    pub fn level(self) -> i32 {
        match self {
            Self::L0Clean => 0,
            Self::L1Advisory => 1,
            Self::L2Caution => 2,
            Self::L3Watchlist => 3,
            Self::L4Wanted => 4,
            Self::L5CriticalThreat => 5,
        }
    }

    pub fn is_at_least(self, other: Self) -> bool {
        self.level() >= other.level()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::L0Clean => "L0_CLEAN",
            Self::L1Advisory => "L1_ADVISORY",
            Self::L2Caution => "L2_CAUTION",
            Self::L3Watchlist => "L3_WATCHLIST",
            Self::L4Wanted => "L4_WANTED",
            Self::L5CriticalThreat => "L5_CRITICAL_THREAT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnforcementAction {
    None,
    StaffAlert,
    ElevatedMonitor,
    SoftQuarantine,
    TempBan,
    DenyJoin,
    UnbanRevoke,
}

impl EnforcementAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::StaffAlert => "STAFF_ALERT",
            Self::ElevatedMonitor => "ELEVATED_MONITOR",
            Self::SoftQuarantine => "SOFT_QUARANTINE",
            Self::TempBan => "TEMP_BAN",
            Self::DenyJoin => "DENY_JOIN",
            Self::UnbanRevoke => "UNBAN_REVOKE",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "NONE" => Some(Self::None),
            "STAFF_ALERT" => Some(Self::StaffAlert),
            "ELEVATED_MONITOR" => Some(Self::ElevatedMonitor),
            "SOFT_QUARANTINE" => Some(Self::SoftQuarantine),
            "TEMP_BAN" => Some(Self::TempBan),
            "DENY_JOIN" => Some(Self::DenyJoin),
            "UNBAN_REVOKE" => Some(Self::UnbanRevoke),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceRole {
    Owner,
    Steward,
    Reviewer,
    Moderator,
    MemberServer,
    Readonly,
}

impl GovernanceRole {
    pub fn rank(self) -> i32 {
        match self {
            Self::Owner => 5,
            Self::Steward => 4,
            Self::Reviewer => 3,
            Self::Moderator => 2,
            Self::MemberServer => 1,
            Self::Readonly => 0,
        }
    }

    pub fn is_at_least(self, other: Self) -> bool {
        self.rank() >= other.rank()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "OWNER",
            Self::Steward => "STEWARD",
            Self::Reviewer => "REVIEWER",
            Self::Moderator => "MODERATOR",
            Self::MemberServer => "MEMBER_SERVER",
            Self::Readonly => "READONLY",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "OWNER" => Some(Self::Owner),
            "STEWARD" => Some(Self::Steward),
            "REVIEWER" => Some(Self::Reviewer),
            "MODERATOR" => Some(Self::Moderator),
            "MEMBER_SERVER" => Some(Self::MemberServer),
            "READONLY" => Some(Self::Readonly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpCategory {
    Residential = 0,
    MobileCgnat = 1,
    GameAccelerator = 2,
    CnCloudRelay = 3,
    Datacenter = 4,
    Vpn = 5,
    Proxy = 6,
    TorExit = 7,
    MaliciousDrop = 8,
    TrustedCdn = 9,
    PrivateBogon = 10,
    Unknown = 11,
}

impl IpCategory {
    pub const ALL: [Self; 12] = [
        Self::Residential,
        Self::MobileCgnat,
        Self::GameAccelerator,
        Self::CnCloudRelay,
        Self::Datacenter,
        Self::Vpn,
        Self::Proxy,
        Self::TorExit,
        Self::MaliciousDrop,
        Self::TrustedCdn,
        Self::PrivateBogon,
        Self::Unknown,
    ];

    pub fn bit(self) -> u16 {
        1u16 << (self as usize)
    }

    pub fn is_shared_by_default(self) -> bool {
        match self {
            Self::Residential | Self::MaliciousDrop | Self::Unknown => false,
            Self::MobileCgnat
            | Self::GameAccelerator
            | Self::CnCloudRelay
            | Self::Datacenter
            | Self::Vpn
            | Self::Proxy
            | Self::TorExit
            | Self::TrustedCdn
            | Self::PrivateBogon => true,
        }
    }

    pub fn evasion_multiplier(self) -> f64 {
        match self {
            Self::Residential => 1.0,
            Self::MobileCgnat => 0.25,
            Self::GameAccelerator => 0.10,
            Self::CnCloudRelay => 0.12,
            Self::Datacenter => 0.15,
            Self::Vpn => 0.10,
            Self::Proxy => 0.10,
            Self::TorExit => 0.05,
            Self::MaliciousDrop => 0.20,
            Self::TrustedCdn => 0.05,
            Self::PrivateBogon => 0.0,
            Self::Unknown => 0.50,
        }
    }

    pub fn base_risk(self) -> i32 {
        match self {
            Self::Residential => 0,
            Self::MobileCgnat => 5,
            Self::GameAccelerator => 10,
            Self::CnCloudRelay => 15,
            Self::Datacenter => 35,
            Self::Vpn => 45,
            Self::Proxy => 55,
            Self::TorExit => 70,
            Self::MaliciousDrop => 95,
            Self::TrustedCdn => 0,
            Self::PrivateBogon => 0,
            Self::Unknown => 5,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Residential => "RESIDENTIAL",
            Self::MobileCgnat => "MOBILE_CGNAT",
            Self::GameAccelerator => "GAME_ACCELERATOR",
            Self::CnCloudRelay => "CN_CLOUD_RELAY",
            Self::Datacenter => "DATACENTER",
            Self::Vpn => "VPN",
            Self::Proxy => "PROXY",
            Self::TorExit => "TOR_EXIT",
            Self::MaliciousDrop => "MALICIOUS_DROP",
            Self::TrustedCdn => "TRUSTED_CDN",
            Self::PrivateBogon => "PRIVATE_BOGON",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "RESIDENTIAL" => Some(Self::Residential),
            "MOBILE_CGNAT" => Some(Self::MobileCgnat),
            "GAME_ACCELERATOR" => Some(Self::GameAccelerator),
            "CN_CLOUD_RELAY" => Some(Self::CnCloudRelay),
            "DATACENTER" => Some(Self::Datacenter),
            "VPN" => Some(Self::Vpn),
            "PROXY" => Some(Self::Proxy),
            "TOR_EXIT" => Some(Self::TorExit),
            "MALICIOUS_DROP" => Some(Self::MaliciousDrop),
            "TRUSTED_CDN" => Some(Self::TrustedCdn),
            "PRIVATE_BOGON" => Some(Self::PrivateBogon),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

// ---- Core API DTOs ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerIdentity {
    pub namespace: IdentityNamespace,
    pub uuid: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub local_server_id: String,
}

impl PlayerIdentity {
    pub fn normalized(mut self) -> Self {
        self.uuid = self.uuid.trim().to_ascii_lowercase();
        self.username = self.username.trim().to_string();
        self.local_server_id = self.local_server_id.trim().to_string();
        self
    }

    pub fn canonical_key(&self) -> String {
        let uuid = self.uuid.trim().to_ascii_lowercase();
        match self.namespace {
            IdentityNamespace::MojangOnline => format!("mojang:{uuid}"),
            IdentityNamespace::BedrockXuid => format!("xuid:{uuid}"),
            IdentityNamespace::OfflineLocal => {
                format!("offline:{}:{uuid}", self.local_server_id.trim())
            }
        }
    }

    pub fn is_federatable(&self) -> bool {
        self.namespace.is_federatable()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceArtifact {
    pub id: String,
    pub media_type: String,
    #[serde(default)]
    pub sha256_hex: String,
    #[serde(default)]
    pub size_bytes: i64,
    #[serde(default)]
    pub redacted_fields: Vec<String>,
    #[serde(default)]
    pub content_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceBundle {
    #[serde(default)]
    pub bundle_version: String,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default)]
    pub server_key_id: String,
    #[serde(default)]
    pub prev_server_bundle_sha256: String,
    #[serde(default)]
    pub created_at_epoch_sec: i64,
    pub subject: Option<PlayerIdentity>,
    pub category: Option<IncidentCategory>,
    pub proposed_severity: Option<Severity>,
    pub evidence_tier: Option<EvidenceTier>,
    #[serde(default)]
    pub window_start_epoch_sec: i64,
    #[serde(default)]
    pub window_end_epoch_sec: i64,
    #[serde(default)]
    pub target_is_privileged: bool,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub artifacts: Vec<EvidenceArtifact>,
    #[serde(default)]
    pub artifact_merkle_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    pub valid: bool,
    pub reason: String,
    pub bundle_sha256: String,
}

impl VerificationResult {
    pub fn ok(bundle_sha256: String) -> Self {
        Self {
            valid: true,
            reason: "OK".to_string(),
            bundle_sha256,
        }
    }

    pub fn invalid(reason: impl Into<String>, bundle_sha256: impl Into<String>) -> Self {
        Self {
            valid: false,
            reason: reason.into(),
            bundle_sha256: bundle_sha256.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FederationReport {
    pub report_id: String,
    pub server_key_id: String,
    pub operator_cluster_id: String,
    pub reporter: PlayerIdentity,
    pub target: PlayerIdentity,
    pub target_is_privileged: bool,
    pub category: IncidentCategory,
    pub severity: Severity,
    pub evidence_tier: EvidenceTier,
    pub reason: String,
    pub bundle_id: String,
    pub bundle_sha256: String,
    pub status: ReportStatus,
    pub created_at_epoch_sec: i64,
    pub updated_at_epoch_sec: i64,
    pub corroborating_clusters: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewVote {
    pub vote_id: String,
    pub report_id: String,
    pub reviewer_key_id: String,
    pub reviewer_cluster_id: String,
    pub decision: String,
    pub recommended_severity: Severity,
    pub verified_tier: EvidenceTier,
    pub rationale: String,
    pub voted_at_epoch_sec: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskProfile {
    pub identity: PlayerIdentity,
    pub trust_score: f64,
    pub dynamic_risk: f64,
    pub federated_risk: f64,
    pub local_risk: f64,
    pub evasion_risk: f64,
    pub velocity_risk: f64,
    pub wanted_level: WantedLevel,
    pub active_strike_count: i32,
    pub corroborating_clusters: i32,
    pub evaluated_at_epoch_sec: i64,
    pub explanations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PunishmentSyncEvent {
    pub event_id: String,
    pub server_key_id: String,
    pub operator_cluster_id: String,
    pub target: PlayerIdentity,
    pub action: EnforcementAction,
    pub reason: String,
    pub bundle_sha256: String,
    pub issued_at_epoch_sec: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_sec: Option<i64>,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealCase {
    pub appeal_id: String,
    pub report_id: String,
    pub appeal_token: String,
    pub appellant: PlayerIdentity,
    pub statement: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_note: Option<String>,
    pub created_at_epoch_sec: i64,
    pub resolved_at_epoch_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnomalyAlert {
    #[serde(default)]
    pub alert_id: Option<String>,
    #[serde(default)]
    pub server_key_id: String,
    pub actor: Option<PlayerIdentity>,
    #[serde(default)]
    pub actor_is_privileged: bool,
    pub category: Option<IncidentCategory>,
    pub severity: Option<Severity>,
    #[serde(default)]
    pub rate_per_second: f64,
    #[serde(default)]
    pub event_count: i32,
    #[serde(default)]
    pub server_mspt: f64,
    #[serde(default)]
    pub world: String,
    #[serde(default)]
    pub x: i32,
    #[serde(default)]
    pub y: i32,
    #[serde(default)]
    pub z: i32,
    #[serde(default)]
    pub brake_triggered: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub detected_at_epoch_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredAnomalyAlert {
    pub alert_id: String,
    pub server_key_id: String,
    pub actor: PlayerIdentity,
    pub actor_is_privileged: bool,
    pub category: IncidentCategory,
    pub severity: Severity,
    pub rate_per_second: f64,
    pub event_count: i32,
    pub server_mspt: f64,
    pub world: String,
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub brake_triggered: bool,
    pub description: String,
    pub detected_at_epoch_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerNodeInfo {
    pub key_id: String,
    pub server_name: String,
    pub operator_cluster_id: String,
    pub public_key_base64: String,
    pub platform: String,
    pub platform_version: String,
    pub plugin_version: String,
    pub credibility_score: f64,
    pub appeal_survival_rate: f64,
    pub slashed: bool,
    pub steward: bool,
    pub registered_at_epoch_sec: i64,
    pub last_seen_epoch_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedTreeHead {
    pub origin: String,
    pub tree_size: i64,
    pub root_hash_hex: String,
    pub timestamp_epoch_sec: i64,
    pub hub_signature: String,
    pub witness_signatures: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogEntry {
    pub seq: i64,
    pub prev_entry_hash: String,
    pub entry_hash: String,
    pub actor_key_id: String,
    pub event_type: String,
    pub subject_hash: String,
    pub payload_json: String,
    pub timestamp_epoch_sec: i64,
    pub actor_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpRiskVerdict {
    pub normalized_prefix: String,
    pub ipv6: bool,
    pub asn: i32,
    pub asn_org: String,
    pub country_code: String,
    pub categories: Vec<IpCategory>,
    pub risk_score: i32,
    pub shared_network: bool,
    pub evasion_weight_multiplier: f64,
    pub matched_feeds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircuitBreakerVerdict {
    pub triggered: bool,
    pub permanent_revoke: bool,
    pub new_slash_factor: f64,
    pub reason: String,
}

// ---- Internal Auth & Persistence Records ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    BearerToken,
    Ed25519Server,
}

#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub kind: AuthKind,
    pub role: GovernanceRole,
    pub actor_key_id: String,
    pub cluster_id: String,
    pub display_name: String,
    pub server_node: Option<ServerNodeInfo>,
}

#[derive(Debug, Clone)]
pub struct BootstrapCredentials {
    pub hub_key_id: String,
    pub hub_public_key_base64: String,
    pub owner_token: String,
    pub reviewer_token: String,
    pub initial_enrollment_token: String,
    pub initial_server_name: String,
    pub initial_cluster_id: String,
}

#[derive(Debug, Clone)]
pub struct ApiTokenRecord {
    pub token_hash: String,
    pub role: GovernanceRole,
    pub actor_key_id: String,
    pub cluster_id: String,
    pub display_name: String,
    pub created_at_epoch_sec: i64,
}

#[derive(Debug, Clone)]
pub struct EnrollmentTokenRecord {
    pub token_hash: String,
    pub server_name: String,
    pub operator_cluster_id: String,
    pub role: GovernanceRole,
    pub used: bool,
    pub expires_at_epoch_sec: i64,
    pub created_at_epoch_sec: i64,
}

#[derive(Debug, Clone)]
pub struct ServerRecord {
    pub info: ServerNodeInfo,
    pub upheld_appeals: i32,
    pub overturned_appeals: i32,
    pub total_adjudicated: i32,
    pub rejected_reports: i32,
    pub total_reports: i32,
    pub slash_factor: f64,
    pub role: GovernanceRole,
}

#[derive(Debug, Clone)]
pub struct ReportRecord {
    pub report: FederationReport,
    pub appeal_token: String,
    pub server_credibility_at_time: f64,
    pub requires_steward: bool,
    pub prior_status: Option<ReportStatus>,
}

#[derive(Debug, Clone)]
pub struct EvasionSignalRow {
    pub signal_id: String,
    pub server_key_id: String,
    pub ip_token: String,
    pub canonical_player_key: String,
    pub asn: i32,
    pub asn_category: String,
    pub client_sig: String,
    pub seen_at_epoch_sec: i64,
}

// ---- REST Request & Response DTOs ----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubHealthResponse {
    pub status: String,
    pub version: String,
    pub hub_key_id: String,
    pub hub_name: String,
    pub hub_public_key_base64: String,
    pub tree_size: i64,
    pub root_hash_hex: String,
    pub connected_servers: i32,
    pub open_reports: i32,
    pub pending_appeals: i32,
    pub ipdb_loaded_ranges: i32,
    pub uptime_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthVerifyResponse {
    pub role: GovernanceRole,
    pub actor_key_id: String,
    pub display_name: String,
    pub cluster_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerInviteRequest {
    pub server_name: Option<String>,
    pub operator_cluster_id: Option<String>,
    pub role: Option<GovernanceRole>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerInviteResponse {
    pub enrollment_token: String,
    pub one_line_join_command: String,
    pub hub_url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRegisterRequest {
    pub enrollment_token: Option<String>,
    pub key_id: Option<String>,
    pub server_name: Option<String>,
    pub operator_cluster_id: Option<String>,
    pub public_key_base64: Option<String>,
    pub platform: Option<String>,
    pub platform_version: Option<String>,
    pub plugin_version: Option<String>,
    pub proof_timestamp_sec: Option<i64>,
    pub proof_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRegisterResponse {
    pub server: ServerNodeInfo,
    pub hub_key_id: String,
    pub hub_name: String,
    pub hub_public_key_base64: String,
    pub sth: SignedTreeHead,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSubmissionRequest {
    pub report_id: Option<String>,
    pub reporter: Option<PlayerIdentity>,
    pub target: Option<PlayerIdentity>,
    pub target_is_privileged: Option<bool>,
    pub target_affiliation_cluster_id: Option<String>,
    pub rival_cluster: Option<bool>,
    pub category: Option<IncidentCategory>,
    pub severity: Option<Severity>,
    pub evidence_tier: Option<EvidenceTier>,
    pub reason: Option<String>,
    pub bundle: Option<EvidenceBundle>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSubmissionResponse {
    pub report: FederationReport,
    pub appeal_token: String,
    pub verification: VerificationResult,
    pub escalated_to_steward: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDetailResponse {
    pub report: FederationReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<EvidenceBundle>,
    pub votes: Vec<ReviewVote>,
    pub verification: VerificationResult,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteSubmissionRequest {
    pub decision: Option<String>,
    pub recommended_severity: Option<Severity>,
    pub verified_tier: Option<EvidenceTier>,
    pub rationale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteSubmissionResponse {
    pub vote: ReviewVote,
    pub report: FederationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerRiskLookupResponse {
    pub profile: RiskProfile,
    pub reports: Vec<FederationReport>,
    pub punishments: Vec<PunishmentSyncEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelFeedEntry {
    pub identity: PlayerIdentity,
    pub trust_score: f64,
    pub dynamic_risk: f64,
    pub federated_risk: f64,
    pub evasion_risk: f64,
    pub wanted_level: WantedLevel,
    pub active_strike_count: i32,
    pub corroborating_clusters: i32,
    pub evaluated_at_epoch_sec: i64,
    pub explanations: Vec<String>,
    #[serde(default)]
    pub latest_report_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedIntelFeed {
    pub schema_version: i32,
    pub origin: String,
    pub hub_key_id: String,
    pub hub_name: String,
    pub hub_public_key_base64: String,
    pub generated_at_epoch_sec: i64,
    pub expires_at_epoch_sec: i64,
    pub audit_tree_size: i64,
    pub audit_root_hash_hex: String,
    pub entry_count: i32,
    pub entries_sha256: String,
    pub entries: Vec<IntelFeedEntry>,
    pub hub_signature: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PunishmentPublishRequest {
    pub event_id: Option<String>,
    pub server_key_id: Option<String>,
    pub operator_cluster_id: Option<String>,
    pub target: Option<PlayerIdentity>,
    pub action: Option<EnforcementAction>,
    pub reason: Option<String>,
    pub bundle_sha256: Option<String>,
    pub issued_at_epoch_sec: Option<i64>,
    pub expires_at_epoch_sec: Option<i64>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PunishmentRevokeRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealSubmitRequest {
    pub report_id: Option<String>,
    pub appeal_token: Option<String>,
    pub statement: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealResolveRequest {
    pub decision: Option<String>,
    pub verdict_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealResolveResponse {
    pub appeal: AppealCase,
    pub report: FederationReport,
    pub circuit_breaker: CircuitBreakerVerdict,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvasionTelemetryRequest {
    pub ip_token: Option<String>,
    pub canonical_player_key: Option<String>,
    pub asn: Option<i32>,
    pub asn_category: Option<String>,
    pub client_sig: Option<String>,
    pub seen_at_epoch_sec: Option<i64>,
    pub epoch_id: Option<i64>,
    pub prefix_token_hex: Option<String>,
    pub shared_network: Option<bool>,
    pub raw_ip: Option<String>,
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvasionTelemetryResponse {
    pub accepted: bool,
    pub purged_expired: i32,
    pub correlated_accounts: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFeedInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub entries: i32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated_epoch_sec: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFeedsResponse {
    pub total_entries: i32,
    pub ipv4_entries: i32,
    pub ipv6_entries: i32,
    pub asn_entries: i32,
    pub feeds: Vec<IpFeedInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntriesResponse {
    pub sth: SignedTreeHead,
    pub chain_valid: bool,
    pub entries: Vec<AuditLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsistencyProofResponse {
    pub first_size: i64,
    pub first_root_hash_hex: String,
    pub second_size: i64,
    pub second_root_hash_hex: String,
    pub proof: Vec<String>,
    pub sth: SignedTreeHead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionProofResponse {
    pub index: i64,
    pub tree_size: i64,
    pub leaf_hash_hex: String,
    pub root_hash_hex: String,
    pub proof: Vec<String>,
}
