pub mod schema;

use crate::config::HubConfig;
use crate::crypto::constant_time_eq_str;
use crate::error::{HubError, HubResult};
use crate::models::{
    ApiTokenRecord, AppealCase, AuditLogEntry, EnforcementAction, EnrollmentTokenRecord,
    EvidenceBundle, EvidenceTier, EvasionSignalRow, FederationReport, GovernanceRole,
    IncidentCategory, PlayerIdentity, PunishmentSyncEvent, ReportRecord, ReportStatus, ReviewVote,
    ServerNodeInfo, ServerRecord, Severity, StoredAnomalyAlert,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Row, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;
use tracing::warn;

enum DbBackend {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

pub struct HubDatabase {
    backend: DbBackend,
}

macro_rules! on_db {
    ($self:expr, |$pool:ident, $q:ident| $body:expr) => {
        match &$self.backend {
            DbBackend::Sqlite($pool) => {
                let $q = |s: &str| s.to_string();
                $body
            }
            DbBackend::Postgres($pool) => {
                let $q = |s: &str| to_pg_placeholders(s);
                $body
            }
        }
    };
}

impl HubDatabase {
    pub async fn connect(config: &HubConfig) -> Result<Self, String> {
        let backend = if config.is_postgres() {
            let raw = config
                .db_url
                .strip_prefix("jdbc:")
                .unwrap_or(&config.db_url);
            let mut opts = PgConnectOptions::from_str(raw)
                .map_err(|e| format!("Invalid PostgreSQL dbUrl: {e}"))?;
            if !config.db_user.is_empty() {
                opts = opts.username(&config.db_user);
            }
            if !config.db_password.is_empty() {
                opts = opts.password(&config.db_password);
            }
            let pool = PgPoolOptions::new()
                .max_connections(16)
                .min_connections(2)
                .acquire_timeout(Duration::from_secs(15))
                .connect_with(opts)
                .await
                .map_err(|e| format!("Failed connecting to PostgreSQL: {e}"))?;
            DbBackend::Postgres(pool)
        } else {
            let file_part = extract_sqlite_path(&config.db_url);
            let mut opts = if file_part == ":memory:" {
                SqliteConnectOptions::from_str("sqlite::memory:")
                    .map_err(|e| format!("Invalid sqlite memory URL: {e}"))?
            } else {
                if let Some(parent) = Path::new(&file_part).parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = fs::create_dir_all(parent);
                }
                SqliteConnectOptions::new()
                    .filename(&file_part)
                    .create_if_missing(true)
            };
            opts = opts
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .busy_timeout(Duration::from_millis(5000))
                .foreign_keys(true)
                // Keep SQLite page cache strictly bounded (~2 MiB) & avoid huge mmap RSS on 1GB VPS
                .pragma("cache_size", "-2000")
                .pragma("mmap_size", "0")
                .pragma("temp_store", "MEMORY");

            // Single serialized connection eliminates SQLITE_BUSY write contention while WAL allows readers.
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .min_connections(1)
                .acquire_timeout(Duration::from_secs(15))
                .connect_with(opts)
                .await
                .map_err(|e| format!("Failed connecting to SQLite ({file_part}): {e}"))?;
            DbBackend::Sqlite(pool)
        };

        let db = Self { backend };
        db.initialize_schema().await?;
        Ok(db)
    }

    async fn initialize_schema(&self) -> Result<(), String> {
        on_db!(self, |pool, _q| {
            for stmt in schema::SCHEMA_TABLES {
                sqlx::query(stmt)
                    .execute(pool)
                    .await
                    .map_err(|e| format!("Failed initializing schema table: {e}"))?;
            }
            for mig in schema::SCHEMA_MIGRATIONS {
                let _ = sqlx::query(mig).execute(pool).await;
            }
            for idx in schema::SCHEMA_INDEXES {
                sqlx::query(idx)
                    .execute(pool)
                    .await
                    .map_err(|e| format!("Failed creating index: {e}"))?;
            }
            Ok(())
        })
    }

    // ---- API Tokens ----

    pub async fn insert_api_token(&self, token: &ApiTokenRecord) -> HubResult<()> {
        let sql = "INSERT INTO api_tokens (token_hash, role, actor_key_id, cluster_id, display_name, created_at) \
                   VALUES (?, ?, ?, ?, ?, ?) \
                   ON CONFLICT(token_hash) DO UPDATE SET \
                       role = excluded.role, \
                       actor_key_id = excluded.actor_key_id, \
                       cluster_id = excluded.cluster_id, \
                       display_name = excluded.display_name";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&token.token_hash)
                .bind(token.role.as_str())
                .bind(&token.actor_key_id)
                .bind(&token.cluster_id)
                .bind(&token.display_name)
                .bind(token.created_at_epoch_sec)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn find_api_token_by_hash(
        &self,
        token_hash: &str,
    ) -> HubResult<Option<ApiTokenRecord>> {
        let sql = "SELECT token_hash, role, actor_key_id, cluster_id, display_name, created_at \
                   FROM api_tokens WHERE token_hash = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(token_hash)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            let Some(r) = row else {
                return Ok(None);
            };
            let role_s: String = r.try_get(1).map_err(db_err)?;
            Ok(Some(ApiTokenRecord {
                token_hash: r.try_get(0).map_err(db_err)?,
                role: GovernanceRole::from_str_opt(&role_s).unwrap_or(GovernanceRole::Readonly),
                actor_key_id: r.try_get(2).map_err(db_err)?,
                cluster_id: r.try_get(3).map_err(db_err)?,
                display_name: r.try_get(4).map_err(db_err)?,
                created_at_epoch_sec: r.try_get(5).map_err(db_err)?,
            }))
        })
    }

    pub async fn count_api_tokens(&self) -> HubResult<i32> {
        self.query_single_count("SELECT COUNT(*) FROM api_tokens")
            .await
    }

    pub async fn find_all_api_token_roles(&self) -> HubResult<HashMap<String, GovernanceRole>> {
        let sql = "SELECT actor_key_id, role FROM api_tokens";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql)).fetch_all(pool).await.map_err(db_err)?;
            let mut out: HashMap<String, GovernanceRole> = HashMap::new();
            for r in rows {
                let actor: String = r.try_get(0).map_err(db_err)?;
                let role_s: String = r.try_get(1).map_err(db_err)?;
                let role = GovernanceRole::from_str_opt(&role_s).unwrap_or(GovernanceRole::Readonly);
                out.entry(actor)
                    .and_modify(|cur| {
                        if role.rank() > cur.rank() {
                            *cur = role;
                        }
                    })
                    .or_insert(role);
            }
            Ok(out)
        })
    }

    // ---- Enrollment Tokens ----

    pub async fn peek_valid_enrollment_token(
        &self,
        token_hash: &str,
        now_epoch_sec: i64,
    ) -> HubResult<Option<EnrollmentTokenRecord>> {
        let sql = "SELECT token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at \
                   FROM enrollment_tokens WHERE token_hash = ? AND used = 0 AND expires_at >= ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(token_hash)
                .bind(now_epoch_sec)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            let Some(r) = row else {
                return Ok(None);
            };
            let role_s: String = r.try_get(3).map_err(db_err)?;
            let used: i32 = r.try_get(4).map_err(db_err)?;
            Ok(Some(EnrollmentTokenRecord {
                token_hash: r.try_get(0).map_err(db_err)?,
                server_name: r.try_get(1).map_err(db_err)?,
                operator_cluster_id: r.try_get(2).map_err(db_err)?,
                role: GovernanceRole::from_str_opt(&role_s).unwrap_or(GovernanceRole::MemberServer),
                used: used != 0,
                expires_at_epoch_sec: r.try_get(5).map_err(db_err)?,
                created_at_epoch_sec: r.try_get(6).map_err(db_err)?,
            }))
        })
    }

    pub async fn insert_enrollment_token(&self, token: &EnrollmentTokenRecord) -> HubResult<()> {
        let sql = "INSERT INTO enrollment_tokens \
                   (token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at) \
                   VALUES (?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&token.token_hash)
                .bind(&token.server_name)
                .bind(&token.operator_cluster_id)
                .bind(token.role.as_str())
                .bind(if token.used { 1i32 } else { 0i32 })
                .bind(token.expires_at_epoch_sec)
                .bind(token.created_at_epoch_sec)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn consume_enrollment_token(
        &self,
        token_hash: &str,
        now_epoch_sec: i64,
    ) -> HubResult<Option<EnrollmentTokenRecord>> {
        let select_sql = "SELECT token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at \
                          FROM enrollment_tokens WHERE token_hash = ?";
        let update_sql = "UPDATE enrollment_tokens SET used = 1 \
                          WHERE token_hash = ? AND used = 0 AND expires_at >= ?";
        on_db!(self, |pool, q| {
            let mut tx = pool.begin().await.map_err(db_err)?;
            let row = sqlx::query(&q(select_sql))
                .bind(token_hash)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
            let Some(r) = row else {
                tx.rollback().await.ok();
                return Ok(None);
            };
            let role_s: String = r.try_get(3).map_err(db_err)?;
            let used: i32 = r.try_get(4).map_err(db_err)?;
            let expires_at: i64 = r.try_get(5).map_err(db_err)?;
            if used != 0 || expires_at < now_epoch_sec {
                tx.rollback().await.ok();
                return Ok(None);
            }
            let res = sqlx::query(&q(update_sql))
                .bind(token_hash)
                .bind(now_epoch_sec)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            if res.rows_affected() != 1 {
                tx.rollback().await.ok();
                return Ok(None);
            }
            let rec = EnrollmentTokenRecord {
                token_hash: r.try_get(0).map_err(db_err)?,
                server_name: r.try_get(1).map_err(db_err)?,
                operator_cluster_id: r.try_get(2).map_err(db_err)?,
                role: GovernanceRole::from_str_opt(&role_s).unwrap_or(GovernanceRole::MemberServer),
                used: true,
                expires_at_epoch_sec: expires_at,
                created_at_epoch_sec: r.try_get(6).map_err(db_err)?,
            };
            tx.commit().await.map_err(db_err)?;
            Ok(Some(rec))
        })
    }

    // ---- Servers ----

    pub async fn upsert_server(&self, rec: &ServerRecord) -> HubResult<()> {
        let info = &rec.info;
        let sql = "INSERT INTO servers ( \
                       key_id, server_name, operator_cluster_id, public_key_base64, \
                       platform, platform_version, plugin_version, \
                       credibility_score, appeal_survival_rate, slashed, steward, \
                       registered_at, last_seen_at, \
                       upheld_appeals, overturned_appeals, total_adjudicated, \
                       rejected_reports, total_reports, slash_factor, role \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                   ON CONFLICT(key_id) DO UPDATE SET \
                       server_name = excluded.server_name, \
                       operator_cluster_id = excluded.operator_cluster_id, \
                       public_key_base64 = excluded.public_key_base64, \
                       platform = excluded.platform, \
                       platform_version = excluded.platform_version, \
                       plugin_version = excluded.plugin_version, \
                       credibility_score = excluded.credibility_score, \
                       appeal_survival_rate = excluded.appeal_survival_rate, \
                       slashed = excluded.slashed, \
                       steward = excluded.steward, \
                       last_seen_at = excluded.last_seen_at, \
                       upheld_appeals = excluded.upheld_appeals, \
                       overturned_appeals = excluded.overturned_appeals, \
                       total_adjudicated = excluded.total_adjudicated, \
                       rejected_reports = excluded.rejected_reports, \
                       total_reports = excluded.total_reports, \
                       slash_factor = excluded.slash_factor, \
                       role = excluded.role";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&info.key_id)
                .bind(&info.server_name)
                .bind(&info.operator_cluster_id)
                .bind(&info.public_key_base64)
                .bind(&info.platform)
                .bind(&info.platform_version)
                .bind(&info.plugin_version)
                .bind(info.credibility_score)
                .bind(info.appeal_survival_rate)
                .bind(if info.slashed { 1i32 } else { 0i32 })
                .bind(if info.steward { 1i32 } else { 0i32 })
                .bind(info.registered_at_epoch_sec)
                .bind(info.last_seen_epoch_sec)
                .bind(rec.upheld_appeals)
                .bind(rec.overturned_appeals)
                .bind(rec.total_adjudicated)
                .bind(rec.rejected_reports)
                .bind(rec.total_reports)
                .bind(rec.slash_factor)
                .bind(rec.role.as_str())
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn find_server_by_key_id(&self, key_id: &str) -> HubResult<Option<ServerRecord>> {
        let sql = "SELECT key_id, server_name, operator_cluster_id, public_key_base64, \
                          platform, platform_version, plugin_version, \
                          credibility_score, appeal_survival_rate, slashed, steward, \
                          registered_at, last_seen_at, \
                          upheld_appeals, overturned_appeals, total_adjudicated, \
                          rejected_reports, total_reports, slash_factor, role \
                   FROM servers WHERE key_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(key_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            row.map(read_server_row).transpose()
        })
    }

    pub async fn list_server_records(&self) -> HubResult<Vec<ServerRecord>> {
        let sql = "SELECT key_id, server_name, operator_cluster_id, public_key_base64, \
                          platform, platform_version, plugin_version, \
                          credibility_score, appeal_survival_rate, slashed, steward, \
                          registered_at, last_seen_at, \
                          upheld_appeals, overturned_appeals, total_adjudicated, \
                          rejected_reports, total_reports, slash_factor, role \
                   FROM servers ORDER BY registered_at DESC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql)).fetch_all(pool).await.map_err(db_err)?;
            rows.into_iter().map(read_server_row).collect()
        })
    }

    pub async fn update_server_last_seen(&self, key_id: &str, last_seen_epoch_sec: i64) {
        let sql = "UPDATE servers SET last_seen_at = ? WHERE key_id = ?";
        let res: Result<(), sqlx::Error> = on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(last_seen_epoch_sec)
                .bind(key_id)
                .execute(pool)
                .await
                .map(|_| ())
        });
        if let Err(e) = res {
            warn!("Failed updating last_seen_at for {key_id}: {e}");
        }
    }

    pub async fn count_servers(&self) -> HubResult<i32> {
        self.query_single_count("SELECT COUNT(*) FROM servers").await
    }

    // ---- Evidence Bundles ----

    pub async fn insert_evidence_bundle(
        &self,
        bundle_id: &str,
        bundle_sha256: &str,
        server_key_id: &str,
        bundle: &EvidenceBundle,
        verified: bool,
        created_at_epoch_sec: i64,
    ) -> HubResult<()> {
        let check_sql =
            "SELECT server_key_id, bundle_sha256 FROM evidence_bundles WHERE bundle_id = ?";
        let insert_sql = "INSERT INTO evidence_bundles \
                          (bundle_id, bundle_sha256, server_key_id, bundle_json, verified, created_at) \
                          VALUES (?, ?, ?, ?, ?, ?)";
        let bundle_json = serde_json::to_string(bundle)
            .map_err(|e| HubError::internal(format!("Failed serializing bundle: {e}")))?;

        on_db!(self, |pool, q| {
            if let Some(row) = sqlx::query(&q(check_sql))
                .bind(bundle_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?
            {
                let existing_owner: String = row.try_get(0).map_err(db_err)?;
                let existing_sha: String = row.try_get(1).map_err(db_err)?;
                if existing_owner != server_key_id
                    || !constant_time_eq_str(&existing_sha, bundle_sha256)
                {
                    return Err(HubError::conflict(
                        "Bundle ID already exists with different content/owner",
                    ));
                }
                return Ok(());
            }

            let res = sqlx::query(&q(insert_sql))
                .bind(bundle_id)
                .bind(bundle_sha256)
                .bind(server_key_id)
                .bind(&bundle_json)
                .bind(if verified { 1i32 } else { 0i32 })
                .bind(created_at_epoch_sec)
                .execute(pool)
                .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(HubError::conflict(
                    "Bundle ID already exists with different content/owner",
                )),
                Err(e) => Err(db_err(e)),
            }
        })
    }

    pub async fn find_evidence_bundle_by_id(
        &self,
        bundle_id: &str,
    ) -> HubResult<Option<EvidenceBundle>> {
        if bundle_id.trim().is_empty() {
            return Ok(None);
        }
        let sql = "SELECT bundle_json FROM evidence_bundles WHERE bundle_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(bundle_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            let Some(r) = row else {
                return Ok(None);
            };
            let json: String = r.try_get(0).map_err(db_err)?;
            let parsed = serde_json::from_str(&json)
                .map_err(|e| HubError::internal(format!("Corrupted bundle JSON: {e}")))?;
            Ok(Some(parsed))
        })
    }

    // ---- Reports ----

    pub async fn insert_report(&self, rec: &ReportRecord) -> HubResult<()> {
        let r = &rec.report;
        let reporter_json = serde_json::to_string(&r.reporter)
            .map_err(|e| HubError::internal(format!("Serialize reporter: {e}")))?;
        let target_json = serde_json::to_string(&r.target)
            .map_err(|e| HubError::internal(format!("Serialize target: {e}")))?;
        let target_uuid = r.target.uuid.to_ascii_lowercase();
        let canonical_key = r.target.canonical_key();
        let prior_str = rec.prior_status.map(|s| s.as_str().to_string());

        let sql = "INSERT INTO reports ( \
                       report_id, server_key_id, operator_cluster_id, \
                       reporter_json, target_json, target_uuid, target_username, target_canonical_key, \
                       target_is_privileged, category, severity, evidence_tier, reason, \
                       bundle_id, bundle_sha256, status, appeal_token, \
                       created_at, updated_at, corroborating_clusters, server_credibility_at_time, \
                       requires_steward, prior_status \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            let res = sqlx::query(&q(sql))
                .bind(&r.report_id)
                .bind(&r.server_key_id)
                .bind(&r.operator_cluster_id)
                .bind(&reporter_json)
                .bind(&target_json)
                .bind(&target_uuid)
                .bind(&r.target.username)
                .bind(&canonical_key)
                .bind(if r.target_is_privileged { 1i32 } else { 0i32 })
                .bind(r.category.as_str())
                .bind(r.severity.as_str())
                .bind(r.evidence_tier.as_str())
                .bind(&r.reason)
                .bind(&r.bundle_id)
                .bind(&r.bundle_sha256)
                .bind(r.status.as_str())
                .bind(&rec.appeal_token)
                .bind(r.created_at_epoch_sec)
                .bind(r.updated_at_epoch_sec)
                .bind(r.corroborating_clusters)
                .bind(rec.server_credibility_at_time)
                .bind(if rec.requires_steward { 1i32 } else { 0i32 })
                .bind(&prior_str)
                .execute(pool)
                .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => {
                    Err(HubError::conflict(format!("Duplicate reportId: {}", r.report_id)))
                }
                Err(e) => Err(db_err(e)),
            }
        })
    }

    pub async fn find_report_by_id(&self, report_id: &str) -> HubResult<Option<ReportRecord>> {
        let sql = "SELECT report_id, server_key_id, operator_cluster_id, \
                          reporter_json, target_json, target_is_privileged, \
                          category, severity, evidence_tier, reason, \
                          bundle_id, bundle_sha256, status, appeal_token, \
                          created_at, updated_at, corroborating_clusters, server_credibility_at_time, \
                          requires_steward, prior_status \
                   FROM reports WHERE report_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(report_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            row.map(read_report_row).transpose()
        })
    }

    pub async fn list_reports(
        &self,
        status_filter: Option<ReportStatus>,
        target_filter: Option<&str>,
        limit: i32,
    ) -> HubResult<Vec<FederationReport>> {
        let clamped = limit.clamp(1, 500) as i64;
        let mut sql = String::from(
            "SELECT report_id, server_key_id, operator_cluster_id, \
                    reporter_json, target_json, target_is_privileged, \
                    category, severity, evidence_tier, reason, \
                    bundle_id, bundle_sha256, status, appeal_token, \
                    created_at, updated_at, corroborating_clusters, server_credibility_at_time, \
                    requires_steward, prior_status \
             FROM reports WHERE 1=1",
        );
        let status_s = status_filter.map(|s| s.as_str().to_string());
        if status_s.is_some() {
            sql.push_str(" AND status = ?");
        }
        let target_norm = target_filter
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty());
        let target_nodash = target_norm.as_ref().map(|t| t.replace('-', ""));
        if target_norm.is_some() {
            sql.push_str(
                " AND (LOWER(target_uuid) = ? OR REPLACE(LOWER(target_uuid), '-', '') = ? \
                 OR LOWER(target_username) = ? OR LOWER(target_canonical_key) = ?)",
            );
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ?");

        on_db!(self, |pool, q| {
            let sql_bound = q(&sql);
            let mut query = sqlx::query(&sql_bound);
            if let Some(ref s) = status_s {
                query = query.bind(s);
            }
            if let (Some(t), Some(nd)) = (&target_norm, &target_nodash) {
                query = query.bind(t).bind(nd).bind(t).bind(t);
            }
            query = query.bind(clamped);
            let rows = query.fetch_all(pool).await.map_err(db_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(read_report_row(row)?.report);
            }
            Ok(out)
        })
    }

    pub async fn find_reports_for_player(&self, query_str: &str) -> HubResult<Vec<ReportRecord>> {
        let ql = query_str.trim().to_ascii_lowercase();
        let no_dash = ql.replace('-', "");
        let sql = "SELECT report_id, server_key_id, operator_cluster_id, \
                          reporter_json, target_json, target_is_privileged, \
                          category, severity, evidence_tier, reason, \
                          bundle_id, bundle_sha256, status, appeal_token, \
                          created_at, updated_at, corroborating_clusters, server_credibility_at_time, \
                          requires_steward, prior_status \
                   FROM reports \
                   WHERE LOWER(target_uuid) = ? \
                      OR REPLACE(LOWER(target_uuid), '-', '') = ? \
                      OR LOWER(target_username) = ? \
                      OR LOWER(target_canonical_key) = ? \
                   ORDER BY created_at DESC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(&ql)
                .bind(&no_dash)
                .bind(&ql)
                .bind(&ql)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            rows.into_iter().map(read_report_row).collect()
        })
    }

    pub async fn count_distinct_active_clusters_for_target(
        &self,
        canonical_key: &str,
    ) -> HubResult<i32> {
        let sql = "SELECT COUNT(DISTINCT operator_cluster_id) \
                   FROM reports \
                   WHERE target_canonical_key = ? \
                     AND status NOT IN ('REJECTED', 'OVERTURNED')";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(canonical_key)
                .fetch_one(pool)
                .await
                .map_err(db_err)?;
            let count: i64 = row.try_get(0).map_err(db_err)?;
            Ok(count as i32)
        })
    }

    pub async fn update_corroborating_clusters_for_target(
        &self,
        canonical_key: &str,
        cluster_count: i32,
        updated_at: i64,
    ) -> HubResult<()> {
        let sql = "UPDATE reports SET corroborating_clusters = ?, updated_at = ? \
                   WHERE target_canonical_key = ? \
                     AND status NOT IN ('REJECTED', 'OVERTURNED')";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(cluster_count.max(1))
                .bind(updated_at)
                .bind(canonical_key)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_report_state_with_governance(
        &self,
        report_id: &str,
        status: ReportStatus,
        severity: Severity,
        evidence_tier: EvidenceTier,
        requires_steward: bool,
        prior_status: Option<ReportStatus>,
        updated_at: i64,
    ) -> HubResult<()> {
        let sql = "UPDATE reports \
                   SET status = ?, severity = ?, evidence_tier = ?, \
                       requires_steward = ?, prior_status = ?, updated_at = ? \
                   WHERE report_id = ?";
        let prior_s = prior_status.map(|s| s.as_str().to_string());
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(status.as_str())
                .bind(severity.as_str())
                .bind(evidence_tier.as_str())
                .bind(if requires_steward { 1i32 } else { 0i32 })
                .bind(&prior_s)
                .bind(updated_at)
                .bind(report_id)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn count_open_reports(&self) -> HubResult<i32> {
        self.query_single_count(
            "SELECT COUNT(*) FROM reports WHERE status IN ('OPEN', 'UNDER_REVIEW', 'ESCALATED_STEWARD')",
        )
        .await
    }

    pub async fn list_active_federatable_target_keys(&self) -> HubResult<Vec<String>> {
        let sql = "SELECT DISTINCT target_canonical_key \
                   FROM reports \
                   WHERE status NOT IN ('REJECTED', 'OVERTURNED') \
                     AND (target_canonical_key LIKE 'mojang:%' OR target_canonical_key LIKE 'xuid:%') \
                   ORDER BY target_canonical_key ASC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql)).fetch_all(pool).await.map_err(db_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let key: String = row.try_get(0).map_err(db_err)?;
                if !key.trim().is_empty() {
                    out.push(key);
                }
            }
            Ok(out)
        })
    }

    // ---- Review Votes ----

    pub async fn insert_review_vote(&self, vote: &ReviewVote) -> HubResult<()> {
        let sql = "INSERT INTO review_votes ( \
                       vote_id, report_id, reviewer_key_id, reviewer_cluster_id, \
                       decision, recommended_severity, verified_tier, rationale, voted_at, signature \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&vote.vote_id)
                .bind(&vote.report_id)
                .bind(&vote.reviewer_key_id)
                .bind(&vote.reviewer_cluster_id)
                .bind(&vote.decision)
                .bind(vote.recommended_severity.as_str())
                .bind(vote.verified_tier.as_str())
                .bind(&vote.rationale)
                .bind(vote.voted_at_epoch_sec)
                .bind(&vote.signature)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn list_votes_for_report(&self, report_id: &str) -> HubResult<Vec<ReviewVote>> {
        let sql = "SELECT vote_id, report_id, reviewer_key_id, reviewer_cluster_id, \
                          decision, recommended_severity, verified_tier, rationale, voted_at, signature \
                   FROM review_votes WHERE report_id = ? ORDER BY voted_at ASC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(report_id)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let sev_s: String = r.try_get(5).map_err(db_err)?;
                let tier_s: String = r.try_get(6).map_err(db_err)?;
                out.push(ReviewVote {
                    vote_id: r.try_get(0).map_err(db_err)?,
                    report_id: r.try_get(1).map_err(db_err)?,
                    reviewer_key_id: r.try_get(2).map_err(db_err)?,
                    reviewer_cluster_id: r.try_get(3).map_err(db_err)?,
                    decision: r.try_get(4).map_err(db_err)?,
                    recommended_severity: Severity::from_str_opt(&sev_s).unwrap_or(Severity::Moderate),
                    verified_tier: EvidenceTier::from_str_opt(&tier_s)
                        .unwrap_or(EvidenceTier::E1Telemetry),
                    rationale: r.try_get(7).map_err(db_err)?,
                    voted_at_epoch_sec: r.try_get(8).map_err(db_err)?,
                    signature: r.try_get(9).map_err(db_err)?,
                });
            }
            Ok(out)
        })
    }

    pub async fn has_reviewer_voted(
        &self,
        report_id: &str,
        reviewer_key_id: &str,
    ) -> HubResult<bool> {
        let sql = "SELECT 1 FROM review_votes WHERE report_id = ? AND reviewer_key_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(report_id)
                .bind(reviewer_key_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            Ok(row.is_some())
        })
    }

    // ---- Appeals ----

    pub async fn insert_appeal(&self, appeal: &AppealCase) -> HubResult<()> {
        let appellant_json = serde_json::to_string(&appeal.appellant)
            .map_err(|e| HubError::internal(format!("Serialize appellant: {e}")))?;
        let sql = "INSERT INTO appeals ( \
                       appeal_id, report_id, appeal_token, appellant_json, statement, \
                       status, reviewer_key_id, verdict_note, created_at, resolved_at \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&appeal.appeal_id)
                .bind(&appeal.report_id)
                .bind(&appeal.appeal_token)
                .bind(&appellant_json)
                .bind(&appeal.statement)
                .bind(&appeal.status)
                .bind(&appeal.reviewer_key_id)
                .bind(&appeal.verdict_note)
                .bind(appeal.created_at_epoch_sec)
                .bind(appeal.resolved_at_epoch_sec)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn find_appeal_by_id(&self, appeal_id: &str) -> HubResult<Option<AppealCase>> {
        let sql = "SELECT appeal_id, report_id, appeal_token, appellant_json, statement, \
                          status, reviewer_key_id, verdict_note, created_at, resolved_at \
                   FROM appeals WHERE appeal_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(appeal_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            row.map(|r| read_appeal_row(r, true)).transpose()
        })
    }

    pub async fn has_pending_appeal_for_report(&self, report_id: &str) -> HubResult<bool> {
        let sql = "SELECT 1 FROM appeals WHERE report_id = ? AND status IN ('OPEN', 'PENDING', 'UNDER_REVIEW')";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(report_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            Ok(row.is_some())
        })
    }

    pub async fn list_appeals(&self, include_tokens: bool) -> HubResult<Vec<AppealCase>> {
        let sql = "SELECT appeal_id, report_id, appeal_token, appellant_json, statement, \
                          status, reviewer_key_id, verdict_note, created_at, resolved_at \
                   FROM appeals ORDER BY created_at DESC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql)).fetch_all(pool).await.map_err(db_err)?;
            rows.into_iter()
                .map(|r| read_appeal_row(r, include_tokens))
                .collect()
        })
    }

    pub async fn update_appeal_resolution(
        &self,
        appeal_id: &str,
        status: &str,
        reviewer_key_id: &str,
        verdict_note: &str,
        resolved_at: i64,
    ) -> HubResult<()> {
        let sql = "UPDATE appeals SET status = ?, reviewer_key_id = ?, verdict_note = ?, resolved_at = ? \
                   WHERE appeal_id = ?";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(status)
                .bind(reviewer_key_id)
                .bind(verdict_note)
                .bind(resolved_at)
                .bind(appeal_id)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn count_pending_appeals(&self) -> HubResult<i32> {
        self.query_single_count(
            "SELECT COUNT(*) FROM appeals WHERE status IN ('OPEN', 'PENDING', 'UNDER_REVIEW')",
        )
        .await
    }

    // ---- Punishments ----

    pub async fn insert_punishment(
        &self,
        event: &PunishmentSyncEvent,
        updated_at: i64,
    ) -> HubResult<()> {
        let target_json = serde_json::to_string(&event.target)
            .map_err(|e| HubError::internal(format!("Serialize target: {e}")))?;
        let target_uuid = event.target.uuid.to_ascii_lowercase();
        let sql = "INSERT INTO punishments ( \
                       event_id, server_key_id, operator_cluster_id, target_json, \
                       target_uuid, target_username, action, reason, bundle_sha256, \
                       issued_at, expires_at, revoked, revoked_reason, signature, updated_at \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            let res = sqlx::query(&q(sql))
                .bind(&event.event_id)
                .bind(&event.server_key_id)
                .bind(&event.operator_cluster_id)
                .bind(&target_json)
                .bind(&target_uuid)
                .bind(&event.target.username)
                .bind(event.action.as_str())
                .bind(&event.reason)
                .bind(&event.bundle_sha256)
                .bind(event.issued_at_epoch_sec)
                .bind(event.expires_at_epoch_sec)
                .bind(if event.revoked { 1i32 } else { 0i32 })
                .bind(&event.revoked_reason)
                .bind(&event.signature)
                .bind(updated_at)
                .execute(pool)
                .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(HubError::conflict(format!(
                    "Duplicate punishment eventId: {}",
                    event.event_id
                ))),
                Err(e) => Err(db_err(e)),
            }
        })
    }

    pub async fn find_punishment_by_id(
        &self,
        event_id: &str,
    ) -> HubResult<Option<PunishmentSyncEvent>> {
        let sql = "SELECT event_id, server_key_id, operator_cluster_id, target_json, \
                          action, reason, bundle_sha256, issued_at, expires_at, \
                          revoked, revoked_reason, signature \
                   FROM punishments WHERE event_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(event_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            row.map(read_punishment_row).transpose()
        })
    }

    pub async fn list_punishments(
        &self,
        since_epoch_sec: i64,
        limit: i32,
    ) -> HubResult<Vec<PunishmentSyncEvent>> {
        let clamped = limit.clamp(1, 500) as i64;
        if since_epoch_sec > 0 {
            let sql = "SELECT event_id, server_key_id, operator_cluster_id, target_json, \
                              action, reason, bundle_sha256, issued_at, expires_at, \
                              revoked, revoked_reason, signature \
                       FROM punishments WHERE updated_at > ? ORDER BY updated_at ASC LIMIT ?";
            on_db!(self, |pool, q| {
                let rows = sqlx::query(&q(sql))
                    .bind(since_epoch_sec)
                    .bind(clamped)
                    .fetch_all(pool)
                    .await
                    .map_err(db_err)?;
                rows.into_iter().map(read_punishment_row).collect()
            })
        } else {
            let sql = "SELECT event_id, server_key_id, operator_cluster_id, target_json, \
                              action, reason, bundle_sha256, issued_at, expires_at, \
                              revoked, revoked_reason, signature \
                       FROM punishments ORDER BY updated_at DESC, issued_at DESC LIMIT ?";
            on_db!(self, |pool, q| {
                let rows = sqlx::query(&q(sql))
                    .bind(clamped)
                    .fetch_all(pool)
                    .await
                    .map_err(db_err)?;
                rows.into_iter().map(read_punishment_row).collect()
            })
        }
    }

    pub async fn find_punishments_for_player(
        &self,
        query_str: &str,
    ) -> HubResult<Vec<PunishmentSyncEvent>> {
        let ql = query_str.trim().to_ascii_lowercase();
        let no_dash = ql.replace('-', "");
        let sql = "SELECT event_id, server_key_id, operator_cluster_id, target_json, \
                          action, reason, bundle_sha256, issued_at, expires_at, \
                          revoked, revoked_reason, signature \
                   FROM punishments \
                   WHERE LOWER(target_uuid) = ? \
                      OR REPLACE(LOWER(target_uuid), '-', '') = ? \
                      OR LOWER(target_username) = ? \
                   ORDER BY issued_at DESC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(&ql)
                .bind(&no_dash)
                .bind(&ql)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            rows.into_iter().map(read_punishment_row).collect()
        })
    }

    pub async fn revoke_punishment(
        &self,
        event_id: &str,
        reason: &str,
        updated_at: i64,
    ) -> HubResult<()> {
        let sql = "UPDATE punishments \
                   SET revoked = 1, \
                       revoked_reason = ?, \
                       updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END \
                   WHERE event_id = ?";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(reason)
                .bind(updated_at)
                .bind(updated_at)
                .bind(event_id)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn revoke_punishments_by_bundle_sha(
        &self,
        bundle_sha256: &str,
        target_uuid: &str,
        reason: &str,
        updated_at: i64,
    ) -> HubResult<u64> {
        let sha = bundle_sha256.trim();
        let uuid = target_uuid.trim().to_ascii_lowercase();
        if sha.is_empty() || uuid.is_empty() {
            return Ok(0);
        }
        let sql = "UPDATE punishments \
                   SET revoked = 1, \
                       revoked_reason = ?, \
                       updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END \
                   WHERE bundle_sha256 = ? AND bundle_sha256 <> '' AND target_uuid = ? AND revoked = 0";
        on_db!(self, |pool, q| {
            let res = sqlx::query(&q(sql))
                .bind(reason)
                .bind(updated_at)
                .bind(updated_at)
                .bind(sha)
                .bind(&uuid)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(res.rows_affected())
        })
    }

    // ---- Anomaly Alerts ----

    pub async fn insert_anomaly(
        &self,
        alert: &StoredAnomalyAlert,
        bundle_id: Option<&str>,
    ) -> HubResult<()> {
        let actor_json = serde_json::to_string(&alert.actor)
            .map_err(|e| HubError::internal(format!("Serialize actor: {e}")))?;
        let sql = "INSERT INTO anomaly_alerts ( \
                       alert_id, server_key_id, actor_json, actor_is_privileged, \
                       category, severity, rate_per_second, event_count, server_mspt, \
                       world, x, y, z, brake_triggered, description, bundle_id, detected_at \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            let res = sqlx::query(&q(sql))
                .bind(&alert.alert_id)
                .bind(&alert.server_key_id)
                .bind(&actor_json)
                .bind(if alert.actor_is_privileged { 1i32 } else { 0i32 })
                .bind(alert.category.as_str())
                .bind(alert.severity.as_str())
                .bind(alert.rate_per_second)
                .bind(alert.event_count)
                .bind(alert.server_mspt)
                .bind(&alert.world)
                .bind(alert.x)
                .bind(alert.y)
                .bind(alert.z)
                .bind(if alert.brake_triggered { 1i32 } else { 0i32 })
                .bind(&alert.description)
                .bind(bundle_id)
                .bind(alert.detected_at_epoch_sec)
                .execute(pool)
                .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) if is_unique_violation(&e) => Err(HubError::conflict(format!(
                    "Duplicate anomaly alertId: {}",
                    alert.alert_id
                ))),
                Err(e) => Err(db_err(e)),
            }
        })
    }

    pub async fn exists_anomaly_by_id(&self, alert_id: &str) -> HubResult<bool> {
        if alert_id.trim().is_empty() {
            return Ok(false);
        }
        let sql = "SELECT 1 FROM anomaly_alerts WHERE alert_id = ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(alert_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            Ok(row.is_some())
        })
    }

    pub async fn list_anomalies(&self, limit: i32) -> HubResult<Vec<StoredAnomalyAlert>> {
        let clamped = limit.clamp(1, 500) as i64;
        let sql = "SELECT alert_id, server_key_id, actor_json, actor_is_privileged, \
                          category, severity, rate_per_second, event_count, server_mspt, \
                          world, x, y, z, brake_triggered, description, detected_at \
                   FROM anomaly_alerts ORDER BY detected_at DESC LIMIT ?";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(clamped)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let actor_json: String = r.try_get(2).map_err(db_err)?;
                let actor: PlayerIdentity = serde_json::from_str(&actor_json)
                    .map_err(|e| HubError::internal(format!("Corrupted actor JSON: {e}")))?;
                let priv_i: i32 = r.try_get(3).map_err(db_err)?;
                let cat_s: String = r.try_get(4).map_err(db_err)?;
                let sev_s: String = r.try_get(5).map_err(db_err)?;
                let brake_i: i32 = r.try_get(13).map_err(db_err)?;
                out.push(StoredAnomalyAlert {
                    alert_id: r.try_get(0).map_err(db_err)?,
                    server_key_id: r.try_get(1).map_err(db_err)?,
                    actor,
                    actor_is_privileged: priv_i != 0,
                    category: IncidentCategory::from_str_opt(&cat_s)
                        .unwrap_or(IncidentCategory::Other),
                    severity: Severity::from_str_opt(&sev_s).unwrap_or(Severity::Severe),
                    rate_per_second: r.try_get(6).map_err(db_err)?,
                    event_count: r.try_get(7).map_err(db_err)?,
                    server_mspt: r.try_get(8).map_err(db_err)?,
                    world: r.try_get(9).map_err(db_err)?,
                    x: r.try_get(10).map_err(db_err)?,
                    y: r.try_get(11).map_err(db_err)?,
                    z: r.try_get(12).map_err(db_err)?,
                    brake_triggered: brake_i != 0,
                    description: r.try_get(14).map_err(db_err)?,
                    detected_at_epoch_sec: r.try_get(15).map_err(db_err)?,
                });
            }
            Ok(out)
        })
    }

    // ---- Audit Log ----

    pub async fn insert_audit_entry(&self, entry: &AuditLogEntry) -> HubResult<()> {
        let sql = "INSERT INTO audit_log ( \
                       seq, prev_entry_hash, entry_hash, actor_key_id, \
                       event_type, subject_hash, payload_json, timestamp_epoch_sec, actor_signature \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(entry.seq)
                .bind(&entry.prev_entry_hash)
                .bind(&entry.entry_hash)
                .bind(&entry.actor_key_id)
                .bind(&entry.event_type)
                .bind(&entry.subject_hash)
                .bind(&entry.payload_json)
                .bind(entry.timestamp_epoch_sec)
                .bind(&entry.actor_signature)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn load_all_audit_entries(&self) -> Result<Vec<AuditLogEntry>, String> {
        let sql = "SELECT seq, prev_entry_hash, entry_hash, actor_key_id, \
                          event_type, subject_hash, payload_json, timestamp_epoch_sec, actor_signature \
                   FROM audit_log ORDER BY seq ASC";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .fetch_all(pool)
                .await
                .map_err(|e| format!("Failed loading audit_log: {e}"))?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(AuditLogEntry {
                    seq: r.try_get(0).map_err(|e| e.to_string())?,
                    prev_entry_hash: r.try_get(1).map_err(|e| e.to_string())?,
                    entry_hash: r.try_get(2).map_err(|e| e.to_string())?,
                    actor_key_id: r.try_get(3).map_err(|e| e.to_string())?,
                    event_type: r.try_get(4).map_err(|e| e.to_string())?,
                    subject_hash: r.try_get(5).map_err(|e| e.to_string())?,
                    payload_json: r.try_get(6).map_err(|e| e.to_string())?,
                    timestamp_epoch_sec: r.try_get(7).map_err(|e| e.to_string())?,
                    actor_signature: r.try_get(8).map_err(|e| e.to_string())?,
                });
            }
            Ok(out)
        })
    }

    // ---- Evasion Signals ----

    pub async fn insert_evasion_signal(&self, row: &EvasionSignalRow) -> HubResult<()> {
        let sql = "INSERT INTO evasion_signals ( \
                       signal_id, server_key_id, ip_token, canonical_player_key, \
                       asn, asn_category, client_sig, seen_at \
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        on_db!(self, |pool, q| {
            sqlx::query(&q(sql))
                .bind(&row.signal_id)
                .bind(&row.server_key_id)
                .bind(&row.ip_token)
                .bind(&row.canonical_player_key)
                .bind(row.asn)
                .bind(&row.asn_category)
                .bind(&row.client_sig)
                .bind(row.seen_at_epoch_sec)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(())
        })
    }

    pub async fn purge_expired_evasion_signals(&self, cutoff_epoch_sec: i64) -> HubResult<i32> {
        let sql = "DELETE FROM evasion_signals WHERE seen_at < ?";
        on_db!(self, |pool, q| {
            let res = sqlx::query(&q(sql))
                .bind(cutoff_epoch_sec)
                .execute(pool)
                .await
                .map_err(db_err)?;
            Ok(res.rows_affected() as i32)
        })
    }

    pub async fn count_distinct_players_by_ip_token(
        &self,
        ip_token: &str,
        cutoff_epoch_sec: i64,
    ) -> HubResult<i32> {
        let sql = "SELECT COUNT(DISTINCT canonical_player_key) FROM evasion_signals \
                   WHERE ip_token = ? AND seen_at >= ?";
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql))
                .bind(ip_token)
                .bind(cutoff_epoch_sec)
                .fetch_one(pool)
                .await
                .map_err(db_err)?;
            let c: i64 = row.try_get(0).map_err(db_err)?;
            Ok(c as i32)
        })
    }

    pub async fn find_distinct_players_by_ip_token(
        &self,
        ip_token: &str,
        cutoff_epoch_sec: i64,
    ) -> HubResult<HashSet<String>> {
        let sql = "SELECT DISTINCT canonical_player_key FROM evasion_signals \
                   WHERE ip_token = ? AND seen_at >= ?";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(ip_token)
                .bind(cutoff_epoch_sec)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            let mut out = HashSet::new();
            for r in rows {
                let key: String = r.try_get(0).map_err(db_err)?;
                if !key.trim().is_empty() {
                    out.insert(key);
                }
            }
            Ok(out)
        })
    }

    pub async fn has_active_ban_or_confirmed_severe_report(
        &self,
        canonical_player_key: &str,
        now_epoch_sec: i64,
    ) -> HubResult<bool> {
        let key_lower = canonical_player_key.trim().to_ascii_lowercase();
        if key_lower.is_empty() {
            return Ok(false);
        }
        let report_sql = "SELECT 1 FROM reports \
                          WHERE LOWER(target_canonical_key) = ? \
                            AND status = 'CONFIRMED' \
                            AND severity IN ('SEVERE', 'CRITICAL') \
                          LIMIT 1";
        let uuid_part = match key_lower.rfind(':') {
            Some(idx) => &key_lower[idx + 1..],
            None => key_lower.as_str(),
        };
        let pun_sql = "SELECT target_json, action, expires_at FROM punishments \
                       WHERE LOWER(target_uuid) = ? AND revoked = 0";

        on_db!(self, |pool, q| {
            let rep = sqlx::query(&q(report_sql))
                .bind(&key_lower)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
            if rep.is_some() {
                return Ok(true);
            }
            let rows = sqlx::query(&q(pun_sql))
                .bind(uuid_part)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            for r in rows {
                let target_json: String = r.try_get(0).map_err(db_err)?;
                let Ok(target) = serde_json::from_str::<PlayerIdentity>(&target_json) else {
                    continue;
                };
                if !target.canonical_key().eq_ignore_ascii_case(&key_lower) {
                    continue;
                }
                let action_s: String = r.try_get(1).map_err(db_err)?;
                let Some(action) = EnforcementAction::from_str_opt(&action_s) else {
                    continue;
                };
                if !matches!(
                    action,
                    EnforcementAction::DenyJoin
                        | EnforcementAction::TempBan
                        | EnforcementAction::SoftQuarantine
                ) {
                    continue;
                }
                let exp: Option<i64> = r.try_get(2).map_err(db_err)?;
                let active = match exp {
                    None => true,
                    Some(v) if v <= 0 => true,
                    Some(v) => v > now_epoch_sec,
                };
                if active {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    pub async fn find_recent_evasion_signals_for_player(
        &self,
        canonical_player_key: &str,
        cutoff_epoch_sec: i64,
    ) -> HubResult<Vec<EvasionSignalRow>> {
        let sql = "SELECT signal_id, server_key_id, ip_token, canonical_player_key, \
                          asn, asn_category, client_sig, seen_at \
                   FROM evasion_signals \
                   WHERE canonical_player_key = ? AND seen_at >= ? \
                   ORDER BY seen_at DESC LIMIT 50";
        on_db!(self, |pool, q| {
            let rows = sqlx::query(&q(sql))
                .bind(canonical_player_key)
                .bind(cutoff_epoch_sec)
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(EvasionSignalRow {
                    signal_id: r.try_get(0).map_err(db_err)?,
                    server_key_id: r.try_get(1).map_err(db_err)?,
                    ip_token: r.try_get(2).map_err(db_err)?,
                    canonical_player_key: r.try_get(3).map_err(db_err)?,
                    asn: r.try_get(4).map_err(db_err)?,
                    asn_category: r.try_get(5).map_err(db_err)?,
                    client_sig: r.try_get(6).map_err(db_err)?,
                    seen_at_epoch_sec: r.try_get(7).map_err(db_err)?,
                });
            }
            Ok(out)
        })
    }

    async fn query_single_count(&self, sql: &str) -> HubResult<i32> {
        on_db!(self, |pool, q| {
            let row = sqlx::query(&q(sql)).fetch_one(pool).await.map_err(db_err)?;
            let c: i64 = row.try_get(0).map_err(db_err)?;
            Ok(c as i32)
        })
    }

    pub async fn close(&self) {
        match &self.backend {
            DbBackend::Sqlite(p) => p.close().await,
            DbBackend::Postgres(p) => p.close().await,
        }
    }
}

// ---- Row Mappers (generic over SqliteRow & PgRow via sqlx::Row) ----

fn read_server_row<R: Row>(r: R) -> HubResult<ServerRecord>
where
    usize: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let slashed: i32 = r.try_get(9).map_err(db_err)?;
    let steward: i32 = r.try_get(10).map_err(db_err)?;
    let role_s: String = r.try_get(19).map_err(db_err)?;
    let info = ServerNodeInfo {
        key_id: r.try_get(0).map_err(db_err)?,
        server_name: r.try_get(1).map_err(db_err)?,
        operator_cluster_id: r.try_get(2).map_err(db_err)?,
        public_key_base64: r.try_get(3).map_err(db_err)?,
        platform: r.try_get(4).map_err(db_err)?,
        platform_version: r.try_get(5).map_err(db_err)?,
        plugin_version: r.try_get(6).map_err(db_err)?,
        credibility_score: r.try_get(7).map_err(db_err)?,
        appeal_survival_rate: r.try_get(8).map_err(db_err)?,
        slashed: slashed != 0,
        steward: steward != 0,
        registered_at_epoch_sec: r.try_get(11).map_err(db_err)?,
        last_seen_epoch_sec: r.try_get(12).map_err(db_err)?,
    };
    Ok(ServerRecord {
        info,
        upheld_appeals: r.try_get(13).map_err(db_err)?,
        overturned_appeals: r.try_get(14).map_err(db_err)?,
        total_adjudicated: r.try_get(15).map_err(db_err)?,
        rejected_reports: r.try_get(16).map_err(db_err)?,
        total_reports: r.try_get(17).map_err(db_err)?,
        slash_factor: r.try_get(18).map_err(db_err)?,
        role: GovernanceRole::from_str_opt(&role_s).unwrap_or(GovernanceRole::MemberServer),
    })
}

fn read_report_row<R: Row>(r: R) -> HubResult<ReportRecord>
where
    usize: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> f64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let reporter_json: String = r.try_get(3).map_err(db_err)?;
    let target_json: String = r.try_get(4).map_err(db_err)?;
    let reporter: PlayerIdentity = serde_json::from_str(&reporter_json)
        .map_err(|e| HubError::internal(format!("Corrupted reporter JSON: {e}")))?;
    let target: PlayerIdentity = serde_json::from_str(&target_json)
        .map_err(|e| HubError::internal(format!("Corrupted target JSON: {e}")))?;
    let priv_i: i32 = r.try_get(5).map_err(db_err)?;
    let target_is_privileged = priv_i != 0;
    let cat_s: String = r.try_get(6).map_err(db_err)?;
    let sev_s: String = r.try_get(7).map_err(db_err)?;
    let tier_s: String = r.try_get(8).map_err(db_err)?;
    let status_s: String = r.try_get(12).map_err(db_err)?;
    let status = ReportStatus::from_str_opt(&status_s).unwrap_or(ReportStatus::Open);
    let req_steward_i: i32 = r.try_get(18).map_err(db_err)?;
    let prior_raw: Option<String> = r.try_get(19).map_err(db_err)?;
    let prior_status = prior_raw
        .as_deref()
        .and_then(ReportStatus::from_str_opt);

    let report = FederationReport {
        report_id: r.try_get(0).map_err(db_err)?,
        server_key_id: r.try_get(1).map_err(db_err)?,
        operator_cluster_id: r.try_get(2).map_err(db_err)?,
        reporter,
        target,
        target_is_privileged,
        category: IncidentCategory::from_str_opt(&cat_s).unwrap_or(IncidentCategory::Other),
        severity: Severity::from_str_opt(&sev_s).unwrap_or(Severity::Moderate),
        evidence_tier: EvidenceTier::from_str_opt(&tier_s).unwrap_or(EvidenceTier::E0Assertion),
        reason: r.try_get(9).map_err(db_err)?,
        bundle_id: r.try_get(10).map_err(db_err)?,
        bundle_sha256: r.try_get(11).map_err(db_err)?,
        status,
        created_at_epoch_sec: r.try_get(14).map_err(db_err)?,
        updated_at_epoch_sec: r.try_get(15).map_err(db_err)?,
        corroborating_clusters: r.try_get(16).map_err(db_err)?,
    };
    let requires_steward =
        req_steward_i != 0 || target_is_privileged || status == ReportStatus::EscalatedSteward;

    Ok(ReportRecord {
        report,
        appeal_token: r.try_get(13).map_err(db_err)?,
        server_credibility_at_time: r.try_get(17).map_err(db_err)?,
        requires_steward,
        prior_status,
    })
}

fn read_appeal_row<R: Row>(r: R, include_token: bool) -> HubResult<AppealCase>
where
    usize: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let appellant_json: String = r.try_get(3).map_err(db_err)?;
    let appellant: PlayerIdentity = serde_json::from_str(&appellant_json)
        .map_err(|e| HubError::internal(format!("Corrupted appellant JSON: {e}")))?;
    let token: String = r.try_get(2).map_err(db_err)?;
    Ok(AppealCase {
        appeal_id: r.try_get(0).map_err(db_err)?,
        report_id: r.try_get(1).map_err(db_err)?,
        appeal_token: if include_token { token } else { String::new() },
        appellant,
        statement: r.try_get(4).map_err(db_err)?,
        status: r.try_get(5).map_err(db_err)?,
        reviewer_key_id: r.try_get(6).map_err(db_err)?,
        verdict_note: r.try_get(7).map_err(db_err)?,
        created_at_epoch_sec: r.try_get(8).map_err(db_err)?,
        resolved_at_epoch_sec: r.try_get(9).map_err(db_err)?,
    })
}

fn read_punishment_row<R: Row>(r: R) -> HubResult<PunishmentSyncEvent>
where
    usize: sqlx::ColumnIndex<R>,
    for<'a> String: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<String>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i32: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> i64: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
    for<'a> Option<i64>: sqlx::Decode<'a, R::Database> + sqlx::Type<R::Database>,
{
    let target_json: String = r.try_get(3).map_err(db_err)?;
    let target: PlayerIdentity = serde_json::from_str(&target_json)
        .map_err(|e| HubError::internal(format!("Corrupted target JSON: {e}")))?;
    let action_s: String = r.try_get(4).map_err(db_err)?;
    let revoked_i: i32 = r.try_get(9).map_err(db_err)?;
    Ok(PunishmentSyncEvent {
        event_id: r.try_get(0).map_err(db_err)?,
        server_key_id: r.try_get(1).map_err(db_err)?,
        operator_cluster_id: r.try_get(2).map_err(db_err)?,
        target,
        action: EnforcementAction::from_str_opt(&action_s).unwrap_or(EnforcementAction::StaffAlert),
        reason: r.try_get(5).map_err(db_err)?,
        bundle_sha256: r.try_get(6).map_err(db_err)?,
        issued_at_epoch_sec: r.try_get(7).map_err(db_err)?,
        expires_at_epoch_sec: r.try_get(8).map_err(db_err)?,
        revoked: revoked_i != 0,
        revoked_reason: r.try_get(10).map_err(db_err)?,
        signature: r.try_get(11).map_err(db_err)?,
    })
}

fn extract_sqlite_path(db_url: &str) -> String {
    let stripped = db_url
        .strip_prefix("jdbc:sqlite:")
        .or_else(|| db_url.strip_prefix("sqlite://"))
        .or_else(|| db_url.strip_prefix("sqlite:"))
        .unwrap_or(db_url);
    let path_only = match stripped.find('?') {
        Some(idx) => &stripped[..idx],
        None => stripped,
    };
    if path_only.trim().is_empty() || path_only == ":memory:" || path_only.starts_with("file::memory:")
    {
        ":memory:".to_string()
    } else {
        path_only.to_string()
    }
}

fn to_pg_placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut idx = 1usize;
    let mut in_single_quote = false;
    for c in sql.chars() {
        if c == '\'' {
            in_single_quote = !in_single_quote;
            out.push(c);
        } else if c == '?' && !in_single_quote {
            out.push('$');
            out.push_str(&idx.to_string());
            idx += 1;
        } else {
            out.push(c);
        }
    }
    out
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        if let Some(code) = db_err.code()
            && (code == "23505" || code == "1555" || code == "2067" || code == "19")
        {
            return true;
        }
        let msg = db_err.message();
        if msg.contains("UNIQUE constraint failed")
            || msg.contains("PRIMARY KEY constraint failed")
            || msg.contains("duplicate key value violates unique constraint")
        {
            return true;
        }
    }
    false
}

fn db_err(e: sqlx::Error) -> HubError {
    HubError::internal(format!("Database error: {e}"))
}
