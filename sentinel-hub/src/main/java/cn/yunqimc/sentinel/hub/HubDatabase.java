package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.api.json.SentinelGson;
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
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Dual-dialect JDBC + HikariCP persistence layer supporting both zero-ops SQLite (WAL + busy_timeout=5000
 * + foreign_keys=ON) and production PostgreSQL seamlessly.
 */
public final class HubDatabase implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(HubDatabase.class);

    private final HikariDataSource dataSource;
    private final boolean sqlite;

    public record EvasionSignalRow(
            String signalId,
            String serverKeyId,
            String ipToken,
            String canonicalPlayerKey,
            int asn,
            String asnCategory,
            String clientSig,
            long seenAtEpochSec
    ) {}

    public HubDatabase(HubConfig config) {
        this.sqlite = config.isSqlite();
        ensureSqliteParentDir(config.dbUrl());

        HikariConfig hc = new HikariConfig();
        hc.setJdbcUrl(config.dbUrl());
        hc.setPoolName("yunqisentinel-hub-db");

        if (sqlite) {
            // Single serialized connection eliminates SQLITE_BUSY write contention while WAL allows external readers.
            hc.setMaximumPoolSize(1);
            hc.setMinimumIdle(1);
            hc.setConnectionTimeout(15_000L);
            hc.setConnectionTestQuery("SELECT 1");
            hc.addDataSourceProperty("journal_mode", "WAL");
            hc.addDataSourceProperty("synchronous", "NORMAL");
            hc.addDataSourceProperty("busy_timeout", "5000");
            hc.addDataSourceProperty("foreign_keys", "true");
        } else {
            if (!config.dbUser().isEmpty()) {
                hc.setUsername(config.dbUser());
            }
            if (!config.dbPassword().isEmpty()) {
                hc.setPassword(config.dbPassword());
            }
            hc.setMaximumPoolSize(16);
            hc.setMinimumIdle(2);
            hc.setConnectionTimeout(15_000L);
        }

        this.dataSource = new HikariDataSource(hc);
        initializeSchema();
    }

    private static void ensureSqliteParentDir(String dbUrl) {
        if (dbUrl == null || !dbUrl.toLowerCase(Locale.ROOT).startsWith("jdbc:sqlite:")) {
            return;
        }
        String filePart = dbUrl.substring("jdbc:sqlite:".length());
        int qIdx = filePart.indexOf('?');
        if (qIdx >= 0) {
            filePart = filePart.substring(0, qIdx);
        }
        if (filePart.isBlank() || filePart.equals(":memory:") || filePart.startsWith("file::memory:")) {
            return;
        }
        try {
            Path parent = Path.of(filePart).toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
        } catch (IOException | RuntimeException e) {
            LOG.warn("Could not pre-create SQLite parent directory for {}: {}", dbUrl, e.getMessage());
        }
    }

    private void initializeSchema() {
        try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {
            if (sqlite) {
                st.execute("PRAGMA journal_mode=WAL");
                st.execute("PRAGMA synchronous=NORMAL");
                st.execute("PRAGMA busy_timeout=5000");
                st.execute("PRAGMA foreign_keys=ON");
            }

            st.execute("""
                    CREATE TABLE IF NOT EXISTS api_tokens (
                        token_hash TEXT PRIMARY KEY,
                        role TEXT NOT NULL,
                        actor_key_id TEXT NOT NULL,
                        cluster_id TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        created_at BIGINT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS enrollment_tokens (
                        token_hash TEXT PRIMARY KEY,
                        server_name TEXT NOT NULL,
                        operator_cluster_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        used INTEGER NOT NULL DEFAULT 0,
                        expires_at BIGINT NOT NULL,
                        created_at BIGINT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS servers (
                        key_id TEXT PRIMARY KEY,
                        server_name TEXT NOT NULL,
                        operator_cluster_id TEXT NOT NULL,
                        public_key_base64 TEXT NOT NULL,
                        platform TEXT NOT NULL,
                        platform_version TEXT NOT NULL,
                        plugin_version TEXT NOT NULL,
                        credibility_score DOUBLE PRECISION NOT NULL,
                        appeal_survival_rate DOUBLE PRECISION NOT NULL,
                        slashed INTEGER NOT NULL DEFAULT 0,
                        steward INTEGER NOT NULL DEFAULT 0,
                        registered_at BIGINT NOT NULL,
                        last_seen_at BIGINT NOT NULL,
                        upheld_appeals INTEGER NOT NULL DEFAULT 0,
                        overturned_appeals INTEGER NOT NULL DEFAULT 0,
                        total_adjudicated INTEGER NOT NULL DEFAULT 0,
                        rejected_reports INTEGER NOT NULL DEFAULT 0,
                        total_reports INTEGER NOT NULL DEFAULT 0,
                        slash_factor DOUBLE PRECISION NOT NULL DEFAULT 1.0,
                        role TEXT NOT NULL DEFAULT 'MEMBER_SERVER'
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS evidence_bundles (
                        bundle_id TEXT PRIMARY KEY,
                        bundle_sha256 TEXT NOT NULL,
                        server_key_id TEXT NOT NULL,
                        bundle_json TEXT NOT NULL,
                        verified INTEGER NOT NULL,
                        created_at BIGINT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS reports (
                        report_id TEXT PRIMARY KEY,
                        server_key_id TEXT NOT NULL,
                        operator_cluster_id TEXT NOT NULL,
                        reporter_json TEXT NOT NULL,
                        target_json TEXT NOT NULL,
                        target_uuid TEXT NOT NULL,
                        target_username TEXT NOT NULL,
                        target_canonical_key TEXT NOT NULL,
                        target_is_privileged INTEGER NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        evidence_tier TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        bundle_id TEXT NOT NULL,
                        bundle_sha256 TEXT NOT NULL,
                        status TEXT NOT NULL,
                        appeal_token TEXT NOT NULL,
                        created_at BIGINT NOT NULL,
                        updated_at BIGINT NOT NULL,
                        corroborating_clusters INTEGER NOT NULL DEFAULT 1,
                        server_credibility_at_time DOUBLE PRECISION NOT NULL DEFAULT 0.6,
                        requires_steward INTEGER NOT NULL DEFAULT 0,
                        prior_status TEXT
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS review_votes (
                        vote_id TEXT PRIMARY KEY,
                        report_id TEXT NOT NULL,
                        reviewer_key_id TEXT NOT NULL,
                        reviewer_cluster_id TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        recommended_severity TEXT NOT NULL,
                        verified_tier TEXT NOT NULL,
                        rationale TEXT NOT NULL,
                        voted_at BIGINT NOT NULL,
                        signature TEXT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS appeals (
                        appeal_id TEXT PRIMARY KEY,
                        report_id TEXT NOT NULL,
                        appeal_token TEXT NOT NULL,
                        appellant_json TEXT NOT NULL,
                        statement TEXT NOT NULL,
                        status TEXT NOT NULL,
                        reviewer_key_id TEXT,
                        verdict_note TEXT,
                        created_at BIGINT NOT NULL,
                        resolved_at BIGINT NOT NULL DEFAULT 0
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS punishments (
                        event_id TEXT PRIMARY KEY,
                        server_key_id TEXT NOT NULL,
                        operator_cluster_id TEXT NOT NULL,
                        target_json TEXT NOT NULL,
                        target_uuid TEXT NOT NULL,
                        target_username TEXT NOT NULL,
                        action TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        bundle_sha256 TEXT NOT NULL,
                        issued_at BIGINT NOT NULL,
                        expires_at BIGINT,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        revoked_reason TEXT,
                        signature TEXT NOT NULL,
                        updated_at BIGINT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS anomaly_alerts (
                        alert_id TEXT PRIMARY KEY,
                        server_key_id TEXT NOT NULL,
                        actor_json TEXT NOT NULL,
                        actor_is_privileged INTEGER NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        rate_per_second DOUBLE PRECISION NOT NULL,
                        event_count INTEGER NOT NULL,
                        server_mspt DOUBLE PRECISION NOT NULL,
                        world TEXT NOT NULL,
                        x INTEGER NOT NULL,
                        y INTEGER NOT NULL,
                        z INTEGER NOT NULL,
                        brake_triggered INTEGER NOT NULL,
                        description TEXT NOT NULL,
                        bundle_id TEXT,
                        detected_at BIGINT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS audit_log (
                        seq BIGINT PRIMARY KEY,
                        prev_entry_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        actor_key_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        subject_hash TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        timestamp_epoch_sec BIGINT NOT NULL,
                        actor_signature TEXT NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS evasion_signals (
                        signal_id TEXT PRIMARY KEY,
                        server_key_id TEXT NOT NULL,
                        ip_token TEXT NOT NULL,
                        canonical_player_key TEXT NOT NULL,
                        asn INTEGER NOT NULL,
                        asn_category TEXT NOT NULL,
                        client_sig TEXT NOT NULL,
                        seen_at BIGINT NOT NULL
                    )
                    """);

            // Safe idempotent schema migrations for pre-existing SQLite & PostgreSQL databases
            ensureColumnExists(conn, "reports", "requires_steward", "INTEGER NOT NULL DEFAULT 0");
            ensureColumnExists(conn, "reports", "prior_status", "TEXT");

            // Helpful indexes (SQLite + PostgreSQL compatible)
            st.execute("CREATE INDEX IF NOT EXISTS idx_reports_target_uuid ON reports(target_uuid)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_reports_target_canonical ON reports(target_canonical_key)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_reports_status_created ON reports(status, created_at)");
            st.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_votes_report_reviewer ON review_votes(report_id, reviewer_key_id)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_appeals_report ON appeals(report_id)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_punishments_issued ON punishments(issued_at)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_punishments_updated ON punishments(updated_at)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_punishments_target_uuid ON punishments(target_uuid)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_evasion_ip_token ON evasion_signals(ip_token)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_evasion_player ON evasion_signals(canonical_player_key)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_evasion_seen_at ON evasion_signals(seen_at)");
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize Hub database schema", e);
        }
    }

    private void ensureColumnExists(Connection conn, String table, String column, String columnDef) {
        try (Statement st = conn.createStatement()) {
            st.execute("ALTER TABLE " + table + " ADD COLUMN " + column + " " + columnDef);
        } catch (SQLException ignored) {
            // Column already exists
        }
    }

    // ---- API Tokens ----

    public void insertApiToken(HubModels.ApiTokenRecord token) {
        String sql = """
                INSERT INTO api_tokens (token_hash, role, actor_key_id, cluster_id, display_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(token_hash) DO UPDATE SET
                    role = excluded.role,
                    actor_key_id = excluded.actor_key_id,
                    cluster_id = excluded.cluster_id,
                    display_name = excluded.display_name
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token.tokenHash());
            ps.setString(2, token.role().name());
            ps.setString(3, token.actorKeyId());
            ps.setString(4, token.clusterId());
            ps.setString(5, token.displayName());
            ps.setLong(6, token.createdAtEpochSec());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert API token", e);
        }
    }

    public Optional<HubModels.ApiTokenRecord> findApiTokenByHash(String tokenHash) {
        String sql = "SELECT token_hash, role, actor_key_id, cluster_id, display_name, created_at FROM api_tokens WHERE token_hash = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, tokenHash);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new HubModels.ApiTokenRecord(
                        rs.getString(1),
                        GovernanceRole.valueOf(rs.getString(2)),
                        rs.getString(3),
                        rs.getString(4),
                        rs.getString(5),
                        rs.getLong(6)
                ));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query API token", e);
        }
    }

    public int countApiTokens() {
        return querySingleInt("SELECT COUNT(*) FROM api_tokens");
    }

    /**
     * Returns the highest {@link GovernanceRole} held by each API token {@code actor_key_id}.
     */
    public Map<String, GovernanceRole> findAllApiTokenRoles() {
        String sql = "SELECT actor_key_id, role FROM api_tokens";
        Map<String, GovernanceRole> out = new HashMap<>();
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String actorId = rs.getString(1);
                GovernanceRole role = parseRoleOrDefault(rs.getString(2), GovernanceRole.READONLY);
                out.merge(actorId, role, (a, b) -> b.rank() > a.rank() ? b : a);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query API token roles", e);
        }
        return out;
    }

    // ---- Enrollment Tokens ----

    /**
     * Non-destructive read-only check verifying that an enrollment token exists, is unused, and has not expired.
     */
    public Optional<HubModels.EnrollmentTokenRecord> peekValidEnrollmentToken(String tokenHash, long nowEpochSec) {
        String sql = """
                SELECT token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at
                FROM enrollment_tokens
                WHERE token_hash = ? AND used = 0 AND expires_at >= ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, tokenHash);
            ps.setLong(2, nowEpochSec);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new HubModels.EnrollmentTokenRecord(
                        rs.getString(1),
                        rs.getString(2),
                        rs.getString(3),
                        GovernanceRole.valueOf(rs.getString(4)),
                        rs.getInt(5) != 0,
                        rs.getLong(6),
                        rs.getLong(7)
                ));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to peek enrollment token", e);
        }
    }

    public void insertEnrollmentToken(HubModels.EnrollmentTokenRecord token) {
        String sql = """
                INSERT INTO enrollment_tokens (token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token.tokenHash());
            ps.setString(2, token.serverName());
            ps.setString(3, token.operatorClusterId());
            ps.setString(4, token.role().name());
            ps.setInt(5, token.used() ? 1 : 0);
            ps.setLong(6, token.expiresAtEpochSec());
            ps.setLong(7, token.createdAtEpochSec());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert enrollment token", e);
        }
    }

    /**
     * Atomically verifies an enrollment token is unused and unexpired, marks it used, and returns its metadata.
     */
    public Optional<HubModels.EnrollmentTokenRecord> consumeEnrollmentToken(String tokenHash, long nowEpochSec) {
        String selectSql = """
                SELECT token_hash, server_name, operator_cluster_id, role, used, expires_at, created_at
                FROM enrollment_tokens
                WHERE token_hash = ?
                """;
        String updateSql = """
                UPDATE enrollment_tokens
                SET used = 1
                WHERE token_hash = ? AND used = 0 AND expires_at >= ?
                """;
        try (Connection c = dataSource.getConnection()) {
            boolean prevAuto = c.getAutoCommit();
            c.setAutoCommit(false);
            try {
                HubModels.EnrollmentTokenRecord found = null;
                try (PreparedStatement ps = c.prepareStatement(selectSql)) {
                    ps.setString(1, tokenHash);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (rs.next()) {
                            found = new HubModels.EnrollmentTokenRecord(
                                    rs.getString(1),
                                    rs.getString(2),
                                    rs.getString(3),
                                    GovernanceRole.valueOf(rs.getString(4)),
                                    rs.getInt(5) != 0,
                                    rs.getLong(6),
                                    rs.getLong(7)
                            );
                        }
                    }
                }
                if (found == null || found.used() || found.expiresAtEpochSec() < nowEpochSec) {
                    c.rollback();
                    return Optional.empty();
                }
                try (PreparedStatement upd = c.prepareStatement(updateSql)) {
                    upd.setString(1, tokenHash);
                    upd.setLong(2, nowEpochSec);
                    int updated = upd.executeUpdate();
                    if (updated != 1) {
                        c.rollback();
                        return Optional.empty();
                    }
                }
                c.commit();
                return Optional.of(new HubModels.EnrollmentTokenRecord(
                        found.tokenHash(),
                        found.serverName(),
                        found.operatorClusterId(),
                        found.role(),
                        true,
                        found.expiresAtEpochSec(),
                        found.createdAtEpochSec()
                ));
            } catch (SQLException e) {
                c.rollback();
                throw e;
            } finally {
                c.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to consume enrollment token", e);
        }
    }

    // ---- Servers ----

    public void upsertServer(HubModels.ServerRecord record) {
        ServerNodeInfo info = record.info();
        String sql = """
                INSERT INTO servers (
                    key_id, server_name, operator_cluster_id, public_key_base64,
                    platform, platform_version, plugin_version,
                    credibility_score, appeal_survival_rate, slashed, steward,
                    registered_at, last_seen_at,
                    upheld_appeals, overturned_appeals, total_adjudicated,
                    rejected_reports, total_reports, slash_factor, role
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(key_id) DO UPDATE SET
                    server_name = excluded.server_name,
                    operator_cluster_id = excluded.operator_cluster_id,
                    public_key_base64 = excluded.public_key_base64,
                    platform = excluded.platform,
                    platform_version = excluded.platform_version,
                    plugin_version = excluded.plugin_version,
                    credibility_score = excluded.credibility_score,
                    appeal_survival_rate = excluded.appeal_survival_rate,
                    slashed = excluded.slashed,
                    steward = excluded.steward,
                    last_seen_at = excluded.last_seen_at,
                    upheld_appeals = excluded.upheld_appeals,
                    overturned_appeals = excluded.overturned_appeals,
                    total_adjudicated = excluded.total_adjudicated,
                    rejected_reports = excluded.rejected_reports,
                    total_reports = excluded.total_reports,
                    slash_factor = excluded.slash_factor,
                    role = excluded.role
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, info.keyId());
            ps.setString(2, info.serverName());
            ps.setString(3, info.operatorClusterId());
            ps.setString(4, info.publicKeyBase64());
            ps.setString(5, info.platform());
            ps.setString(6, info.platformVersion());
            ps.setString(7, info.pluginVersion());
            ps.setDouble(8, info.credibilityScore());
            ps.setDouble(9, info.appealSurvivalRate());
            ps.setInt(10, info.slashed() ? 1 : 0);
            ps.setInt(11, info.steward() ? 1 : 0);
            ps.setLong(12, info.registeredAtEpochSec());
            ps.setLong(13, info.lastSeenEpochSec());
            ps.setInt(14, record.upheldAppeals());
            ps.setInt(15, record.overturnedAppeals());
            ps.setInt(16, record.totalAdjudicated());
            ps.setInt(17, record.rejectedReports());
            ps.setInt(18, record.totalReports());
            ps.setDouble(19, record.slashFactor());
            ps.setString(20, record.role().name());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to upsert server " + info.keyId(), e);
        }
    }

    public Optional<HubModels.ServerRecord> findServerByKeyId(String keyId) {
        String sql = """
                SELECT key_id, server_name, operator_cluster_id, public_key_base64,
                       platform, platform_version, plugin_version,
                       credibility_score, appeal_survival_rate, slashed, steward,
                       registered_at, last_seen_at,
                       upheld_appeals, overturned_appeals, total_adjudicated,
                       rejected_reports, total_reports, slash_factor, role
                FROM servers
                WHERE key_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, keyId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readServerRecord(rs));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find server " + keyId, e);
        }
    }

    public List<HubModels.ServerRecord> listServerRecords() {
        String sql = """
                SELECT key_id, server_name, operator_cluster_id, public_key_base64,
                       platform, platform_version, plugin_version,
                       credibility_score, appeal_survival_rate, slashed, steward,
                       registered_at, last_seen_at,
                       upheld_appeals, overturned_appeals, total_adjudicated,
                       rejected_reports, total_reports, slash_factor, role
                FROM servers
                ORDER BY registered_at DESC
                """;
        List<HubModels.ServerRecord> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(readServerRecord(rs));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list servers", e);
        }
        return out;
    }

    public void updateServerLastSeen(String keyId, long lastSeenEpochSec) {
        String sql = "UPDATE servers SET last_seen_at = ? WHERE key_id = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, lastSeenEpochSec);
            ps.setString(2, keyId);
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.debug("Failed to update last_seen_at for {}: {}", keyId, e.getMessage());
        }
    }

    public int countServers() {
        return querySingleInt("SELECT COUNT(*) FROM servers");
    }

    private static HubModels.ServerRecord readServerRecord(ResultSet rs) throws SQLException {
        ServerNodeInfo info = new ServerNodeInfo(
                rs.getString(1),
                rs.getString(2),
                rs.getString(3),
                rs.getString(4),
                rs.getString(5),
                rs.getString(6),
                rs.getString(7),
                rs.getDouble(8),
                rs.getDouble(9),
                rs.getInt(10) != 0,
                rs.getInt(11) != 0,
                rs.getLong(12),
                rs.getLong(13)
        );
        GovernanceRole role = parseRoleOrDefault(rs.getString(20), GovernanceRole.MEMBER_SERVER);
        return new HubModels.ServerRecord(
                info,
                rs.getInt(14),
                rs.getInt(15),
                rs.getInt(16),
                rs.getInt(17),
                rs.getInt(18),
                rs.getDouble(19),
                role
        );
    }

    // ---- Evidence Bundles ----

    public void insertEvidenceBundle(
            String bundleId,
            String bundleSha256,
            String serverKeyId,
            EvidenceBundle bundle,
            boolean verified,
            long createdAtEpochSec
    ) {
        String checkSql = "SELECT server_key_id, bundle_sha256 FROM evidence_bundles WHERE bundle_id = ?";
        String insertSql = """
                INSERT INTO evidence_bundles (bundle_id, bundle_sha256, server_key_id, bundle_json, verified, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection()) {
            try (PreparedStatement check = c.prepareStatement(checkSql)) {
                check.setString(1, bundleId);
                try (ResultSet rs = check.executeQuery()) {
                    if (rs.next()) {
                        String existingOwner = rs.getString(1);
                        String existingSha = rs.getString(2);
                        if (!Objects.equals(existingOwner, serverKeyId)
                                || !CryptoUtils.constantTimeEquals(existingSha, bundleSha256)) {
                            throw HubException.conflict("Bundle ID already exists with different content/owner");
                        }
                        return;
                    }
                }
            }
            try (PreparedStatement ps = c.prepareStatement(insertSql)) {
                ps.setString(1, bundleId);
                ps.setString(2, bundleSha256);
                ps.setString(3, serverKeyId);
                ps.setString(4, SentinelGson.compact().toJson(bundle));
                ps.setInt(5, verified ? 1 : 0);
                ps.setLong(6, createdAtEpochSec);
                ps.executeUpdate();
            }
        } catch (HubException e) {
            throw e;
        } catch (SQLException e) {
            if (isUniqueConstraintViolation(e)) {
                throw HubException.conflict("Bundle ID already exists with different content/owner");
            }
            throw new IllegalStateException("Failed to persist evidence bundle " + bundleId, e);
        }
    }

    public Optional<EvidenceBundle> findEvidenceBundleById(String bundleId) {
        if (bundleId == null || bundleId.isBlank()) {
            return Optional.empty();
        }
        String sql = "SELECT bundle_json FROM evidence_bundles WHERE bundle_id = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, bundleId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.ofNullable(SentinelGson.compact().fromJson(rs.getString(1), EvidenceBundle.class));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to fetch evidence bundle " + bundleId, e);
        }
    }

    // ---- Reports ----

    public void insertReport(HubModels.ReportRecord record) {
        FederationReport r = record.report();
        String sql = """
                INSERT INTO reports (
                    report_id, server_key_id, operator_cluster_id,
                    reporter_json, target_json, target_uuid, target_username, target_canonical_key,
                    target_is_privileged, category, severity, evidence_tier, reason,
                    bundle_id, bundle_sha256, status, appeal_token,
                    created_at, updated_at, corroborating_clusters, server_credibility_at_time,
                    requires_steward, prior_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, r.reportId());
            ps.setString(2, r.serverKeyId());
            ps.setString(3, r.operatorClusterId());
            ps.setString(4, SentinelGson.compact().toJson(r.reporter()));
            ps.setString(5, SentinelGson.compact().toJson(r.target()));
            ps.setString(6, r.target().uuid().toLowerCase(Locale.ROOT));
            ps.setString(7, r.target().username());
            ps.setString(8, r.target().canonicalKey());
            ps.setInt(9, r.targetIsPrivileged() ? 1 : 0);
            ps.setString(10, r.category().name());
            ps.setString(11, r.severity().name());
            ps.setString(12, r.evidenceTier().name());
            ps.setString(13, r.reason());
            ps.setString(14, r.bundleId());
            ps.setString(15, r.bundleSha256());
            ps.setString(16, r.status().name());
            ps.setString(17, record.appealToken());
            ps.setLong(18, r.createdAtEpochSec());
            ps.setLong(19, r.updatedAtEpochSec());
            ps.setInt(20, r.corroboratingClusters());
            ps.setDouble(21, record.serverCredibilityAtTime());
            ps.setInt(22, record.requiresSteward() ? 1 : 0);
            if (record.priorStatus() != null) {
                ps.setString(23, record.priorStatus().name());
            } else {
                ps.setNull(23, Types.VARCHAR);
            }
            ps.executeUpdate();
        } catch (SQLException e) {
            if (isUniqueConstraintViolation(e)) {
                throw HubException.conflict("Duplicate reportId: " + r.reportId());
            }
            throw new IllegalStateException("Failed to insert report " + r.reportId(), e);
        }
    }

    public Optional<HubModels.ReportRecord> findReportById(String reportId) {
        String sql = """
                SELECT report_id, server_key_id, operator_cluster_id,
                       reporter_json, target_json, target_is_privileged,
                       category, severity, evidence_tier, reason,
                       bundle_id, bundle_sha256, status, appeal_token,
                       created_at, updated_at, corroborating_clusters, server_credibility_at_time,
                       requires_steward, prior_status
                FROM reports
                WHERE report_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reportId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readReportRecord(rs));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find report " + reportId, e);
        }
    }

    public List<FederationReport> listReports(ReportStatus statusFilter, String targetFilter, int limit) {
        StringBuilder sql = new StringBuilder("""
                SELECT report_id, server_key_id, operator_cluster_id,
                       reporter_json, target_json, target_is_privileged,
                       category, severity, evidence_tier, reason,
                       bundle_id, bundle_sha256, status, appeal_token,
                       created_at, updated_at, corroborating_clusters, server_credibility_at_time,
                       requires_steward, prior_status
                FROM reports
                WHERE 1=1
                """);
        List<Object> params = new ArrayList<>();
        if (statusFilter != null) {
            sql.append(" AND status = ?");
            params.add(statusFilter.name());
        }
        if (targetFilter != null && !targetFilter.isBlank()) {
            String q = targetFilter.trim().toLowerCase(Locale.ROOT);
            String noDash = q.replace("-", "");
            sql.append(" AND (LOWER(target_uuid) = ? OR REPLACE(LOWER(target_uuid), '-', '') = ? OR LOWER(target_username) = ? OR LOWER(target_canonical_key) = ?)");
            params.add(q);
            params.add(noDash);
            params.add(q);
            params.add(q);
        }
        sql.append(" ORDER BY created_at DESC LIMIT ?");
        params.add(Math.max(1, Math.min(limit, 500)));

        List<FederationReport> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                ps.setObject(i + 1, params.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(readReportRecord(rs).report());
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list reports", e);
        }
        return out;
    }

    public List<HubModels.ReportRecord> findReportsForPlayer(String query) {
        String q = query.trim().toLowerCase(Locale.ROOT);
        String noDash = q.replace("-", "");
        String sql = """
                SELECT report_id, server_key_id, operator_cluster_id,
                       reporter_json, target_json, target_is_privileged,
                       category, severity, evidence_tier, reason,
                       bundle_id, bundle_sha256, status, appeal_token,
                       created_at, updated_at, corroborating_clusters, server_credibility_at_time,
                       requires_steward, prior_status
                FROM reports
                WHERE LOWER(target_uuid) = ?
                   OR REPLACE(LOWER(target_uuid), '-', '') = ?
                   OR LOWER(target_username) = ?
                   OR LOWER(target_canonical_key) = ?
                ORDER BY created_at DESC
                """;
        List<HubModels.ReportRecord> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, q);
            ps.setString(2, noDash);
            ps.setString(3, q);
            ps.setString(4, q);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(readReportRecord(rs));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query player reports", e);
        }
        return out;
    }

    public int countDistinctActiveClustersForTarget(String canonicalKey) {
        String sql = """
                SELECT COUNT(DISTINCT operator_cluster_id)
                FROM reports
                WHERE target_canonical_key = ?
                  AND status NOT IN ('REJECTED', 'OVERTURNED')
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, canonicalKey);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to count corroborating clusters", e);
        }
    }

    public void updateCorroboratingClustersForTarget(String canonicalKey, int clusterCount, long updatedAtEpochSec) {
        String sql = """
                UPDATE reports
                SET corroborating_clusters = ?, updated_at = ?
                WHERE target_canonical_key = ?
                  AND status NOT IN ('REJECTED', 'OVERTURNED')
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, clusterCount));
            ps.setLong(2, updatedAtEpochSec);
            ps.setString(3, canonicalKey);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update corroborating clusters", e);
        }
    }

    public void updateReportState(
            String reportId,
            ReportStatus status,
            Severity severity,
            EvidenceTier evidenceTier,
            long updatedAtEpochSec
    ) {
        String sql = """
                UPDATE reports
                SET status = ?, severity = ?, evidence_tier = ?, updated_at = ?
                WHERE report_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, status.name());
            ps.setString(2, severity.name());
            ps.setString(3, evidenceTier.name());
            ps.setLong(4, updatedAtEpochSec);
            ps.setString(5, reportId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update report " + reportId, e);
        }
    }

    public void updateReportStateWithGovernance(
            String reportId,
            ReportStatus status,
            Severity severity,
            EvidenceTier evidenceTier,
            boolean requiresSteward,
            ReportStatus priorStatus,
            long updatedAtEpochSec
    ) {
        String sql = """
                UPDATE reports
                SET status = ?, severity = ?, evidence_tier = ?,
                    requires_steward = ?, prior_status = ?, updated_at = ?
                WHERE report_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, status.name());
            ps.setString(2, severity.name());
            ps.setString(3, evidenceTier.name());
            ps.setInt(4, requiresSteward ? 1 : 0);
            if (priorStatus != null) {
                ps.setString(5, priorStatus.name());
            } else {
                ps.setNull(5, Types.VARCHAR);
            }
            ps.setLong(6, updatedAtEpochSec);
            ps.setString(7, reportId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update report governance state " + reportId, e);
        }
    }

    public int countOpenReports() {
        return querySingleInt("SELECT COUNT(*) FROM reports WHERE status IN ('OPEN', 'UNDER_REVIEW', 'ESCALATED_STEWARD')");
    }

    public List<String> listActiveFederatableTargetKeys() {
        String sql = "SELECT DISTINCT target_canonical_key FROM reports "
                + "WHERE status NOT IN ('REJECTED', 'OVERTURNED') "
                + "AND (target_canonical_key LIKE 'mojang:%' OR target_canonical_key LIKE 'xuid:%') "
                + "ORDER BY target_canonical_key ASC";
        List<String> keys = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String k = rs.getString(1);
                if (k != null && !k.isBlank()) {
                    keys.add(k);
                }
            }
            return keys;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list active federatable targets", e);
        }
    }

    private static HubModels.ReportRecord readReportRecord(ResultSet rs) throws SQLException {
        PlayerIdentity reporter = SentinelGson.compact().fromJson(rs.getString(4), PlayerIdentity.class);
        PlayerIdentity target = SentinelGson.compact().fromJson(rs.getString(5), PlayerIdentity.class);
        ReportStatus status = ReportStatus.valueOf(rs.getString(13));
        boolean targetIsPrivileged = rs.getInt(6) != 0;
        FederationReport report = new FederationReport(
                rs.getString(1),
                rs.getString(2),
                rs.getString(3),
                reporter,
                target,
                targetIsPrivileged,
                IncidentCategory.valueOf(rs.getString(7)),
                Severity.valueOf(rs.getString(8)),
                EvidenceTier.valueOf(rs.getString(9)),
                rs.getString(10),
                rs.getString(11),
                rs.getString(12),
                status,
                rs.getLong(15),
                rs.getLong(16),
                rs.getInt(17)
        );
        boolean requiresSteward = rs.getInt(19) != 0 || targetIsPrivileged || status == ReportStatus.ESCALATED_STEWARD;
        String priorRaw = rs.getString(20);
        ReportStatus priorStatus = null;
        if (priorRaw != null && !priorRaw.isBlank()) {
            try {
                priorStatus = ReportStatus.valueOf(priorRaw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                priorStatus = null;
            }
        }
        return new HubModels.ReportRecord(report, rs.getString(14), rs.getDouble(18), requiresSteward, priorStatus);
    }

    // ---- Review Votes ----

    public void insertReviewVote(ReviewVote vote) {
        String sql = """
                INSERT INTO review_votes (
                    vote_id, report_id, reviewer_key_id, reviewer_cluster_id,
                    decision, recommended_severity, verified_tier, rationale, voted_at, signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, vote.voteId());
            ps.setString(2, vote.reportId());
            ps.setString(3, vote.reviewerKeyId());
            ps.setString(4, vote.reviewerClusterId());
            ps.setString(5, vote.decision());
            ps.setString(6, vote.recommendedSeverity().name());
            ps.setString(7, vote.verifiedTier().name());
            ps.setString(8, vote.rationale());
            ps.setLong(9, vote.votedAtEpochSec());
            ps.setString(10, vote.signature());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert review vote", e);
        }
    }

    public List<ReviewVote> listVotesForReport(String reportId) {
        String sql = """
                SELECT vote_id, report_id, reviewer_key_id, reviewer_cluster_id,
                       decision, recommended_severity, verified_tier, rationale, voted_at, signature
                FROM review_votes
                WHERE report_id = ?
                ORDER BY voted_at ASC
                """;
        List<ReviewVote> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reportId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new ReviewVote(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getString(5),
                            Severity.valueOf(rs.getString(6)),
                            EvidenceTier.valueOf(rs.getString(7)),
                            rs.getString(8),
                            rs.getLong(9),
                            rs.getString(10)
                    ));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list review votes", e);
        }
        return out;
    }

    public boolean hasReviewerVoted(String reportId, String reviewerKeyId) {
        String sql = "SELECT 1 FROM review_votes WHERE report_id = ? AND reviewer_key_id = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reportId);
            ps.setString(2, reviewerKeyId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check existing reviewer vote", e);
        }
    }

    // ---- Appeals ----

    public void insertAppeal(AppealCase appeal) {
        String sql = """
                INSERT INTO appeals (
                    appeal_id, report_id, appeal_token, appellant_json, statement,
                    status, reviewer_key_id, verdict_note, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, appeal.appealId());
            ps.setString(2, appeal.reportId());
            ps.setString(3, appeal.appealToken());
            ps.setString(4, SentinelGson.compact().toJson(appeal.appellant()));
            ps.setString(5, appeal.statement());
            ps.setString(6, appeal.status());
            ps.setString(7, appeal.reviewerKeyId());
            ps.setString(8, appeal.verdictNote());
            ps.setLong(9, appeal.createdAtEpochSec());
            ps.setLong(10, appeal.resolvedAtEpochSec());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert appeal " + appeal.appealId(), e);
        }
    }

    public Optional<AppealCase> findAppealById(String appealId) {
        String sql = """
                SELECT appeal_id, report_id, appeal_token, appellant_json, statement,
                       status, reviewer_key_id, verdict_note, created_at, resolved_at
                FROM appeals
                WHERE appeal_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, appealId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readAppeal(rs, true));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find appeal " + appealId, e);
        }
    }

    public boolean hasPendingAppealForReport(String reportId) {
        String sql = "SELECT 1 FROM appeals WHERE report_id = ? AND status IN ('OPEN', 'PENDING', 'UNDER_REVIEW')";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reportId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check pending appeals", e);
        }
    }

    public List<AppealCase> listAppeals(boolean includeTokens) {
        String sql = """
                SELECT appeal_id, report_id, appeal_token, appellant_json, statement,
                       status, reviewer_key_id, verdict_note, created_at, resolved_at
                FROM appeals
                ORDER BY created_at DESC
                """;
        List<AppealCase> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(readAppeal(rs, includeTokens));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list appeals", e);
        }
        return out;
    }

    public void updateAppealResolution(
            String appealId,
            String status,
            String reviewerKeyId,
            String verdictNote,
            long resolvedAtEpochSec
    ) {
        String sql = """
                UPDATE appeals
                SET status = ?, reviewer_key_id = ?, verdict_note = ?, resolved_at = ?
                WHERE appeal_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, status);
            ps.setString(2, reviewerKeyId);
            ps.setString(3, verdictNote);
            ps.setLong(4, resolvedAtEpochSec);
            ps.setString(5, appealId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update appeal " + appealId, e);
        }
    }

    public int countPendingAppeals() {
        return querySingleInt("SELECT COUNT(*) FROM appeals WHERE status IN ('OPEN', 'PENDING', 'UNDER_REVIEW')");
    }

    private static AppealCase readAppeal(ResultSet rs, boolean includeToken) throws SQLException {
        PlayerIdentity appellant = SentinelGson.compact().fromJson(rs.getString(4), PlayerIdentity.class);
        return new AppealCase(
                rs.getString(1),
                rs.getString(2),
                includeToken ? rs.getString(3) : "",
                appellant,
                rs.getString(5),
                rs.getString(6),
                rs.getString(7),
                rs.getString(8),
                rs.getLong(9),
                rs.getLong(10)
        );
    }

    // ---- Punishments ----

    public void insertPunishment(PunishmentSyncEvent event, long updatedAtEpochSec) {
        String sql = """
                INSERT INTO punishments (
                    event_id, server_key_id, operator_cluster_id, target_json,
                    target_uuid, target_username, action, reason, bundle_sha256,
                    issued_at, expires_at, revoked, revoked_reason, signature, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, event.eventId());
            ps.setString(2, event.serverKeyId());
            ps.setString(3, event.operatorClusterId());
            ps.setString(4, SentinelGson.compact().toJson(event.target()));
            ps.setString(5, event.target().uuid().toLowerCase(Locale.ROOT));
            ps.setString(6, event.target().username());
            ps.setString(7, event.action().name());
            ps.setString(8, event.reason());
            ps.setString(9, event.bundleSha256() == null ? "" : event.bundleSha256());
            ps.setLong(10, event.issuedAtEpochSec());
            if (event.expiresAtEpochSec() != null) {
                ps.setLong(11, event.expiresAtEpochSec());
            } else {
                ps.setNull(11, Types.BIGINT);
            }
            ps.setInt(12, event.revoked() ? 1 : 0);
            ps.setString(13, event.revokedReason());
            ps.setString(14, event.signature());
            ps.setLong(15, updatedAtEpochSec);
            ps.executeUpdate();
        } catch (SQLException e) {
            if (isUniqueConstraintViolation(e)) {
                throw HubException.conflict("Duplicate punishment eventId: " + event.eventId());
            }
            throw new IllegalStateException("Failed to insert punishment " + event.eventId(), e);
        }
    }

    public Optional<PunishmentSyncEvent> findPunishmentById(String eventId) {
        String sql = """
                SELECT event_id, server_key_id, operator_cluster_id, target_json,
                       action, reason, bundle_sha256, issued_at, expires_at,
                       revoked, revoked_reason, signature
                FROM punishments
                WHERE event_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, eventId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readPunishment(rs));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find punishment " + eventId, e);
        }
    }

    public List<PunishmentSyncEvent> listPunishments(long sinceEpochSec, int limit) {
        int clamped = Math.max(1, Math.min(limit, 500));
        List<PunishmentSyncEvent> out = new ArrayList<>();
        if (sinceEpochSec > 0L) {
            String sql = """
                    SELECT event_id, server_key_id, operator_cluster_id, target_json,
                           action, reason, bundle_sha256, issued_at, expires_at,
                           revoked, revoked_reason, signature
                    FROM punishments
                    WHERE updated_at > ?
                    ORDER BY updated_at ASC
                    LIMIT ?
                    """;
            try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
                ps.setLong(1, sinceEpochSec);
                ps.setInt(2, clamped);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(readPunishment(rs));
                    }
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed to list punishments since " + sinceEpochSec, e);
            }
        } else {
            String sql = """
                    SELECT event_id, server_key_id, operator_cluster_id, target_json,
                           action, reason, bundle_sha256, issued_at, expires_at,
                           revoked, revoked_reason, signature
                    FROM punishments
                    ORDER BY updated_at DESC, issued_at DESC
                    LIMIT ?
                    """;
            try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
                ps.setInt(1, clamped);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(readPunishment(rs));
                    }
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed to list punishments", e);
            }
        }
        return out;
    }

    public List<PunishmentSyncEvent> findPunishmentsForPlayer(String query) {
        String q = query.trim().toLowerCase(Locale.ROOT);
        String noDash = q.replace("-", "");
        String sql = """
                SELECT event_id, server_key_id, operator_cluster_id, target_json,
                       action, reason, bundle_sha256, issued_at, expires_at,
                       revoked, revoked_reason, signature
                FROM punishments
                WHERE LOWER(target_uuid) = ?
                   OR REPLACE(LOWER(target_uuid), '-', '') = ?
                   OR LOWER(target_username) = ?
                ORDER BY issued_at DESC
                """;
        List<PunishmentSyncEvent> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, q);
            ps.setString(2, noDash);
            ps.setString(3, q);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(readPunishment(rs));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query player punishments", e);
        }
        return out;
    }

    public void revokePunishment(String eventId, String reason, long updatedAtEpochSec) {
        String sql = """
                UPDATE punishments
                SET revoked = 1,
                    revoked_reason = ?,
                    updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END
                WHERE event_id = ?
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reason);
            ps.setLong(2, updatedAtEpochSec);
            ps.setLong(3, updatedAtEpochSec);
            ps.setString(4, eventId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to revoke punishment " + eventId, e);
        }
    }

    public int revokePunishmentsByBundleSha(
            String bundleSha256,
            String targetUuid,
            String reason,
            long updatedAtEpochSec
    ) {
        if (bundleSha256 == null || bundleSha256.isBlank() || targetUuid == null || targetUuid.isBlank()) {
            return 0;
        }
        String normalizedBundleSha = bundleSha256.trim();
        String normalizedTargetUuid = targetUuid.trim().toLowerCase(Locale.ROOT);
        String sql = """
                UPDATE punishments
                SET revoked = 1,
                    revoked_reason = ?,
                    updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END
                WHERE bundle_sha256 = ? AND bundle_sha256 <> '' AND target_uuid = ? AND revoked = 0
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, reason);
            ps.setLong(2, updatedAtEpochSec);
            ps.setLong(3, updatedAtEpochSec);
            ps.setString(4, normalizedBundleSha);
            ps.setString(5, normalizedTargetUuid);
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to auto-revoke punishments for bundle " + normalizedBundleSha, e);
        }
    }

    private static PunishmentSyncEvent readPunishment(ResultSet rs) throws SQLException {
        PlayerIdentity target = SentinelGson.compact().fromJson(rs.getString(4), PlayerIdentity.class);
        long expVal = rs.getLong(9);
        Long expiresAt = rs.wasNull() ? null : expVal;
        return new PunishmentSyncEvent(
                rs.getString(1),
                rs.getString(2),
                rs.getString(3),
                target,
                EnforcementAction.valueOf(rs.getString(5)),
                rs.getString(6),
                rs.getString(7),
                rs.getLong(8),
                expiresAt,
                rs.getInt(10) != 0,
                rs.getString(11),
                rs.getString(12)
        );
    }

    // ---- Anomaly Alerts ----

    public void insertAnomaly(AnomalyAlert alert, String bundleId) {
        String sql = """
                INSERT INTO anomaly_alerts (
                    alert_id, server_key_id, actor_json, actor_is_privileged,
                    category, severity, rate_per_second, event_count, server_mspt,
                    world, x, y, z, brake_triggered, description, bundle_id, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, alert.alertId());
            ps.setString(2, alert.serverKeyId());
            ps.setString(3, SentinelGson.compact().toJson(alert.actor()));
            ps.setInt(4, alert.actorIsPrivileged() ? 1 : 0);
            ps.setString(5, alert.category().name());
            ps.setString(6, alert.severity().name());
            ps.setDouble(7, alert.ratePerSecond());
            ps.setInt(8, alert.eventCount());
            ps.setDouble(9, alert.serverMspt());
            ps.setString(10, alert.world() == null ? "" : alert.world());
            ps.setInt(11, alert.x());
            ps.setInt(12, alert.y());
            ps.setInt(13, alert.z());
            ps.setInt(14, alert.brakeTriggered() ? 1 : 0);
            ps.setString(15, alert.description() == null ? "" : alert.description());
            ps.setString(16, bundleId);
            ps.setLong(17, alert.detectedAtEpochSec());
            ps.executeUpdate();
        } catch (SQLException e) {
            if (isUniqueConstraintViolation(e)) {
                throw HubException.conflict("Duplicate anomaly alertId: " + alert.alertId());
            }
            throw new IllegalStateException("Failed to insert anomaly alert " + alert.alertId(), e);
        }
    }

    public boolean existsAnomalyById(String alertId) {
        if (alertId == null || alertId.isBlank()) {
            return false;
        }
        String sql = "SELECT 1 FROM anomaly_alerts WHERE alert_id = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, alertId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check anomaly existence " + alertId, e);
        }
    }

    public List<AnomalyAlert> listAnomalies(int limit) {
        String sql = """
                SELECT alert_id, server_key_id, actor_json, actor_is_privileged,
                       category, severity, rate_per_second, event_count, server_mspt,
                       world, x, y, z, brake_triggered, description, detected_at
                FROM anomaly_alerts
                ORDER BY detected_at DESC
                LIMIT ?
                """;
        List<AnomalyAlert> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, Math.min(limit, 500)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    PlayerIdentity actor = SentinelGson.compact().fromJson(rs.getString(3), PlayerIdentity.class);
                    out.add(new AnomalyAlert(
                            rs.getString(1),
                            rs.getString(2),
                            actor,
                            rs.getInt(4) != 0,
                            IncidentCategory.valueOf(rs.getString(5)),
                            Severity.valueOf(rs.getString(6)),
                            rs.getDouble(7),
                            rs.getInt(8),
                            rs.getDouble(9),
                            rs.getString(10),
                            rs.getInt(11),
                            rs.getInt(12),
                            rs.getInt(13),
                            rs.getInt(14) != 0,
                            rs.getString(15),
                            rs.getLong(16)
                    ));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list anomaly alerts", e);
        }
        return out;
    }

    // ---- Audit Log ----

    public void insertAuditEntry(AuditLogEntry entry) {
        String sql = """
                INSERT INTO audit_log (
                    seq, prev_entry_hash, entry_hash, actor_key_id,
                    event_type, subject_hash, payload_json, timestamp_epoch_sec, actor_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, entry.seq());
            ps.setString(2, entry.prevEntryHash());
            ps.setString(3, entry.entryHash());
            ps.setString(4, entry.actorKeyId());
            ps.setString(5, entry.eventType());
            ps.setString(6, entry.subjectHash());
            ps.setString(7, entry.payloadJson());
            ps.setLong(8, entry.timestampEpochSec());
            ps.setString(9, entry.actorSignature());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to persist audit_log entry #" + entry.seq(), e);
        }
    }

    public List<AuditLogEntry> loadAllAuditEntries() {
        String sql = """
                SELECT seq, prev_entry_hash, entry_hash, actor_key_id,
                       event_type, subject_hash, payload_json, timestamp_epoch_sec, actor_signature
                FROM audit_log
                ORDER BY seq ASC
                """;
        List<AuditLogEntry> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                out.add(new AuditLogEntry(
                        rs.getLong(1),
                        rs.getString(2),
                        rs.getString(3),
                        rs.getString(4),
                        rs.getString(5),
                        rs.getString(6),
                        rs.getString(7),
                        rs.getLong(8),
                        rs.getString(9)
                ));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load audit_log entries", e);
        }
        return out;
    }

    // ---- Evasion Signals (Tier 3 Opt-In, Hard 30-Day TTL Purge) ----

    public void insertEvasionSignal(EvasionSignalRow row) {
        String sql = """
                INSERT INTO evasion_signals (
                    signal_id, server_key_id, ip_token, canonical_player_key,
                    asn, asn_category, client_sig, seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, row.signalId());
            ps.setString(2, row.serverKeyId());
            ps.setString(3, row.ipToken());
            ps.setString(4, row.canonicalPlayerKey());
            ps.setInt(5, row.asn());
            ps.setString(6, row.asnCategory());
            ps.setString(7, row.clientSig());
            ps.setLong(8, row.seenAtEpochSec());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert evasion signal", e);
        }
    }

    public int purgeExpiredEvasionSignals(long cutoffEpochSec) {
        String sql = "DELETE FROM evasion_signals WHERE seen_at < ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, cutoffEpochSec);
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to purge expired evasion signals", e);
        }
    }

    public int countDistinctPlayersByIpToken(String ipToken, long cutoffEpochSec) {
        String sql = "SELECT COUNT(DISTINCT canonical_player_key) FROM evasion_signals WHERE ip_token = ? AND seen_at >= ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, ipToken);
            ps.setLong(2, cutoffEpochSec);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to count correlated players on ip_token", e);
        }
    }

    public Set<String> findDistinctPlayersByIpToken(String ipToken, long cutoffEpochSec) {
        String sql = "SELECT DISTINCT canonical_player_key FROM evasion_signals WHERE ip_token = ? AND seen_at >= ?";
        Set<String> out = new LinkedHashSet<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, ipToken);
            ps.setLong(2, cutoffEpochSec);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String key = rs.getString(1);
                    if (key != null && !key.isBlank()) {
                        out.add(key);
                    }
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list correlated players on ip_token", e);
        }
        return out;
    }

    /**
     * Returns {@code true} iff {@code canonicalPlayerKey} has at least one active (unrevoked, unexpired)
     * ban/quarantine punishment OR at least one {@code CONFIRMED} {@code SEVERE}/{@code CRITICAL} report.
     */
    public boolean hasActiveBanOrConfirmedSevereReport(String canonicalPlayerKey, long nowEpochSec) {
        if (canonicalPlayerKey == null || canonicalPlayerKey.isBlank()) {
            return false;
        }
        String keyLower = canonicalPlayerKey.trim().toLowerCase(Locale.ROOT);
        String reportSql = """
                SELECT 1
                FROM reports
                WHERE LOWER(target_canonical_key) = ?
                  AND status = 'CONFIRMED'
                  AND severity IN ('SEVERE', 'CRITICAL')
                LIMIT 1
                """;
        try (Connection c = dataSource.getConnection()) {
            try (PreparedStatement ps = c.prepareStatement(reportSql)) {
                ps.setString(1, keyLower);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return true;
                    }
                }
            }

            int lastColon = keyLower.lastIndexOf(':');
            String uuidPart = lastColon >= 0 ? keyLower.substring(lastColon + 1) : keyLower;
            String punSql = """
                    SELECT target_json, action, expires_at
                    FROM punishments
                    WHERE LOWER(target_uuid) = ?
                      AND revoked = 0
                    """;
            try (PreparedStatement ps = c.prepareStatement(punSql)) {
                ps.setString(1, uuidPart);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        PlayerIdentity target = SentinelGson.compact().fromJson(rs.getString(1), PlayerIdentity.class);
                        if (target == null || !target.canonicalKey().equalsIgnoreCase(keyLower)) {
                            continue;
                        }
                        EnforcementAction action = EnforcementAction.valueOf(rs.getString(2));
                        if (action != EnforcementAction.DENY_JOIN
                                && action != EnforcementAction.TEMP_BAN
                                && action != EnforcementAction.SOFT_QUARANTINE) {
                            continue;
                        }
                        long exp = rs.getLong(3);
                        boolean noExpiry = rs.wasNull() || exp <= 0L;
                        if (noExpiry || exp > nowEpochSec) {
                            return true;
                        }
                    }
                }
            }
            return false;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check active sanctions for " + canonicalPlayerKey, e);
        }
    }

    public List<EvasionSignalRow> findRecentEvasionSignalsForPlayer(String canonicalPlayerKey, long cutoffEpochSec) {
        String sql = """
                SELECT signal_id, server_key_id, ip_token, canonical_player_key,
                       asn, asn_category, client_sig, seen_at
                FROM evasion_signals
                WHERE canonical_player_key = ? AND seen_at >= ?
                ORDER BY seen_at DESC
                LIMIT 50
                """;
        List<EvasionSignalRow> out = new ArrayList<>();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, canonicalPlayerKey);
            ps.setLong(2, cutoffEpochSec);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(new EvasionSignalRow(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getInt(5),
                            rs.getString(6),
                            rs.getString(7),
                            rs.getLong(8)
                    ));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query player evasion signals", e);
        }
        return out;
    }

    // ---- Utilities ----

    private int querySingleInt(String sql) {
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to execute count query: " + sql, e);
        }
    }

    private static boolean isUniqueConstraintViolation(SQLException e) {
        SQLException cur = e;
        while (cur != null) {
            String state = cur.getSQLState();
            if ("23505".equals(state) || "23000".equals(state)) {
                return true;
            }
            if (cur.getErrorCode() == 19) {
                String msg = cur.getMessage();
                if (msg != null && (msg.contains("UNIQUE") || msg.contains("PRIMARY KEY"))) {
                    return true;
                }
            }
            String msg = cur.getMessage();
            if (msg != null && (msg.contains("UNIQUE constraint failed")
                    || msg.contains("PRIMARY KEY constraint failed")
                    || msg.contains("duplicate key value violates unique constraint"))) {
                return true;
            }
            cur = cur.getNextException();
        }
        return false;
    }

    private static GovernanceRole parseRoleOrDefault(String raw, GovernanceRole fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return GovernanceRole.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    @Override
    public void close() {
        dataSource.close();
    }
}
