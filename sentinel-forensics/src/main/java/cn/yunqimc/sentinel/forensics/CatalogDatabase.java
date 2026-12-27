package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ActorKind;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Lightweight SQLite catalog (WAL mode, batched transactions) persisting dictionary tables
 * (worlds, actors, subjects), segment metadata (including 1024-bit actor Bloom), and WAL checkpoints.
 */
final class CatalogDatabase implements AutoCloseable {
    record WorldRow(int id, String name) {}
    record ActorRow(int id, ActorKind kind, String actorKey, String displayName) {}
    record SubjectRow(int id, String name) {}
    record SegmentRow(
            long segmentId,
            String relPath,
            long baseEpochSec,
            long minEpochSec,
            long maxEpochSec,
            int recordCount,
            long logicalEventCount,
            int blockCount,
            long fileSizeBytes,
            long actionMask,
            byte[] actorBloom1024
    ) {}

    private final Path dbPath;
    private final Connection conn;

    CatalogDatabase(Path dbPath) throws IOException {
        this.dbPath = dbPath;
        Path parent = dbPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            this.conn = DriverManager.getConnection("jdbc:sqlite:" + dbPath.toAbsolutePath());
            initSchema();
        } catch (SQLException e) {
            throw new IOException("Failed to initialize forensic catalog.db at " + dbPath, e);
        }
    }

    private void initSchema() throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("PRAGMA journal_mode = WAL");
            st.execute("PRAGMA synchronous = FULL");
            st.execute("PRAGMA busy_timeout = 5000");
            st.execute("PRAGMA temp_store = MEMORY");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS worlds (
                        id INTEGER PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE
                    )
                    """);
            st.execute("""
                    CREATE TABLE IF NOT EXISTS actors (
                        id INTEGER PRIMARY KEY,
                        kind INTEGER NOT NULL,
                        actor_key TEXT NOT NULL UNIQUE,
                        display_name TEXT NOT NULL
                    )
                    """);
            st.execute("""
                    CREATE TABLE IF NOT EXISTS subjects (
                        id INTEGER PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE
                    )
                    """);
            st.execute("""
                    CREATE TABLE IF NOT EXISTS segments (
                        segment_id INTEGER PRIMARY KEY,
                        rel_path TEXT NOT NULL UNIQUE,
                        base_epoch_sec INTEGER NOT NULL,
                        min_epoch_sec INTEGER NOT NULL,
                        max_epoch_sec INTEGER NOT NULL,
                        record_count INTEGER NOT NULL,
                        logical_event_count INTEGER NOT NULL,
                        block_count INTEGER NOT NULL,
                        file_size_bytes INTEGER NOT NULL,
                        action_mask INTEGER NOT NULL,
                        actor_bloom BLOB NOT NULL
                    )
                    """);
            st.execute("CREATE INDEX IF NOT EXISTS idx_segments_time ON segments(min_epoch_sec, max_epoch_sec)");
            st.execute("""
                    CREATE TABLE IF NOT EXISTS meta (
                        k TEXT PRIMARY KEY,
                        v TEXT NOT NULL
                    )
                    """);
        }
    }

    synchronized List<WorldRow> loadWorlds() throws IOException {
        List<WorldRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT id, name FROM worlds ORDER BY id ASC")) {
            while (rs.next()) {
                out.add(new WorldRow(rs.getInt(1), rs.getString(2)));
            }
        } catch (SQLException e) {
            throw new IOException("Failed to load worlds from catalog.db", e);
        }
        return out;
    }

    synchronized List<ActorRow> loadActors() throws IOException {
        List<ActorRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT id, kind, actor_key, display_name FROM actors ORDER BY id ASC")) {
            while (rs.next()) {
                out.add(new ActorRow(
                        rs.getInt(1),
                        ActorKind.fromCode(rs.getInt(2)),
                        rs.getString(3),
                        rs.getString(4)
                ));
            }
        } catch (SQLException e) {
            throw new IOException("Failed to load actors from catalog.db", e);
        }
        return out;
    }

    synchronized List<SubjectRow> loadSubjects() throws IOException {
        List<SubjectRow> out = new ArrayList<>();
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT id, name FROM subjects ORDER BY id ASC")) {
            while (rs.next()) {
                out.add(new SubjectRow(rs.getInt(1), rs.getString(2)));
            }
        } catch (SQLException e) {
            throw new IOException("Failed to load subjects from catalog.db", e);
        }
        return out;
    }

    synchronized List<SegmentRow> loadSegments() throws IOException {
        List<SegmentRow> out = new ArrayList<>();
        String sql = """
                SELECT segment_id, rel_path, base_epoch_sec, min_epoch_sec, max_epoch_sec,
                       record_count, logical_event_count, block_count, file_size_bytes,
                       action_mask, actor_bloom
                FROM segments
                ORDER BY max_epoch_sec DESC, segment_id DESC
                """;
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                out.add(new SegmentRow(
                        rs.getLong(1),
                        rs.getString(2),
                        rs.getLong(3),
                        rs.getLong(4),
                        rs.getLong(5),
                        rs.getInt(6),
                        rs.getLong(7),
                        rs.getInt(8),
                        rs.getLong(9),
                        rs.getLong(10),
                        rs.getBytes(11)
                ));
            }
        } catch (SQLException e) {
            throw new IOException("Failed to load segments from catalog.db", e);
        }
        return out;
    }

    synchronized void upsertDictionaryBatch(
            List<WorldRow> worlds,
            List<ActorRow> actors,
            List<SubjectRow> subjects
    ) throws IOException {
        if (worlds.isEmpty() && actors.isEmpty() && subjects.isEmpty()) {
            return;
        }
        boolean prevAuto = true;
        try {
            prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);

            if (!worlds.isEmpty()) {
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO worlds(id, name) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name")) {
                    for (WorldRow w : worlds) {
                        ps.setInt(1, w.id());
                        ps.setString(2, w.name());
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
            }

            if (!actors.isEmpty()) {
                try (PreparedStatement ps = conn.prepareStatement(
                        """
                        INSERT INTO actors(id, kind, actor_key, display_name) VALUES(?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, display_name = excluded.display_name
                        """)) {
                    for (ActorRow a : actors) {
                        ps.setInt(1, a.id());
                        ps.setInt(2, a.kind().code());
                        ps.setString(3, a.actorKey());
                        ps.setString(4, a.displayName());
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
            }

            if (!subjects.isEmpty()) {
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO subjects(id, name) VALUES(?, ?) ON CONFLICT(id) DO NOTHING")) {
                    for (SubjectRow s : subjects) {
                        ps.setInt(1, s.id());
                        ps.setString(2, s.name());
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
            }

            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw new IOException("Failed to batch-write dictionary to catalog.db", e);
        } finally {
            restoreAutoCommitQuietly(prevAuto);
        }
    }

    synchronized void insertSegmentsAndCheckpoint(List<SegmentRow> segments, long sealedWalId) throws IOException {
        boolean prevAuto = true;
        try {
            prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);

            if (!segments.isEmpty()) {
                String sql = """
                        INSERT INTO segments(
                            segment_id, rel_path, base_epoch_sec, min_epoch_sec, max_epoch_sec,
                            record_count, logical_event_count, block_count, file_size_bytes,
                            action_mask, actor_bloom
                        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(segment_id) DO UPDATE SET
                            rel_path = excluded.rel_path,
                            file_size_bytes = excluded.file_size_bytes
                        """;
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    for (SegmentRow seg : segments) {
                        ps.setLong(1, seg.segmentId());
                        ps.setString(2, seg.relPath());
                        ps.setLong(3, seg.baseEpochSec());
                        ps.setLong(4, seg.minEpochSec());
                        ps.setLong(5, seg.maxEpochSec());
                        ps.setInt(6, seg.recordCount());
                        ps.setLong(7, seg.logicalEventCount());
                        ps.setInt(8, seg.blockCount());
                        ps.setLong(9, seg.fileSizeBytes());
                        ps.setLong(10, seg.actionMask());
                        ps.setBytes(11, seg.actorBloom1024());
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
            }

            if (sealedWalId >= 0L) {
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO meta(k, v) VALUES('last_sealed_wal_id', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v")) {
                    ps.setString(1, Long.toString(sealedWalId));
                    ps.executeUpdate();
                }
            }

            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw new IOException("Failed to register segments in catalog.db", e);
        } finally {
            restoreAutoCommitQuietly(prevAuto);
        }
    }

    synchronized void deleteSegments(Collection<Long> segmentIds) throws IOException {
        if (segmentIds.isEmpty()) {
            return;
        }
        boolean prevAuto = true;
        try {
            prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM segments WHERE segment_id = ?")) {
                for (Long id : segmentIds) {
                    ps.setLong(1, id);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly();
            throw new IOException("Failed to delete expired segments from catalog.db", e);
        } finally {
            restoreAutoCommitQuietly(prevAuto);
        }
    }

    synchronized long getMetaLong(String key, long defaultValue) throws IOException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT v FROM meta WHERE k = ?")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Long.parseLong(rs.getString(1));
                }
            }
        } catch (SQLException | NumberFormatException e) {
            throw new IOException("Failed to read meta key " + key, e);
        }
        return defaultValue;
    }

    synchronized int synchronousMode() throws IOException {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA synchronous")) {
            return rs.next() ? rs.getInt(1) : -1;
        } catch (SQLException e) {
            throw new IOException("Failed to query PRAGMA synchronous", e);
        }
    }

    synchronized long maxSegmentId() throws IOException {
        try (Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT COALESCE(MAX(segment_id), 0) FROM segments")) {
            return rs.next() ? rs.getLong(1) : 0L;
        } catch (SQLException e) {
            throw new IOException("Failed to query max segment_id", e);
        }
    }

    long diskSizeBytes() {
        long total = sizeIfExists(dbPath);
        total += sizeIfExists(Path.of(dbPath.toString() + "-wal"));
        total += sizeIfExists(Path.of(dbPath.toString() + "-shm"));
        return total;
    }

    private static long sizeIfExists(Path p) {
        try {
            return Files.exists(p) ? Files.size(p) : 0L;
        } catch (IOException e) {
            return 0L;
        }
    }

    private void rollbackQuietly() {
        try {
            conn.rollback();
        } catch (SQLException ignored) {
        }
    }

    private void restoreAutoCommitQuietly(boolean prevAuto) {
        try {
            conn.setAutoCommit(prevAuto);
        } catch (SQLException ignored) {
        }
    }

    @Override
    public synchronized void close() throws IOException {
        try {
            if (!conn.isClosed()) {
                conn.close();
            }
        } catch (SQLException e) {
            throw new IOException("Failed to close catalog.db", e);
        }
    }
}
