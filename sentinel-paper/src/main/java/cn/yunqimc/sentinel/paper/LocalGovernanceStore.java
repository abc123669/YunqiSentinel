package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.risk.AdjudicatedIncident;
import cn.yunqimc.sentinel.risk.CleanPlaytimeRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Zero-external-DB JSON state store ({@code dataFolder/local-state.json}) supporting standalone
 * offline operation and hybrid federation caching.
 *
 * <p>Privacy invariant: NEVER stores raw IPv4/IPv6 addresses on disk. Only rotating keyed
 * HMAC-SHA256 {@code ipTokenHex} and coarse normalized prefixes/ASNs are persisted for local
 * ban-evasion correlation.
 *
 * <p>Performance invariant: all runtime mutations schedule debounced asynchronous disk writes
 * off the Paper/Folia tick threads; synchronous disk flush occurs ONLY on {@link #saveNow()}
 * (e.g. plugin shutdown).
 */
public final class LocalGovernanceStore implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(LocalGovernanceStore.class);
    public static final String STATE_FILE = "local-state.json";
    private static final long SAVE_DEBOUNCE_MS = 250L;
    private static final int MAX_REPORTS = 2_000;
    private static final int MAX_PUNISHMENTS = 2_000;
    private static final int MAX_APPEALS = 1_000;
    private static final int MAX_IP_OBSERVATIONS = 5_000;

    public record LocalReportEntry(
            FederationReport report,
            String appealToken,
            String deliveryStatus,
            long savedAtEpochSec
    ) {}

    public record QuarantineRecord(
            String canonicalKey,
            String playerUuid,
            String username,
            String reason,
            String issuedBy,
            boolean privilegedActor,
            long issuedAtEpochSec,
            long expiresAtEpochSec // 0 = manual release required
    ) {
        public boolean isActive(long nowEpochSec) {
            return expiresAtEpochSec <= 0L || nowEpochSec < expiresAtEpochSec;
        }
    }

    /**
     * Privacy-safe pseudonymized IP observation (ZERO raw IP stored!).
     */
    public record KeyedIpObservation(
            String canonicalPlayerKey,
            String username,
            String ipTokenHex,
            String normalizedPrefix,
            int asn,
            long epochId,
            String clientBrand,
            int protocolVersion,
            String locale,
            long lastSeenEpochSec
    ) {}

    public record BannedAccountSnapshot(
            PlayerIdentity identity,
            String ipTokenHex,
            String normalizedPrefix,
            int asn,
            String clientBrand,
            int protocolVersion,
            String locale,
            WantedLevel wantedLevel,
            long bannedAtEpochSec,
            String reason
    ) {}

    private static final class PersistedState {
        String prevServerBundleSha256 = CryptoUtils.EMPTY_SHA256_HEX;
        long lastPunishmentSyncEpochSec = 0L;
        boolean officialIntelConsoleNoticeShown = false;
        boolean officialIntelAdminNoticeShown = false;
        List<LocalReportEntry> reports = new ArrayList<>();
        List<AppealCase> appeals = new ArrayList<>();
        Map<String, List<AdjudicatedIncident>> localIncidents = new LinkedHashMap<>();
        Map<String, List<CleanPlaytimeRecord>> playtime = new LinkedHashMap<>();
        Map<String, QuarantineRecord> quarantines = new LinkedHashMap<>();
        Map<String, PunishmentSyncEvent> punishments = new LinkedHashMap<>();
        List<KeyedIpObservation> ipObservations = new ArrayList<>();
        Map<String, BannedAccountSnapshot> bannedAccounts = new LinkedHashMap<>();
    }

    private final Path stateFile;
    private final Object lock = new Object();
    private final Object ioLock = new Object();
    private final ScheduledExecutorService persistExecutor;
    private final AtomicBoolean dirty = new AtomicBoolean(false);
    private final AtomicBoolean flushScheduled = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private long stateGeneration = 0L;
    private long lastWrittenGeneration = -1L;
    private PersistedState state;

    public LocalGovernanceStore(Path dataDir) {
        this.stateFile = dataDir.resolve(STATE_FILE);
        this.state = loadFromDisk();
        this.persistExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ys-local-state-io");
            t.setDaemon(true);
            return t;
        });
    }

    public String getPrevServerBundleSha256() {
        synchronized (lock) {
            return state.prevServerBundleSha256 == null || state.prevServerBundleSha256.isBlank()
                    ? CryptoUtils.EMPTY_SHA256_HEX
                    : state.prevServerBundleSha256;
        }
    }

    public void updatePrevServerBundleSha256(String newSha256) {
        if (newSha256 == null || newSha256.isBlank()) {
            return;
        }
        synchronized (lock) {
            state.prevServerBundleSha256 = newSha256.trim().toLowerCase(Locale.ROOT);
            saveLocked();
        }
    }

    public long getLastPunishmentSyncEpochSec() {
        synchronized (lock) {
            return state.lastPunishmentSyncEpochSec;
        }
    }

    public void setLastPunishmentSyncEpochSec(long epochSec) {
        synchronized (lock) {
            if (epochSec > state.lastPunishmentSyncEpochSec) {
                state.lastPunishmentSyncEpochSec = epochSec;
                saveLocked();
            }
        }
    }

    /**
     * Atomically checks and marks the one-time console first-run notice for official signed intel.
     * Returns {@code true} only on the very first invocation.
     */
    public boolean markOfficialIntelConsoleNoticeShownIfFirst() {
        synchronized (lock) {
            if (state.officialIntelConsoleNoticeShown) {
                return false;
            }
            state.officialIntelConsoleNoticeShown = true;
            saveLocked();
            return true;
        }
    }

    /**
     * Atomically checks and marks the one-time in-game OP/Admin first-join notice for official signed intel.
     * Returns {@code true} only on the very first invocation.
     */
    public boolean markOfficialIntelAdminNoticeShownIfFirst() {
        synchronized (lock) {
            if (state.officialIntelAdminNoticeShown) {
                return false;
            }
            state.officialIntelAdminNoticeShown = true;
            saveLocked();
            return true;
        }
    }

    public boolean isOfficialIntelConsoleNoticeShown() {
        synchronized (lock) {
            return state.officialIntelConsoleNoticeShown;
        }
    }

    public boolean isOfficialIntelAdminNoticeShown() {
        synchronized (lock) {
            return state.officialIntelAdminNoticeShown;
        }
    }

    // ---- Reports & Local Incidents ----

    public void saveReport(FederationReport report, String appealToken, String deliveryStatus) {
        synchronized (lock) {
            long now = Instant.now().getEpochSecond();
            state.reports.removeIf(r -> r.report().reportId().equals(report.reportId()));
            state.reports.add(0, new LocalReportEntry(report, appealToken == null ? "" : appealToken,
                    deliveryStatus == null ? "LOCAL" : deliveryStatus, now));
            if (state.reports.size() > MAX_REPORTS) {
                state.reports.subList(MAX_REPORTS, state.reports.size()).clear();
            }
            saveLocked();
        }
    }

    public List<LocalReportEntry> listReports(int limit) {
        synchronized (lock) {
            int n = Math.min(Math.max(1, limit), state.reports.size());
            return List.copyOf(state.reports.subList(0, n));
        }
    }

    public Optional<LocalReportEntry> findReport(String reportId) {
        if (reportId == null || reportId.isBlank()) {
            return Optional.empty();
        }
        synchronized (lock) {
            return state.reports.stream()
                    .filter(e -> e.report().reportId().equalsIgnoreCase(reportId.trim()))
                    .findFirst();
        }
    }

    public Optional<LocalReportEntry> updateLocalReportStatus(String reportId, ReportStatus newStatus, String serverKeyId, String clusterId) {
        synchronized (lock) {
            for (int i = 0; i < state.reports.size(); i++) {
                LocalReportEntry cur = state.reports.get(i);
                if (cur.report().reportId().equalsIgnoreCase(reportId)) {
                    FederationReport old = cur.report();
                    long now = Instant.now().getEpochSecond();
                    FederationReport updated = new FederationReport(
                            old.reportId(), old.serverKeyId(), old.operatorClusterId(),
                            old.reporter(), old.target(), old.targetIsPrivileged(),
                            old.category(), old.severity(), old.evidenceTier(),
                            old.reason(), old.bundleId(), old.bundleSha256(),
                            newStatus, old.createdAtEpochSec(), now, old.corroboratingClusters()
                    );
                    LocalReportEntry updatedEntry = new LocalReportEntry(updated, cur.appealToken(), cur.deliveryStatus(), cur.savedAtEpochSec());
                    state.reports.set(i, updatedEntry);

                    if (newStatus == ReportStatus.CONFIRMED && old.target() != null) {
                        addLocalIncidentLocked(old.target().canonicalKey(), new AdjudicatedIncident(
                                old.reportId(),
                                serverKeyId,
                                clusterId,
                                old.category() != null ? old.category() : IncidentCategory.OTHER,
                                old.severity() != null ? old.severity() : Severity.MODERATE,
                                old.evidenceTier() != null ? old.evidenceTier() : EvidenceTier.E1_TELEMETRY,
                                0.70,
                                old.createdAtEpochSec(),
                                true,
                                false,
                                1,
                                false
                        ));
                    } else if ((newStatus == ReportStatus.OVERTURNED || newStatus == ReportStatus.REJECTED) && old.target() != null) {
                        markLocalIncidentOverturnedLocked(old.target().canonicalKey(), old.reportId());
                    }
                    saveLocked();
                    return Optional.of(updatedEntry);
                }
            }
            return Optional.empty();
        }
    }

    public void addLocalIncident(PlayerIdentity identity, AdjudicatedIncident incident) {
        synchronized (lock) {
            addLocalIncidentLocked(identity.canonicalKey(), incident);
            saveLocked();
        }
    }

    private void addLocalIncidentLocked(String canonicalKey, AdjudicatedIncident incident) {
        List<AdjudicatedIncident> list = state.localIncidents.computeIfAbsent(canonicalKey, k -> new ArrayList<>());
        list.removeIf(i -> i.incidentId().equals(incident.incidentId()));
        list.add(incident);
    }

    private void markLocalIncidentOverturnedLocked(String canonicalKey, String incidentId) {
        List<AdjudicatedIncident> list = state.localIncidents.get(canonicalKey);
        if (list == null) {
            return;
        }
        for (int i = 0; i < list.size(); i++) {
            AdjudicatedIncident cur = list.get(i);
            if (cur.incidentId().equals(incidentId)) {
                list.set(i, new AdjudicatedIncident(
                        cur.incidentId(), cur.serverKeyId(), cur.operatorClusterId(),
                        cur.category(), cur.severity(), cur.evidenceTier(),
                        cur.serverCredibilityAtTime(), cur.occurredAtEpochSec(),
                        cur.localOnly(), true, cur.verifiedReviewerCount(), cur.emergencyCouncilApproved()
                ));
            }
        }
    }

    public List<AdjudicatedIncident> getLocalIncidents(PlayerIdentity identity) {
        synchronized (lock) {
            List<AdjudicatedIncident> list = state.localIncidents.get(identity.canonicalKey());
            return list == null ? List.of() : List.copyOf(list);
        }
    }

    // ---- Appeals ----

    public void saveAppeal(AppealCase appeal) {
        synchronized (lock) {
            state.appeals.removeIf(a -> a.appealId().equals(appeal.appealId()));
            state.appeals.add(0, appeal);
            if (state.appeals.size() > MAX_APPEALS) {
                state.appeals.subList(MAX_APPEALS, state.appeals.size()).clear();
            }
            saveLocked();
        }
    }

    public List<AppealCase> listAppeals(int limit) {
        synchronized (lock) {
            int n = Math.min(Math.max(1, limit), state.appeals.size());
            return List.copyOf(state.appeals.subList(0, n));
        }
    }

    // ---- Clean Playtime ----

    public void recordCleanPlaytime(PlayerIdentity identity, String serverKeyId, double hoursPlayed) {
        if (hoursPlayed <= 0.01) {
            return;
        }
        synchronized (lock) {
            long now = Instant.now().getEpochSecond();
            long epochDay = Math.floorDiv(now, CleanPlaytimeRecord.SECONDS_PER_DAY);
            List<CleanPlaytimeRecord> list = state.playtime.computeIfAbsent(identity.canonicalKey(), k -> new ArrayList<>());
            boolean merged = false;
            for (int i = 0; i < list.size(); i++) {
                CleanPlaytimeRecord cur = list.get(i);
                if (cur.epochDay() == epochDay && cur.serverKeyId().equals(serverKeyId)) {
                    list.set(i, new CleanPlaytimeRecord(serverKeyId, epochDay, cur.hoursPlayed() + hoursPlayed, cur.serverCredibility()));
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                list.add(new CleanPlaytimeRecord(serverKeyId, epochDay, hoursPlayed, 0.70));
            }
            // Keep last 90 days per player
            long cutoffDay = epochDay - 90;
            list.removeIf(r -> r.epochDay() < cutoffDay);
            saveLocked();
        }
    }

    public List<CleanPlaytimeRecord> getCleanPlaytime(PlayerIdentity identity) {
        synchronized (lock) {
            List<CleanPlaytimeRecord> list = state.playtime.get(identity.canonicalKey());
            return list == null ? List.of() : List.copyOf(list);
        }
    }

    public boolean hasTrustedHistory(PlayerIdentity identity) {
        synchronized (lock) {
            List<CleanPlaytimeRecord> pt = state.playtime.get(identity.canonicalKey());
            if (pt == null || pt.isEmpty()) {
                return false;
            }
            double totalHours = pt.stream().mapToDouble(CleanPlaytimeRecord::hoursPlayed).sum();
            List<AdjudicatedIncident> incs = state.localIncidents.getOrDefault(identity.canonicalKey(), List.of());
            boolean hasActive = incs.stream().anyMatch(i -> !i.overturned());
            return totalHours >= 6.0 && !hasActive;
        }
    }

    // ---- Soft Quarantine ----

    public void setQuarantine(
            PlayerIdentity identity,
            String reason,
            String issuedBy,
            boolean privilegedActor,
            long durationSeconds
    ) {
        synchronized (lock) {
            long now = Instant.now().getEpochSecond();
            long expires = durationSeconds > 0 ? (now + durationSeconds) : 0L;
            QuarantineRecord rec = new QuarantineRecord(
                    identity.canonicalKey(), identity.uuid(), identity.username(),
                    reason == null ? "" : reason,
                    issuedBy == null ? "SYSTEM" : issuedBy,
                    privilegedActor, now, expires
            );
            state.quarantines.put(identity.uuid().toLowerCase(Locale.ROOT), rec);
            saveLocked();
        }
    }

    public boolean clearQuarantine(String playerUuid) {
        if (playerUuid == null || playerUuid.isBlank()) {
            return false;
        }
        synchronized (lock) {
            boolean removed = state.quarantines.remove(playerUuid.toLowerCase(Locale.ROOT)) != null;
            if (removed) {
                saveLocked();
            }
            return removed;
        }
    }

    public Optional<QuarantineRecord> activeQuarantine(String playerUuid) {
        if (playerUuid == null || playerUuid.isBlank()) {
            return Optional.empty();
        }
        long now = Instant.now().getEpochSecond();
        synchronized (lock) {
            String key = playerUuid.toLowerCase(Locale.ROOT);
            QuarantineRecord rec = state.quarantines.get(key);
            if (rec == null) {
                return Optional.empty();
            }
            if (!rec.isActive(now)) {
                state.quarantines.remove(key);
                saveLocked();
                return Optional.empty();
            }
            return Optional.of(rec);
        }
    }

    public int activeQuarantineCount() {
        long now = Instant.now().getEpochSecond();
        synchronized (lock) {
            int count = 0;
            for (QuarantineRecord r : state.quarantines.values()) {
                if (r.isActive(now)) {
                    count++;
                }
            }
            return count;
        }
    }

    // ---- Punishments ----

    public void savePunishment(PunishmentSyncEvent event) {
        synchronized (lock) {
            state.punishments.put(event.eventId(), event);
            if (state.punishments.size() > MAX_PUNISHMENTS) {
                List<String> oldest = state.punishments.values().stream()
                        .sorted(Comparator.comparingLong(PunishmentSyncEvent::issuedAtEpochSec))
                        .limit(state.punishments.size() - MAX_PUNISHMENTS)
                        .map(PunishmentSyncEvent::eventId)
                        .toList();
                oldest.forEach(state.punishments::remove);
            }
            saveLocked();
        }
    }

    /**
     * Finds an active deny-join / temp-ban punishment issued EXCLUSIVELY by THIS local server
     * matching BOTH {@code canonicalKey} (including {@code IdentityNamespace}) AND {@code localServerKeyId}.
     *
     * <p>Foreign servers' raw {@link PunishmentSyncEvent}s are NEVER auto-enforced as login kicks;
     * use {@link #findActiveForeignPunishments(String, String)} to surface them transparently as advisories.
     */
    public Optional<PunishmentSyncEvent> findActiveDenyPunishment(String canonicalKey, String localServerKeyId) {
        if (canonicalKey == null || canonicalKey.isBlank()
                || localServerKeyId == null || localServerKeyId.isBlank()) {
            return Optional.empty();
        }
        long now = Instant.now().getEpochSecond();
        synchronized (lock) {
            for (PunishmentSyncEvent ev : state.punishments.values()) {
                if (ev.revoked() || ev.target() == null) {
                    continue;
                }
                if (ev.serverKeyId() == null || !localServerKeyId.equals(ev.serverKeyId())) {
                    continue;
                }
                if (!canonicalKey.equals(ev.target().canonicalKey())) {
                    continue;
                }
                if (ev.expiresAtEpochSec() != null && ev.expiresAtEpochSec() > 0 && now >= ev.expiresAtEpochSec()) {
                    continue;
                }
                if (ev.action() == EnforcementAction.DENY_JOIN || ev.action() == EnforcementAction.TEMP_BAN) {
                    return Optional.of(ev);
                }
            }
            return Optional.empty();
        }
    }

    public Optional<PunishmentSyncEvent> findActiveDenyPunishment(PlayerIdentity identity, String localServerKeyId) {
        if (identity == null) {
            return Optional.empty();
        }
        return findActiveDenyPunishment(identity.canonicalKey(), localServerKeyId);
    }

    /**
     * Returns active non-revoked punishments synced from OTHER federation servers for transparent
     * display in {@code /ys risk} and silent staff advisories (never auto-enforced as global kicks).
     */
    public List<PunishmentSyncEvent> findActiveForeignPunishments(String canonicalKey, String localServerKeyId) {
        if (canonicalKey == null || canonicalKey.isBlank()) {
            return List.of();
        }
        long now = Instant.now().getEpochSecond();
        synchronized (lock) {
            List<PunishmentSyncEvent> out = new ArrayList<>();
            for (PunishmentSyncEvent ev : state.punishments.values()) {
                if (ev.revoked() || ev.target() == null) {
                    continue;
                }
                if (localServerKeyId != null && localServerKeyId.equals(ev.serverKeyId())) {
                    continue;
                }
                if (!canonicalKey.equals(ev.target().canonicalKey())) {
                    continue;
                }
                if (ev.expiresAtEpochSec() != null && ev.expiresAtEpochSec() > 0 && now >= ev.expiresAtEpochSec()) {
                    continue;
                }
                out.add(ev);
            }
            out.sort(Comparator.comparingLong(PunishmentSyncEvent::issuedAtEpochSec).reversed());
            return List.copyOf(out);
        }
    }

    public Optional<PunishmentSyncEvent> markPunishmentRevoked(String eventId, String reason) {
        synchronized (lock) {
            PunishmentSyncEvent old = state.punishments.get(eventId);
            if (old == null) {
                return Optional.empty();
            }
            PunishmentSyncEvent revoked = new PunishmentSyncEvent(
                    old.eventId(), old.serverKeyId(), old.operatorClusterId(),
                    old.target(), old.action(), old.reason(), old.bundleSha256(),
                    old.issuedAtEpochSec(), old.expiresAtEpochSec(),
                    true, reason == null ? "" : reason, old.signature()
            );
            state.punishments.put(eventId, revoked);
            if (old.target() != null) {
                state.bannedAccounts.remove(old.target().uuid().toLowerCase(Locale.ROOT));
            }
            saveLocked();
            return Optional.of(revoked);
        }
    }

    // ---- Pseudonymized IP Observations & Banned Accounts (NEVER raw IP!) ----

    public void recordKeyedIpObservation(KeyedIpObservation obs) {
        synchronized (lock) {
            long cutoff = Instant.now().getEpochSecond() - 30L * 86_400L;
            state.ipObservations.removeIf(o -> o.lastSeenEpochSec() < cutoff
                    || (o.canonicalPlayerKey().equals(obs.canonicalPlayerKey()) && o.ipTokenHex().equals(obs.ipTokenHex())));
            state.ipObservations.add(0, obs);
            if (state.ipObservations.size() > MAX_IP_OBSERVATIONS) {
                state.ipObservations.subList(MAX_IP_OBSERVATIONS, state.ipObservations.size()).clear();
            }
            saveLocked();
        }
    }

    public Optional<KeyedIpObservation> latestObservationFor(String canonicalPlayerKey) {
        synchronized (lock) {
            return state.ipObservations.stream()
                    .filter(o -> o.canonicalPlayerKey().equals(canonicalPlayerKey))
                    .findFirst();
        }
    }

    public int countDistinctPlayersOnIpToken30d(String ipTokenHex) {
        if (ipTokenHex == null || ipTokenHex.isBlank()) {
            return 0;
        }
        long cutoff = Instant.now().getEpochSecond() - 30L * 86_400L;
        synchronized (lock) {
            Set<String> players = new HashSet<>();
            for (KeyedIpObservation o : state.ipObservations) {
                if (o.lastSeenEpochSec() >= cutoff && ipTokenHex.equals(o.ipTokenHex())) {
                    players.add(o.canonicalPlayerKey());
                }
            }
            return players.size();
        }
    }

    public boolean hasSeenPlayerBefore(String canonicalPlayerKey) {
        synchronized (lock) {
            for (KeyedIpObservation o : state.ipObservations) {
                if (o.canonicalPlayerKey().equals(canonicalPlayerKey)) {
                    return true;
                }
            }
            return false;
        }
    }

    public void recordBannedAccount(BannedAccountSnapshot snap) {
        synchronized (lock) {
            state.bannedAccounts.put(snap.identity().uuid().toLowerCase(Locale.ROOT), snap);
            saveLocked();
        }
    }

    public List<BannedAccountSnapshot> recentBannedAccounts() {
        long cutoff = Instant.now().getEpochSecond() - 30L * 86_400L;
        synchronized (lock) {
            List<BannedAccountSnapshot> out = new ArrayList<>();
            for (BannedAccountSnapshot snap : state.bannedAccounts.values()) {
                if (snap.bannedAtEpochSec() >= cutoff) {
                    out.add(snap);
                }
            }
            return Collections.unmodifiableList(out);
        }
    }

    public Optional<PlayerIdentity> findKnownIdentityByName(String username) {
        if (username == null || username.isBlank()) {
            return Optional.empty();
        }
        String needle = username.trim().toLowerCase(Locale.ROOT);
        synchronized (lock) {
            for (LocalReportEntry r : state.reports) {
                if (r.report().target() != null && r.report().target().username().equalsIgnoreCase(needle)) {
                    return Optional.of(r.report().target());
                }
            }
            for (PunishmentSyncEvent p : state.punishments.values()) {
                if (p.target() != null && p.target().username().equalsIgnoreCase(needle)) {
                    return Optional.of(p.target());
                }
            }
            for (BannedAccountSnapshot b : state.bannedAccounts.values()) {
                if (b.identity().username().equalsIgnoreCase(needle)) {
                    return Optional.of(b.identity());
                }
            }
            return Optional.empty();
        }
    }

    public Optional<PlayerIdentity> findKnownIdentityByUuid(String uuid) {
        if (uuid == null || uuid.isBlank()) {
            return Optional.empty();
        }
        String needle = uuid.trim().toLowerCase(Locale.ROOT);
        synchronized (lock) {
            for (LocalReportEntry r : state.reports) {
                if (r.report().target() != null && r.report().target().uuid().equalsIgnoreCase(needle)) {
                    return Optional.of(r.report().target());
                }
            }
            for (PunishmentSyncEvent p : state.punishments.values()) {
                if (p.target() != null && p.target().uuid().equalsIgnoreCase(needle)) {
                    return Optional.of(p.target());
                }
            }
            for (BannedAccountSnapshot b : state.bannedAccounts.values()) {
                if (b.identity().uuid().equalsIgnoreCase(needle)) {
                    return Optional.of(b.identity());
                }
            }
            return Optional.empty();
        }
    }

    /**
     * Synchronously flushes the current in-memory state to disk. Intended ONLY for shutdown
     * ({@link #close()}) and explicit durability checkpoints/tests — never called on game tick threads.
     */
    public void saveNow() {
        long snapGen;
        String jsonSnapshot;
        synchronized (lock) {
            dirty.set(false);
            snapGen = stateGeneration;
            jsonSnapshot = SentinelGson.pretty().toJson(state) + "\n";
        }
        writeSnapshotGuarded(snapGen, jsonSnapshot, true);
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            saveNow();
            persistExecutor.shutdown();
            try {
                persistExecutor.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private PersistedState loadFromDisk() {
        if (!Files.isRegularFile(stateFile)) {
            return new PersistedState();
        }
        try {
            String json = Files.readString(stateFile, StandardCharsets.UTF_8);
            PersistedState loaded = SentinelGson.compact().fromJson(json, PersistedState.class);
            if (loaded == null) {
                return new PersistedState();
            }
            if (loaded.reports == null) loaded.reports = new ArrayList<>();
            if (loaded.appeals == null) loaded.appeals = new ArrayList<>();
            if (loaded.localIncidents == null) loaded.localIncidents = new LinkedHashMap<>();
            if (loaded.playtime == null) loaded.playtime = new LinkedHashMap<>();
            if (loaded.quarantines == null) loaded.quarantines = new LinkedHashMap<>();
            if (loaded.punishments == null) loaded.punishments = new LinkedHashMap<>();
            if (loaded.ipObservations == null) loaded.ipObservations = new ArrayList<>();
            if (loaded.bannedAccounts == null) loaded.bannedAccounts = new LinkedHashMap<>();
            return loaded;
        } catch (IOException | RuntimeException e) {
            LOG.warn("Could not load {}: {}", stateFile, e.getMessage());
            return new PersistedState();
        }
    }

    /**
     * Marks state dirty and schedules a debounced asynchronous disk write off the calling thread.
     * Caller MUST hold {@link #lock}. Performs zero disk I/O and zero JSON serialization on the caller thread.
     */
    private void saveLocked() {
        stateGeneration++;
        dirty.set(true);
        scheduleDebouncedFlush();
    }

    private void scheduleDebouncedFlush() {
        if (!closed.get() && flushScheduled.compareAndSet(false, true)) {
            try {
                persistExecutor.schedule(this::flushIfDirtyAsync, SAVE_DEBOUNCE_MS, TimeUnit.MILLISECONDS);
            } catch (RejectedExecutionException ignored) {
                flushScheduled.set(false);
            }
        }
    }

    private void flushIfDirtyAsync() {
        flushScheduled.set(false);
        if (!dirty.get()) {
            return;
        }
        long snapGen;
        String jsonSnapshot;
        synchronized (lock) {
            if (!dirty.getAndSet(false)) {
                return;
            }
            snapGen = stateGeneration;
            jsonSnapshot = SentinelGson.pretty().toJson(state) + "\n";
        }
        writeSnapshotGuarded(snapGen, jsonSnapshot, false);
        if (dirty.get()) {
            scheduleDebouncedFlush();
        }
    }

    private void writeSnapshotGuarded(long snapGen, String jsonSnapshot, boolean forceWrite) {
        synchronized (ioLock) {
            if (!forceWrite && snapGen <= lastWrittenGeneration) {
                return;
            }
            if (forceWrite && snapGen <= lastWrittenGeneration && Files.isRegularFile(stateFile)) {
                return;
            }
            try {
                Path parent = stateFile.toAbsolutePath().getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Path tmp = Files.createTempFile(parent, ".ys-state-", ".tmp");
                try {
                    Files.writeString(tmp, jsonSnapshot, StandardCharsets.UTF_8);
                    try {
                        Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    } catch (AtomicMoveNotSupportedException ignored) {
                        Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING);
                    }
                } finally {
                    Files.deleteIfExists(tmp);
                }
                lastWrittenGeneration = Math.max(lastWrittenGeneration, snapGen);
            } catch (IOException e) {
                LOG.warn("Failed to persist local state to {}: {}", stateFile, e.getMessage());
                dirty.set(true);
            }
        }
    }
}
