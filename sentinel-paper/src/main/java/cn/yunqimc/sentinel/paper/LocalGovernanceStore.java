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

    public record Recovery(long at, String canonicalKey, String source, String cause) {}
    private static final long POLICY_SECONDS = 300L;
    private String localServer;

    private static final class PersistedState {
        Map<String, Map<String, QuarantineRecord>> holds = new LinkedHashMap<>();
        Map<String, String> policyEpisodes = new LinkedHashMap<>();
        List<Recovery> recoveryAudit = new ArrayList<>();
        Map<String, PunishmentSyncEvent> advisories = new LinkedHashMap<>();
        Map<String, Long> withdrawn = new LinkedHashMap<>();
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
            if (epochSec > state.lastPunishmentSyncEpochSec || state.lastPunishmentSyncEpochSec > Instant.now().getEpochSecond()) {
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
                                old.evidenceTier() != null ? old.evidenceTier() : EvidenceTier.E0_ASSERTION,
                                0.70,
                                old.createdAtEpochSec(),
                                true,
                                false,
                                1,
                                false
                        ));
                    } else if ((newStatus == ReportStatus.OVERTURNED || newStatus == ReportStatus.REJECTED) && old.target() != null) {
                        markLocalIncidentOverturnedLocked(old.target().canonicalKey(), old.reportId());
                        releaseLocked(old.target().canonicalKey(), "policy", "report-" + newStatus + ":" + old.reportId(), now);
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

    // Each issuer owns its own lease. The original UUID map remains readable for upgrades.
    public void bindLocalServer(String server) {
        synchronized (lock) {
            localServer = server;
            long now = Instant.now().getEpochSecond();
            for (var ev : List.copyOf(state.punishments.values())) {
                if (!server.equals(ev.serverKeyId())) {
                    state.punishments.remove(ev.eventId());
                    mergeLocked(ev, true);
                    saveLocked();
                }
            }
            for (var q : state.quarantines.values()) {
                String source = "manual";
                if ("POLICY".equals(q.issuedBy()) && q.reason().startsWith("Policy ")) {
                    state.policyEpisodes.put(q.canonicalKey(), q.reason().substring(7));
                    auditLocked(q.canonicalKey(), "policy", "legacy-unbounded-release", now);
                    continue;
                }
                if ("EVASION_CORRELATOR".equals(q.issuedBy()) && q.reason().startsWith("Ban evasion review (")) {
                    auditLocked(q.canonicalKey(), "ip", "legacy-advisory-only", now);
                    continue;
                }
                if ("EMERGENCY_BRAKE".equals(q.issuedBy()) && q.reason().startsWith("Emergency Brake:")) source = "brake";
                if ("STAFF".equals(q.issuedBy()) && !q.reason().startsWith("Manual quarantine by ")) {
                    var matches = state.punishments.values().stream().filter(e -> e.action() == EnforcementAction.SOFT_QUARANTINE
                            && e.target() != null && e.target().canonicalKey().equals(q.canonicalKey())
                            && q.reason().equals(e.reason()) && Math.abs(e.issuedAtEpochSec() - q.issuedAtEpochSec()) <= 1).toList();
                    if (matches.size() == 1) {
                        var ev = matches.get(0);
                        source = "event:" + ev.eventId();
                        if (ev.revoked() || expired(ev, now)) {
                            auditLocked(q.canonicalKey(), source, "legacy-inactive", now);
                            continue;
                        }
                    }
                }
                putLocked(source, q);
            }
            if (!state.quarantines.isEmpty()) {
                state.quarantines.clear();
                saveLocked();
            }
            expireRestrictions(now);
        }
    }

    private void auditLocked(String key, String source, String cause, long now) {
        state.recoveryAudit.add(new Recovery(now, key, source, cause));
        if (state.recoveryAudit.size() > 512) state.recoveryAudit.remove(0);
        saveLocked();
    }

    public List<Recovery> recoveryAudit() {
        synchronized (lock) { return List.copyOf(state.recoveryAudit); }
    }

    private void putLocked(String source, QuarantineRecord q) {
        state.holds.computeIfAbsent(q.canonicalKey(), k -> new LinkedHashMap<>()).put(source, q);
        saveLocked();
    }

    private boolean releaseLocked(String key, String source, String cause, long now) {
        var holds = state.holds.get(key);
        if (holds == null || holds.remove(source) == null) return false;
        if (holds.isEmpty()) state.holds.remove(key);
        auditLocked(key, source, cause, now);
        return true;
    }

    // One bounded lease per risk episode; reconnecting or explicitly clearing cannot re-arm it.
    void reconcilePolicy(PlayerIdentity id, String level, long now) {
        synchronized (lock) {
            String key = id.canonicalKey();
            if (level == null) {
                if (state.policyEpisodes.remove(key) != null) saveLocked();
                releaseLocked(key, "policy", "risk-recovered", now);
            } else if (state.policyEpisodes.putIfAbsent(key, level) == null) {
                saveLocked();
                if (activeLocked(key, now).isEmpty()) {
                    putLocked("policy", new QuarantineRecord(key, id.uuid(), id.username(), "Policy " + level,
                            "POLICY", false, now, now + POLICY_SECONDS));
                }
            }
        }
    }

    public void setQuarantine(PlayerIdentity identity, String reason, String issuedBy,
                              boolean privilegedActor, long durationSeconds) {
        synchronized (lock) {
            long now = Instant.now().getEpochSecond();
            String text = reason == null ? "" : reason;
            // issuedBy here is a staff display name, never a trusted source selector.
            long expires = durationSeconds > 0 ? Math.addExact(now, durationSeconds) : 0;
            putLocked("manual", new QuarantineRecord(identity.canonicalKey(), identity.uuid(),
                    identity.username(), text, issuedBy == null ? "SYSTEM" : issuedBy, privilegedActor, now, expires));
        }
    }

    void applyEmergencyBrake(PlayerIdentity actor, boolean privileged, String reason, long durationSeconds) {
        synchronized (lock) {
            long now = Instant.now().getEpochSecond();
            long until = Math.addExact(now, durationSeconds > 0 ? durationSeconds : 300L);
            putLocked("brake", new QuarantineRecord(actor.canonicalKey(), actor.uuid(), actor.username(),
                    reason, "EMERGENCY_BRAKE", privileged, now, until));
        }
    }

    public boolean clearQuarantine(String playerUuid) {
        if (playerUuid == null || playerUuid.isBlank()) return false;
        synchronized (lock) {
            boolean removed = false;
            for (var key : List.copyOf(state.holds.keySet())) {
                var holds = state.holds.get(key);
                for (var entry : List.copyOf(holds.entrySet())) {
                    if (playerUuid.equalsIgnoreCase(entry.getValue().playerUuid())) {
                        removed |= releaseLocked(key, entry.getKey(), "manual-clear", Instant.now().getEpochSecond());
                    }
                }
            }
            return removed;
        }
    }

    public Optional<QuarantineRecord> activeQuarantine(String uuid) {
        if (uuid == null || uuid.isBlank()) return Optional.empty();
        synchronized (lock) {
            for (String key : List.copyOf(state.holds.keySet())) {
                var rec = activeLocked(key, Instant.now().getEpochSecond());
                if (rec.isPresent() && uuid.equalsIgnoreCase(rec.get().playerUuid())) return rec;
            }
            return Optional.empty();
        }
    }

    Optional<QuarantineRecord> activeFor(PlayerIdentity id) {
        synchronized (lock) { return activeLocked(id.canonicalKey(), Instant.now().getEpochSecond()); }
    }

    private Optional<QuarantineRecord> activeLocked(String key, long now) {
        var holds = state.holds.get(key);
        if (holds == null) return Optional.empty();
        QuarantineRecord best = null;
        int rank = 0;
        for (var entry : List.copyOf(holds.entrySet())) {
            var rec = entry.getValue();
            if (!rec.isActive(now)) {
                releaseLocked(key, entry.getKey(), "expired", now);
                continue;
            }
            int priority = rec.privilegedActor() ? 4 : switch (entry.getKey()) {
                case "manual" -> 3;
                case "policy" -> 1;
                default -> 2;
            };
            if (priority > rank) {
                best = rec;
                rank = priority;
            }
        }
        return Optional.ofNullable(best);
    }

    public int activeQuarantineCount() {
        synchronized (lock) {
            expireRestrictions(Instant.now().getEpochSecond());
            return state.holds.size();
        }
    }

    void expireRestrictions(long now) {
        synchronized (lock) {
            for (var key : List.copyOf(state.holds.keySet())) activeLocked(key, now);
            if (localServer != null && !state.bannedAccounts.isEmpty()) {
                Set<String> active = new HashSet<>();
                for (var e : state.punishments.values()) {
                    if (!e.revoked() && !expired(e, now) && localServer.equals(e.serverKeyId()) && e.target() != null
                            && (e.action() == EnforcementAction.DENY_JOIN || e.action() == EnforcementAction.TEMP_BAN)) {
                        active.add(e.target().canonicalKey());
                    }
                }
                for (var snap : List.copyOf(state.bannedAccounts.values())) {
                    if (!active.contains(snap.identity().canonicalKey())) {
                        state.bannedAccounts.remove(snap.identity().uuid());
                        auditLocked(snap.identity().canonicalKey(), "ban-snapshot", "no-active-local-ban", now);
                    }
                }
            }
        }
    }

    // ---- Punishments ----

    private static boolean expired(PunishmentSyncEvent e, long now) {
        return e.expiresAtEpochSec() != null && e.expiresAtEpochSec() > 0 && e.expiresAtEpochSec() <= now;
    }

    public void savePunishment(PunishmentSyncEvent event) {
        synchronized (lock) { mergeLocked(event, false); }
    }

    void mergeSyncedPunishment(PunishmentSyncEvent event) {
        synchronized (lock) { mergeLocked(event, true); }
    }

    private void mergeLocked(PunishmentSyncEvent event, boolean synced) {
        if (event == null || event.eventId() == null || event.eventId().isBlank() || event.serverKeyId() == null
                || event.serverKeyId().isBlank() || event.target() == null || event.target().uuid().isBlank()
                || event.action() == null || event.issuedAtEpochSec() <= 0) return;
        boolean foreign = localServer != null && !localServer.equals(event.serverKeyId());
        String id = event.eventId();
        String key = foreign ? event.serverKeyId().length() + ":" + event.serverKeyId() + id : id;
        var events = foreign ? state.advisories : state.punishments;
        var old = events.get(key);
        // A Hub echo cannot create a local sanction. Only accept withdrawal of the exact immutable event.
        if (synced && !foreign && (old == null || !event.revoked())) return;
        if (old != null && (old.revoked() || !event.revoked() || !old.equals(revokedCopy(event, false, old.revokedReason())))) return;
        long now = Instant.now().getEpochSecond();
        String target = event.target().canonicalKey();
        if (foreign) {
            if (state.withdrawn.containsKey(key)) return;
            if (event.revoked()) {
                events.remove(key);
                auditLocked(target, key, "foreign-withdrawal", now);
                state.withdrawn.put(key, event.issuedAtEpochSec());
                if (state.withdrawn.size() > MAX_PUNISHMENTS) state.withdrawn.remove(state.withdrawn.keySet().iterator().next());
            } else {
                if (expired(event, now)) return;
                events.put(key, event);
                if (events.size() > MAX_PUNISHMENTS) events.remove(events.keySet().iterator().next());
            }
        } else {
            events.put(key, event);
            // Only inactive history is evictable. A Hub echo cannot recreate an evicted local event.
            if (events.size() > MAX_PUNISHMENTS) {
                var iter = events.values().iterator();
                while (events.size() > MAX_PUNISHMENTS && iter.hasNext()) {
                    var candidate = iter.next();
                    if (candidate.revoked() || expired(candidate, now)) iter.remove();
                }
            }
            if (event.revoked()) {
                releaseLocked(target, "event:" + id, "revoked", now);
                auditLocked(target, id, "revoked", now);
                expireRestrictions(now);
            } else if (event.action() == EnforcementAction.SOFT_QUARANTINE && localServer != null && !expired(event, now)) {
                putLocked("event:" + id, new QuarantineRecord(target, event.target().uuid(), event.target().username(),
                        event.reason(), "STAFF", false, event.issuedAtEpochSec(),
                        event.expiresAtEpochSec() == null ? 0L : event.expiresAtEpochSec()));
            }
        }
        saveLocked();
    }

    private static PunishmentSyncEvent revokedCopy(PunishmentSyncEvent old, boolean revoked, String reason) {
        return new PunishmentSyncEvent(old.eventId(), old.serverKeyId(), old.operatorClusterId(), old.target(),
                old.action(), old.reason(), old.bundleSha256(), old.issuedAtEpochSec(), old.expiresAtEpochSec(),
                revoked, reason, old.signature());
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
            var candidates = localServer == null ? state.punishments : state.advisories;
            for (PunishmentSyncEvent ev : candidates.values()) {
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
            if (localServer != null && !localServer.equals(old.serverKeyId())) return Optional.empty();
            if (old.revoked()) return Optional.of(old); // permit retrying a failed Hub delivery
            PunishmentSyncEvent revoked = revokedCopy(old, true, reason == null ? "" : reason);
            mergeLocked(revoked, false);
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
            if (localServer != null && findActiveDenyPunishment(snap.identity(), localServer).isEmpty()) return;
            state.bannedAccounts.put(snap.identity().uuid().toLowerCase(Locale.ROOT), snap);
            saveLocked();
        }
    }

    public List<BannedAccountSnapshot> recentBannedAccounts() {
        long cutoff = Instant.now().getEpochSecond() - 30L * 86_400L;
        synchronized (lock) {
            expireRestrictions(Instant.now().getEpochSecond());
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
            if (loaded.holds == null) loaded.holds = new LinkedHashMap<>();
            if (loaded.policyEpisodes == null) loaded.policyEpisodes = new LinkedHashMap<>();
            if (loaded.recoveryAudit == null) loaded.recoveryAudit = new ArrayList<>();
            if (loaded.advisories == null) loaded.advisories = new LinkedHashMap<>();
            if (loaded.withdrawn == null) loaded.withdrawn = new LinkedHashMap<>();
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