package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.EvidenceArtifact;
import cn.yunqimc.sentinel.api.model.EvidenceBundle;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import cn.yunqimc.sentinel.crypto.Ed25519KeyManager;
import cn.yunqimc.sentinel.crypto.EvidenceBundleCrypto;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.risk.AbuseAssessment;
import cn.yunqimc.sentinel.risk.ActorTelemetrySnapshot;
import cn.yunqimc.sentinel.risk.AdminAbuseDetector;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Folia-safe sliding-window anomaly monitor, Ed25519 auto-evidence bundler, and
 * opt-in Experimental Emergency Brake controller.
 *
 * <p>Key behavioral guarantees:
 * <ul>
 *   <li>Audits regular players AND privileged actors (OP/Admin/Owner) when
 *       {@code anomaly-monitor.audit-privileged-actors == true}.</li>
 *   <li>Distinguishes benign staff moderation ({@code /ban}, {@code /kick}, {@code /tp})
 *       from malicious TNT bursts, NPC/ArmorStand/Mannequin lag storms, and dangerous command bursts.</li>
 *   <li>Auto-snapshots recent forensic evidence into an Ed25519-signed {@link EvidenceBundle}
 *       with {@code targetIsPrivileged} accurately flagged.</li>
 *   <li>Experimental Emergency Brake NEVER cancels or quarantines unless
 *       {@code emergency-brake.enabled == true} AND {@code assessment.recommendEmergencyBrake() == true}.</li>
 * </ul>
 */
public final class AnomalyShieldService {

    public enum SimulationType {
        TNT,
        NPC
    }

    public record AnomalyOutcome(
            boolean anomalous,
            boolean alertEmitted,
            boolean brakeTriggered,
            boolean actorQuarantined,
            AbuseAssessment assessment,
            AnomalyAlert alert,
            EvidenceBundle signedBundle,
            String bundleSha256
    ) {
        public static AnomalyOutcome benign(AbuseAssessment assessment) {
            return new AnomalyOutcome(false, false, false, false, assessment, null, null, "");
        }
    }

    public record AlertRecord(
            AnomalyAlert alert,
            String bundleSha256,
            AbuseAssessment assessment,
            boolean actorQuarantined
    ) {}

    @FunctionalInterface
    public interface QuarantineHandler {
        void quarantine(PlayerIdentity actor, boolean privileged, String reason, long durationSeconds);
    }

    private enum Signal { PRIME, SPAWN, COMMAND, BREAK }

    private static final class ActorWindow {
        final Map<Signal, Deque<Long>> times = new java.util.EnumMap<>(Signal.class);
        final Map<Signal, Long> lastAlerts = new java.util.EnumMap<>(Signal.class);
        long activeBrakeUntilMillis;
        long quarantineUntilMillis;
        volatile long lastActivityMillis;

        int record(Signal signal, long now, long cutoff, int delta) {
            Deque<Long> queue = times.computeIfAbsent(signal, ignored -> new ArrayDeque<>());
            while (!queue.isEmpty() && queue.peekFirst() < cutoff) queue.removeFirst();
            // Keep the newest samples even for malformed batch sizes. Covers all configurable thresholds.
            int capacity = signal == Signal.BREAK ? 10_000 : 1024;
            for (int i = 0; i < Math.min(delta, capacity); i++) {
                if (queue.size() == capacity) queue.removeFirst();
                queue.addLast(now);
            }
            return queue.size();
        }
    }

    private static final Logger LOG = LoggerFactory.getLogger(AnomalyShieldService.class);
    private static final long ALERT_COOLDOWN_MS = 15_000L;
    private static final long DEFAULT_BRAKE_QUARANTINE_SEC = 300L;
    private static final int MAX_RECENT_ALERTS = 100;
    private static final int MAX_WINDOWS = 4_096;
    private static final long WINDOW_IDLE_TTL_MS = 300_000L;

    private final Supplier<SentinelConfig> configSupplier;
    private final AdminAbuseDetector detector;
    private final Supplier<ForensicEngine> forensicEngineSupplier;
    private final Ed25519KeyManager.LoadedKeyPair serverIdentity;
    private final Supplier<Double> msptSupplier;
    private final Supplier<String> prevBundleShaSupplier;
    private final Consumer<String> newBundleShaConsumer;
    private final QuarantineHandler quarantineHandler;
    private final Consumer<AnomalyOutcome> alertListener;
    private final Clock clock;
    private final Executor asyncExecutor;

    private final ConcurrentHashMap<String, ActorWindow> windows = new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<AlertRecord> recentAlerts = new ConcurrentLinkedDeque<>();

    /**
     * Synchronous-mode constructor (defaults {@code asyncExecutor} to {@code Runnable::run}),
     * preserving deterministic execution for unit tests.
     */
    public AnomalyShieldService(
            Supplier<SentinelConfig> configSupplier,
            AdminAbuseDetector detector,
            Supplier<ForensicEngine> forensicEngineSupplier,
            Ed25519KeyManager.LoadedKeyPair serverIdentity,
            Supplier<Double> msptSupplier,
            Supplier<String> prevBundleShaSupplier,
            Consumer<String> newBundleShaConsumer,
            QuarantineHandler quarantineHandler,
            Consumer<AnomalyOutcome> alertListener,
            Clock clock
    ) {
        this(
                configSupplier,
                detector,
                forensicEngineSupplier,
                serverIdentity,
                msptSupplier,
                prevBundleShaSupplier,
                newBundleShaConsumer,
                quarantineHandler,
                alertListener,
                clock,
                Runnable::run
        );
    }

    /**
     * Production constructor offloading heavy forensic queries, Zstd compression, Ed25519 signing,
     * and alert delivery onto {@code asyncExecutor} so Paper/Folia tick threads execute strictly
     * in-memory sliding-window &amp; emergency-brake checks (&lt;10 us).
     */
    public AnomalyShieldService(
            Supplier<SentinelConfig> configSupplier,
            AdminAbuseDetector detector,
            Supplier<ForensicEngine> forensicEngineSupplier,
            Ed25519KeyManager.LoadedKeyPair serverIdentity,
            Supplier<Double> msptSupplier,
            Supplier<String> prevBundleShaSupplier,
            Consumer<String> newBundleShaConsumer,
            QuarantineHandler quarantineHandler,
            Consumer<AnomalyOutcome> alertListener,
            Clock clock,
            Executor asyncExecutor
    ) {
        this.configSupplier = Objects.requireNonNull(configSupplier, "configSupplier");
        this.detector = Objects.requireNonNull(detector, "detector");
        this.forensicEngineSupplier = forensicEngineSupplier != null ? forensicEngineSupplier : () -> null;
        this.serverIdentity = Objects.requireNonNull(serverIdentity, "serverIdentity");
        this.msptSupplier = msptSupplier != null ? msptSupplier : () -> 15.0;
        this.prevBundleShaSupplier = prevBundleShaSupplier != null ? prevBundleShaSupplier : () -> CryptoUtils.EMPTY_SHA256_HEX;
        this.newBundleShaConsumer = newBundleShaConsumer != null ? newBundleShaConsumer : ignored -> {};
        this.quarantineHandler = quarantineHandler != null ? quarantineHandler : (a, p, r, d) -> {};
        this.alertListener = alertListener != null ? alertListener : ignored -> {};
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.asyncExecutor = asyncExecutor != null ? asyncExecutor : Runnable::run;
    }

    /** Direct actor-attributed ignitions only; never placements or propagated explosions. */
    public AnomalyOutcome recordTntActivity(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z, int delta) {
        return recordSignal(actor, privileged, world, x, y, z, Signal.PRIME, delta, false, false);
    }

    public AnomalyOutcome recordNpcOrEntitySpawn(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z, int delta) {
        return recordSignal(actor, privileged, world, x, y, z, Signal.SPAWN, delta, false, false);
    }

    public AnomalyOutcome recordDangerousCommand(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z) {
        return recordSignal(actor, privileged, world, x, y, z, Signal.COMMAND, 1, false, false);
    }

    public AnomalyOutcome recordNormalModerationCommand(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z) {
        return AnomalyOutcome.benign(new AbuseAssessment(false, true, IncidentCategory.OTHER, Severity.MINOR, 0, false, "Normal moderation"));
    }

    public AnomalyOutcome recordBlockBreak(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z, int delta) {
        return recordSignal(actor, privileged, world, x, y, z, Signal.BREAK, delta, false, false);
    }

    public AnomalyOutcome recordContainerTake(PlayerIdentity actor, boolean privileged, String world, int x, int y, int z) {
        // A click does not prove a transfer succeeded, let alone that a container was emptied.
        return observedOnly();
    }

    private static AnomalyOutcome observedOnly() {
        return AnomalyOutcome.benign(new AbuseAssessment(false, false, IncidentCategory.OTHER,
                Severity.MINOR, 0, false, "Insufficient same-action evidence"));
    }

    /**
     * Diagnostic only, not an actor-wide enforcement predicate.
     * Checks whether the experimental emergency brake is currently actively throttling this actor.
     */
    public boolean isBrakeActiveFor(String actorCanonicalKey) {
        SentinelConfig cfg = configSupplier.get();
        if (!cfg.emergencyBrake().enabled()) {
            return false;
        }
        ActorWindow w = windows.get(actorCanonicalKey);
        if (w == null) {
            return false;
        }
        synchronized (w) {
            return clock.millis() < w.activeBrakeUntilMillis;
        }
    }

    public void clearWindow(String actorCanonicalKey) {
        if (actorCanonicalKey != null) {
            windows.remove(actorCanonicalKey);
        }
    }

    /**
     * Evicts idle actor windows past TTL (preserving active emergency-brake entries) and enforces
     * an upper bound on tracked actors so transient/bot logins never grow memory unboundedly.
     */
    public void evictStaleWindows() {
        long nowMs = clock.millis();
        SentinelConfig cfg = configSupplier.get();
        long idleTtlMs = Math.max(WINDOW_IDLE_TTL_MS, cfg.anomalyMonitor().windowSeconds() * 2_000L);
        windows.entrySet().removeIf(entry -> {
            ActorWindow w = entry.getValue();
            synchronized (w) {
                return (nowMs - w.lastActivityMillis) > idleTtlMs && nowMs >= w.activeBrakeUntilMillis;
            }
        });
        if (windows.size() > MAX_WINDOWS) {
            int toRemove = windows.size() - MAX_WINDOWS;
            List<Map.Entry<String, ActorWindow>> candidates = new ArrayList<>(windows.entrySet());
            candidates.sort(Comparator.comparingLong(e -> e.getValue().lastActivityMillis));
            for (Map.Entry<String, ActorWindow> e : candidates) {
                if (toRemove <= 0) {
                    break;
                }
                ActorWindow w = e.getValue();
                boolean brakeActive;
                synchronized (w) {
                    brakeActive = nowMs < w.activeBrakeUntilMillis;
                }
                if (!brakeActive && windows.remove(e.getKey(), w)) {
                    toRemove--;
                }
            }
        }
    }

    int windowCount() {
        return windows.size();
    }

    public List<AlertRecord> recentAlerts(int max) {
        List<AlertRecord> out = new ArrayList<>();
        int count = 0;
        for (AlertRecord rec : recentAlerts) {
            if (count++ >= max) {
                break;
            }
            out.add(rec);
        }
        return List.copyOf(out);
    }

    /**
     * Safe synthetic self-test feeding forensics + sliding-window anomaly shield without modifying
     * any real Minecraft blocks or entities. Used by {@code /ys simulate} and unit tests.
     */
    public AnomalyOutcome simulateSyntheticAnomaly(
            SimulationType type,
            PlayerIdentity actor,
            int count,
            boolean privileged,
            String world,
            int x,
            int y,
            int z
    ) {
        int clampedCount = Math.max(1, Math.min(200, count));
        ForensicEngine engine = forensicEngineSupplier.get();
        ActorKind kind = privileged ? ActorKind.ADMIN : ActorKind.PLAYER;
        long nowSec = clock.instant().getEpochSecond();

        if (engine != null) {
            for (int i = 0; i < clampedCount; i++) {
                if (type == SimulationType.TNT) {
                    engine.recordTntPrime(
                            nowSec, world, x + (i % 5), y, z + (i / 5),
                            0, 0, actor.canonicalKey(), actor.username(), kind, "SYNTHETIC_SIMULATION"
                    );
                } else {
                    engine.recordNpcSpawn(
                            nowSec, world, x + (i % 5), y, z + (i / 5),
                            actor.canonicalKey(), actor.username(), kind, "minecraft:mannequin", "SYNTHETIC_SIMULATION"
                    );
                }
            }
        }

        // Clear any prior cooldown for deterministic self-test invocation
        windows.remove(actor.canonicalKey());
        // simulateSyntheticAnomaly is invoked from async command handlers / unit tests and returns the signed bundle hash
        if (type == SimulationType.TNT) {
            return recordSignal(actor, privileged, world, x, y, z, Signal.PRIME, clampedCount, true, true);
        }
        return recordSignal(actor, privileged, world, x, y, z, Signal.SPAWN, clampedCount, true, true);
    }

    private AnomalyOutcome recordSignal(
            PlayerIdentity actor,
            boolean privileged,
            String world,
            int x,
            int y,
            int z,
            Signal signal,
            int delta,
            boolean bypassCooldown,
            boolean forceSyncBundle
    ) {
        Objects.requireNonNull(actor, "actor");
        SentinelConfig cfg = configSupplier.get();
        SentinelConfig.AnomalyMonitorSettings mon = cfg.anomalyMonitor();
        if (!mon.enabled()) {
            return AnomalyOutcome.benign(new AbuseAssessment(false, false, IncidentCategory.OTHER, Severity.MINOR, 0.0, false, "Anomaly monitor disabled"));
        }
        if (privileged && !mon.auditPrivilegedActors()) {
            return AnomalyOutcome.benign(new AbuseAssessment(false, true, IncidentCategory.OTHER, Severity.MINOR, 0.0, false, "Privileged actor audit disabled"));
        }

        long nowMs = clock.millis();
        long windowMs = mon.windowSeconds() * 1000L;
        if (windows.size() > MAX_WINDOWS) {
            evictStaleWindows();
        }
        ActorWindow win = windows.computeIfAbsent(actor.canonicalKey(), k -> new ActorWindow());

        int dominantCount;
        boolean shouldEmitAlert;
        boolean brakeTriggered;
        boolean actorQuarantined;
        ActorTelemetrySnapshot snap;
        AbuseAssessment assessment;
        SentinelConfig.EmergencyBrakeSettings brakeCfg = cfg.emergencyBrake();
        if (delta <= 0) return observedOnly();
        int threshold = switch (signal) {
            case PRIME -> mon.tntThreshold();
            case SPAWN -> mon.npcEntityThreshold();
            case COMMAND -> mon.dangerousCommandThreshold();
            case BREAK -> mon.blockBreakThreshold();
        };
        synchronized (win) {
            nowMs = Math.max(nowMs, win.lastActivityMillis);
            win.lastActivityMillis = nowMs;
            dominantCount = win.record(signal, nowMs, nowMs - windowMs, delta);
            if (dominantCount < threshold) return observedOnly();
            // Project only the current action into scoring, threshold, evidence and cooldown.
            snap = new ActorTelemetrySnapshot(privileged,
                    signal == Signal.PRIME ? dominantCount : 0,
                    signal == Signal.SPAWN ? dominantCount : 0,
                    signal == Signal.COMMAND ? dominantCount : 0, 0,
                    signal == Signal.BREAK ? dominantCount : 0, 0,
                    msptSupplier.get(), mon.windowSeconds());
            assessment = detector.evaluate(snap);
            if (!assessment.anomalous()) return AnomalyOutcome.benign(assessment);
            brakeTriggered = brakeCfg.enabled() && assessment.recommendEmergencyBrake()
                    && (signal == Signal.COMMAND || brakeCfg.cancelTntAndSpawns());
            actorQuarantined = brakeTriggered && brakeCfg.autoQuarantineActor()
                    && (!privileged || brakeCfg.quarantinePrivilegedActors()) && nowMs >= win.quarantineUntilMillis;
            if (brakeTriggered) {
                win.activeBrakeUntilMillis = nowMs + DEFAULT_BRAKE_QUARANTINE_SEC * 1000L;
                if (actorQuarantined) win.quarantineUntilMillis = win.activeBrakeUntilMillis;
            }
            Long last = win.lastAlerts.get(signal);
            shouldEmitAlert = bypassCooldown || last == null || nowMs - last >= ALERT_COOLDOWN_MS;
            if (shouldEmitAlert) win.lastAlerts.put(signal, nowMs);
        }
        if (actorQuarantined) {
            quarantineHandler.quarantine(actor, privileged,
                    "Emergency Brake: " + assessment.category().name() + " (score=" + assessment.abuseScore() + ")",
                    DEFAULT_BRAKE_QUARANTINE_SEC);
        }

        if (!shouldEmitAlert) {
            return new AnomalyOutcome(true, false, brakeTriggered, actorQuarantined, assessment, null, null, "");
        }

        double mspt = snap.serverMspt();
        double ratePerSec = dominantCount / (double) Math.max(1, mon.windowSeconds());
        long nowSec = clock.instant().getEpochSecond();
        String alertId = "ano_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);

        AnomalyAlert alert = new AnomalyAlert(
                alertId,
                serverIdentity.keyId(),
                actor,
                privileged,
                assessment.category(),
                assessment.severity(),
                Math.round(ratePerSec * 100.0) / 100.0,
                dominantCount,
                Math.round(mspt * 100.0) / 100.0,
                world == null ? "world" : world,
                x, y, z,
                brakeTriggered,
                assessment.explanation(),
                nowSec
        );

        final boolean finalBrakeTriggered = brakeTriggered;
        final boolean finalActorQuarantined = actorQuarantined;
        final int finalWindowSeconds = mon.windowSeconds();
        final AtomicReference<AnomalyOutcome> completedOutcome = new AtomicReference<>();

        Runnable finalizeTask = () -> {
            try {
                ForensicEngine engine = forensicEngineSupplier.get();
                if (engine != null && finalBrakeTriggered) {
                    engine.recordEmergencyBrake(
                            nowSec, alert.world(), x, y, z,
                            actor.canonicalKey(), actor.username(),
                            privileged ? ActorKind.ADMIN : ActorKind.PLAYER,
                            assessment.explanation()
                    );
                }

                EvidenceBundle signedBundle = buildSignedAnomalyBundle(
                        alert, snap, assessment, engine, nowSec, finalWindowSeconds
                );
                String bundleSha = EvidenceBundleCrypto.computeBundleSha256(signedBundle);
                newBundleShaConsumer.accept(bundleSha);

                AlertRecord rec = new AlertRecord(alert, bundleSha, assessment, finalActorQuarantined);
                recentAlerts.addFirst(rec);
                while (recentAlerts.size() > MAX_RECENT_ALERTS) {
                    recentAlerts.pollLast();
                }

                AnomalyOutcome completed = new AnomalyOutcome(
                        true, true, finalBrakeTriggered, finalActorQuarantined, assessment, alert, signedBundle, bundleSha
                );
                completedOutcome.set(completed);
                alertListener.accept(completed);
            } catch (Throwable t) {
                LOG.warn("Async anomaly bundle signing/delivery failed for {}: {}", alert.alertId(), t.getMessage());
            }
        };

        Executor effectiveExecutor = forceSyncBundle ? Runnable::run : asyncExecutor;
        effectiveExecutor.execute(finalizeTask);

        AnomalyOutcome syncResult = completedOutcome.get();
        if (syncResult != null) {
            return syncResult;
        }
        return new AnomalyOutcome(true, true, brakeTriggered, actorQuarantined, assessment, alert, null, "");
    }

    private EvidenceBundle buildSignedAnomalyBundle(
            AnomalyAlert alert,
            ActorTelemetrySnapshot snap,
            AbuseAssessment assessment,
            ForensicEngine engine,
            long nowSec,
            int windowSeconds
    ) {
        List<EvidenceArtifact> artifacts = new ArrayList<>();

        Map<String, Object> telemetryMap = new LinkedHashMap<>();
        telemetryMap.put("alertId", alert.alertId());
        telemetryMap.put("category", alert.category().name());
        telemetryMap.put("severity", alert.severity().name());
        telemetryMap.put("abuseScore", assessment.abuseScore());
        telemetryMap.put("actorIsPrivileged", alert.actorIsPrivileged());
        telemetryMap.put("brakeTriggered", alert.brakeTriggered());
        telemetryMap.put("tntPlacedOrPrimed", snap.tntPlacedOrPrimed());
        telemetryMap.put("npcOrEntitySpawns", snap.npcOrEntitySpawns());
        telemetryMap.put("dangerousCommandsExecuted", snap.dangerousCommandsExecuted());
        telemetryMap.put("blocksDestroyed", snap.blocksDestroyed());
        telemetryMap.put("containersEmptied", snap.containersEmptied());
        telemetryMap.put("serverMspt", snap.serverMspt());
        telemetryMap.put("windowSeconds", snap.windowSeconds());
        telemetryMap.put("world", alert.world());
        telemetryMap.put("x", alert.x());
        telemetryMap.put("y", alert.y());
        telemetryMap.put("z", alert.z());

        artifacts.add(EvidenceBundleCrypto.createArtifact(
                "anomaly-telemetry",
                "application/json",
                List.of("rawIp"),
                SentinelGson.compact().toJson(telemetryMap)
        ));

        if (engine != null) {
            try {
                ForensicQuery q = new ForensicQuery(
                        alert.world(), alert.x(), alert.y(), alert.z(), 32,
                        alert.actor().username(), null,
                        Math.max(0L, nowSec - Math.max(60L, windowSeconds * 6L)),
                        nowSec, 50, true
                );
                List<ForensicRecord> records = engine.query(q);
                if (!records.isEmpty()) {
                    artifacts.add(EvidenceBundleCrypto.createArtifact(
                            "forensic-snapshot",
                            "application/json",
                            List.of("rawIp", "privateChat"),
                            SentinelGson.compact().toJson(records)
                    ));
                }
            } catch (IOException ignored) {
                // Keep telemetry artifact even if forensic query encounters transient I/O
            }
        }

        String bundleId = "bnd_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String prevSha = prevBundleShaSupplier.get();
        EvidenceBundle unsigned = new EvidenceBundle(
                EvidenceBundle.CURRENT_VERSION,
                bundleId,
                serverIdentity.keyId(),
                prevSha == null || prevSha.isBlank() ? CryptoUtils.EMPTY_SHA256_HEX : prevSha,
                nowSec,
                alert.actor(),
                alert.category(),
                alert.severity(),
                EvidenceTier.E1_TELEMETRY,
                Math.max(0L, nowSec - windowSeconds),
                nowSec,
                alert.actorIsPrivileged(),
                alert.description(),
                artifacts,
                null,
                null
        );
        return EvidenceBundleCrypto.signBundle(serverIdentity.privateKey(), unsigned);
    }
}
