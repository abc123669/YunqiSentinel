package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Sliding-window behavioral classifier that separates legitimate staff moderation
 * ({@code /ban}, {@code /kick}, {@code /mute}, {@code /tp}, small block edits)
 * from malicious admin/griefer abuse (mass TNT, NPC/ArmorStand/Mannequin lag storms,
 * dangerous command escalation bursts, mass destruction, and mass container looting).
 */
public final class AdminAbuseDetector {
    public static final double ANOMALY_SCORE_THRESHOLD = 50.0;
    public static final double EMERGENCY_BRAKE_SCORE_THRESHOLD = 80.0;
    public static final double EMERGENCY_BRAKE_LAG_SCORE_THRESHOLD = 65.0;
    public static final double EMERGENCY_BRAKE_MSPT_THRESHOLD = 55.0;

    public AbuseAssessment evaluate(ActorTelemetrySnapshot snapshot) {
        Objects.requireNonNull(snapshot, "snapshot");

        double window = snapshot.windowSeconds();
        double mspt = snapshot.serverMspt();
        double lagBonus = msptLagBonus(mspt);

        double tntScore = scoreTnt(snapshot.tntPlacedOrPrimed(), window, lagBonus);
        double entityScore = scoreEntities(snapshot.npcOrEntitySpawns(), window, mspt, lagBonus);
        double cmdScore = scoreDangerousCommands(snapshot.dangerousCommandsExecuted(), window, snapshot.isPrivileged());
        double griefScore = scoreBlockDestruction(snapshot.blocksDestroyed(), window, lagBonus);
        double lootScore = scoreContainerLooting(snapshot.containersEmptied(), window);

        double maxSignal = Math.max(tntScore,
                Math.max(entityScore, Math.max(cmdScore, Math.max(griefScore, lootScore))));

        int activeVectors = 0;
        if (tntScore >= 30.0) activeVectors++;
        if (entityScore >= 30.0) activeVectors++;
        if (cmdScore >= 30.0) activeVectors++;
        if (griefScore >= 30.0) activeVectors++;
        if (lootScore >= 30.0) activeVectors++;

        double composite = maxSignal;
        if (activeVectors >= 2) {
            composite += (activeVectors - 1) * 10.0;
        }
        if (snapshot.isPrivileged() && maxSignal >= ANOMALY_SCORE_THRESHOLD) {
            composite += 10.0;
        }
        double abuseScore = round2(clamp(composite, 0.0, 100.0));

        boolean anomalous = abuseScore >= ANOMALY_SCORE_THRESHOLD;
        boolean looksLikeNormalModeration = !anomalous
                && (snapshot.normalModerationCommandsExecuted() > 0 || snapshot.isPrivileged())
                && snapshot.dangerousCommandsExecuted() == 0
                && snapshot.tntPlacedOrPrimed() <= 3
                && snapshot.npcOrEntitySpawns() <= 5
                && snapshot.blocksDestroyed() <= 50
                && snapshot.containersEmptied() <= 2;

        IncidentCategory category = selectCategory(
                anomalous, snapshot.isPrivileged(), tntScore, entityScore, cmdScore, griefScore, lootScore);
        Severity severity = selectSeverity(anomalous, abuseScore);
        boolean recommendBrake = anomalous
                && (abuseScore >= EMERGENCY_BRAKE_SCORE_THRESHOLD
                || (abuseScore >= EMERGENCY_BRAKE_LAG_SCORE_THRESHOLD && mspt >= EMERGENCY_BRAKE_MSPT_THRESHOLD));

        String explanation = buildExplanation(
                snapshot, anomalous, looksLikeNormalModeration, category, severity, abuseScore,
                recommendBrake, tntScore, entityScore, cmdScore, griefScore, lootScore);

        return new AbuseAssessment(
                anomalous,
                looksLikeNormalModeration,
                category,
                severity,
                abuseScore,
                recommendBrake,
                explanation
        );
    }

    private static double scoreTnt(int tnt, double windowSec, double lagBonus) {
        double rate = tnt / windowSec;
        if (tnt < 5 && rate < 0.5) {
            return 0.0;
        }
        return clamp(25.0 + 2.5 * tnt + 15.0 * rate + lagBonus, 0.0, 100.0);
    }

    private static double scoreEntities(int spawns, double windowSec, double mspt, double lagBonus) {
        double rate = spawns / windowSec;
        if (spawns <= 5 && rate < 0.8 && mspt < 50.0) {
            return 0.0;
        }
        if (spawns < 15 && rate < 1.5 && !(spawns >= 8 && mspt >= 50.0)) {
            return 0.0;
        }
        return clamp(20.0 + 1.5 * spawns + 12.0 * rate + lagBonus * 1.25, 0.0, 100.0);
    }

    private static double scoreDangerousCommands(int cmds, double windowSec, boolean privileged) {
        if (cmds <= 0) {
            return 0.0;
        }
        double rate = cmds / windowSec;
        if (cmds == 1) {
            return privileged ? 35.0 : 30.0;
        }
        return clamp(45.0 + 15.0 * cmds + 20.0 * rate + (privileged ? 10.0 : 0.0), 0.0, 100.0);
    }

    private static double scoreBlockDestruction(int blocks, double windowSec, double lagBonus) {
        double rate = blocks / windowSec;
        if (blocks <= 50 && rate < 3.0) {
            return 0.0;
        }
        if (blocks < 150 && rate < 10.0) {
            return 0.0;
        }
        return clamp(25.0 + 0.15 * blocks + 3.0 * rate + lagBonus, 0.0, 100.0);
    }

    private static double scoreContainerLooting(int containers, double windowSec) {
        double rate = containers / windowSec;
        if (containers <= 2) {
            return 0.0;
        }
        if (containers < 6 && rate < 0.4) {
            return 0.0;
        }
        return clamp(30.0 + 6.0 * containers + 20.0 * rate, 0.0, 100.0);
    }

    private static double msptLagBonus(double mspt) {
        if (mspt <= 40.0) {
            return 0.0;
        }
        if (mspt < 50.0) {
            return (mspt - 40.0) * 0.5;
        }
        return clamp(5.0 + (mspt - 50.0) * 0.5, 5.0, 25.0);
    }

    private static IncidentCategory selectCategory(
            boolean anomalous,
            boolean privileged,
            double tntScore,
            double entityScore,
            double cmdScore,
            double griefScore,
            double lootScore
    ) {
        if (!anomalous) {
            return IncidentCategory.OTHER;
        }
        if (privileged && cmdScore >= ANOMALY_SCORE_THRESHOLD
                && cmdScore >= Math.max(tntScore, Math.max(entityScore, Math.max(griefScore, lootScore)))) {
            return IncidentCategory.ADMIN_POWER_ABUSE;
        }
        if (tntScore >= entityScore && tntScore >= cmdScore && tntScore >= griefScore && tntScore >= lootScore) {
            return IncidentCategory.TNT_ABUSE;
        }
        if (entityScore >= cmdScore && entityScore >= griefScore && entityScore >= lootScore) {
            return IncidentCategory.NPC_ENTITY_STORM;
        }
        if (cmdScore >= griefScore && cmdScore >= lootScore) {
            return IncidentCategory.ADMIN_POWER_ABUSE;
        }
        if (griefScore >= lootScore) {
            return IncidentCategory.GRIEF_MASS_DESTRUCTION;
        }
        return IncidentCategory.CONTAINER_THEFT;
    }

    private static Severity selectSeverity(boolean anomalous, double abuseScore) {
        if (!anomalous) {
            return Severity.MINOR;
        }
        if (abuseScore >= 85.0) {
            return Severity.CRITICAL;
        }
        if (abuseScore >= 65.0) {
            return Severity.SEVERE;
        }
        return Severity.MODERATE;
    }

    private static String buildExplanation(
            ActorTelemetrySnapshot s,
            boolean anomalous,
            boolean looksLikeNormalModeration,
            IncidentCategory category,
            Severity severity,
            double abuseScore,
            boolean recommendBrake,
            double tntScore,
            double entityScore,
            double cmdScore,
            double griefScore,
            double lootScore
    ) {
        if (looksLikeNormalModeration) {
            return String.format(Locale.ROOT,
                    "Benign staff moderation pattern (normalModCmds=%d, blocks=%d, tnt=%d, entities=%d, dangerCmds=%d, mspt=%.1f); no anomaly.",
                    s.normalModerationCommandsExecuted(), s.blocksDestroyed(), s.tntPlacedOrPrimed(),
                    s.npcOrEntitySpawns(), s.dangerousCommandsExecuted(), s.serverMspt());
        }
        if (!anomalous) {
            return String.format(Locale.ROOT,
                    "Activity within benign bounds (abuseScore=%.2f < %.0f, mspt=%.1f).",
                    abuseScore, ANOMALY_SCORE_THRESHOLD, s.serverMspt());
        }
        List<String> triggers = new ArrayList<>();
        if (tntScore >= 30.0) {
            triggers.add(String.format(Locale.ROOT, "TNT=%d (score=%.1f)", s.tntPlacedOrPrimed(), tntScore));
        }
        if (entityScore >= 30.0) {
            triggers.add(String.format(Locale.ROOT, "entities=%d (score=%.1f)", s.npcOrEntitySpawns(), entityScore));
        }
        if (cmdScore >= 30.0) {
            triggers.add(String.format(Locale.ROOT, "dangerousCmds=%d (score=%.1f)", s.dangerousCommandsExecuted(), cmdScore));
        }
        if (griefScore >= 30.0) {
            triggers.add(String.format(Locale.ROOT, "blocksDestroyed=%d (score=%.1f)", s.blocksDestroyed(), griefScore));
        }
        if (lootScore >= 30.0) {
            triggers.add(String.format(Locale.ROOT, "containersEmptied=%d (score=%.1f)", s.containersEmptied(), lootScore));
        }
        return String.format(Locale.ROOT,
                "%s anomaly detected (%s/%s, score=%.2f, privileged=%s, mspt=%.1f, window=%.1fs, brake=%s): %s.",
                s.isPrivileged() ? "Privileged actor" : "Player",
                category.name(), severity.name(), abuseScore, s.isPrivileged(),
                s.serverMspt(), s.windowSeconds(), recommendBrake, String.join(", ", triggers));
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }
}
