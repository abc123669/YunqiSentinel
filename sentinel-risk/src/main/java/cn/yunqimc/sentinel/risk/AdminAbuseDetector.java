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
        // A busy server, staff status and unrelated weak signals are not evidence of intent.
        double tntScore = scoreBurst(snapshot.tntPlacedOrPrimed(), window, 20, 2.0);
        double entityScore = scoreBurst(snapshot.npcOrEntitySpawns(), window, 30, 3.0);
        double cmdScore = snapshot.isPrivileged()
                ? scoreBurst(snapshot.dangerousCommandsExecuted(), window, 3, 0.3) : 0.0;
        // Volume alone cannot establish ownership, permission or theft. Review only.
        double griefScore = snapshot.blocksDestroyed() >= 300 && snapshot.blocksDestroyed() / window >= 25 ? 55 : 0;
        double lootScore = snapshot.containersEmptied() >= 12 && snapshot.containersEmptied() / window >= 0.6 ? 55 : 0;
        double abuseScore = Math.max(tntScore,
                Math.max(entityScore, Math.max(cmdScore, Math.max(griefScore, lootScore))));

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
        boolean recommendBrake = abuseScore >= EMERGENCY_BRAKE_SCORE_THRESHOLD;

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

    private static double scoreBurst(int count, double seconds, int minimum, double minimumRate) {
        if (count < minimum || count / seconds < minimumRate) return 0.0;
        return Math.min(100.0, 85.0 + count - minimum);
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
                "%s anomaly detected (%s/%s, score=%.2f, privileged=%s, mspt=%.1f, window=%.1fs, recommendBrake=%s): %s.",
                s.isPrivileged() ? "Privileged actor" : "Player",
                category.name(), severity.name(), abuseScore, s.isPrivileged(),
                s.serverMspt(), s.windowSeconds(), recommendBrake, String.join(", ", triggers));
    }
}
