package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.WantedLevel;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * CGNAT- and CN-game-accelerator-aware multi-channel Ban Evasion Correlator.
 *
 * <p>Architectural guarantees:
 * <ul>
 *   <li>Network channel is strictly capped at {@code <= 35} with unified cardinality dampening
 *       {@code w_eff = (25 + 10) / (1 + 0.6 * max(0, N - 2)^1.2) * m_asn} applied to both exact IP token
 *       and subnet+ASN matches so shared NAT, mobile carriers, and game accelerators (NetEase UU / XunYou /
 *       Cloud Relays) never trigger blind IP bans or false alerts.</li>
 *   <li>Temporal/Client channel is strictly capped at {@code <= 45}.</li>
 *   <li>Behavioral channel is strictly capped at {@code <= 35}.</li>
 *   <li>{@code autoBanAllowed} is ALWAYS {@code false} unless {@code exactHardLink == true}.</li>
 * </ul>
 */
public final class BanEvasionCorrelator {
    public static final double MAX_NETWORK_SCORE = 35.0;
    public static final double MAX_TEMPORAL_CLIENT_SCORE = 45.0;
    public static final double MAX_BEHAVIORAL_SCORE = 35.0;

    public static final double ALERT_THRESHOLD = 45.0;
    public static final double HUMAN_REVIEW_THRESHOLD = 70.0;
    private static final long IMMEDIATE_HANDOFF_WINDOW_SEC = 180L;
    private static final double HANDOFF_DECAY_SECONDS = 86_400.0;

    public EvasionVerdict evaluate(EvasionCandidate candidate) {
        Objects.requireNonNull(candidate, "candidate");
        List<String> reasons = new ArrayList<>();

        // 1. Network Channel (capped <= 35)
        double mAsn = resolveAsnMultiplier(candidate.ipRiskVerdict());
        double cardinalityPenalty = 1.0 + 0.6 * Math.pow(Math.max(0, candidate.distinctUuidsOnIp30d() - 2), 1.2);
        double netScore = 0.0;
        if (candidate.sameKeyedIpToken()) {
            double wEff = (25.0 / cardinalityPenalty) * mAsn;
            netScore += wEff;
            reasons.add(String.format(Locale.ROOT,
                    "Matched keyed IP token (+%.2f after cardinality N=%d and ASN multiplier m_asn=%.2f).",
                    wEff, candidate.distinctUuidsOnIp30d(), mAsn));
        }
        if (candidate.sameSubnetAndAsn()) {
            double subnetWeight = (10.0 * mAsn) / cardinalityPenalty;
            netScore += subnetWeight;
            reasons.add(String.format(Locale.ROOT,
                    "Matched subnet and ASN (+%.2f after cardinality N=%d and ASN multiplier m_asn=%.2f).",
                    subnetWeight, candidate.distinctUuidsOnIp30d(), mAsn));
        }
        netScore = clamp(netScore, 0.0, MAX_NETWORK_SCORE);

        // 2. Temporal / Client Channel (capped <= 45)
        double tempScore = 0.0;
        long dt = candidate.secondsSinceBan();
        double churnScore;
        if (dt <= IMMEDIATE_HANDOFF_WINDOW_SEC) {
            churnScore = 25.0 * Math.exp(-dt / HANDOFF_DECAY_SECONDS);
            reasons.add(String.format(Locale.ROOT,
                    "Immediate ban-handoff churn (%ds <= 180s, +%.2f).", dt, churnScore));
        } else {
            churnScore = 15.0 * Math.exp(-dt / HANDOFF_DECAY_SECONDS);
            if (churnScore >= 0.5) {
                reasons.add(String.format(Locale.ROOT,
                        "Post-ban temporal proximity (%ds, softer decay +%.2f).", dt, churnScore));
            }
        }
        tempScore += churnScore;

        double clientMatchStrength = 0.0;
        if (candidate.matchingClientBrand()) {
            clientMatchStrength += 0.40;
        }
        if (candidate.matchingProtocolVersion()) {
            clientMatchStrength += 0.30;
        }
        if (candidate.matchingLocaleSettings()) {
            clientMatchStrength += 0.30;
        }
        if (clientMatchStrength > 0.0) {
            double rarity = candidate.clientSignatureRarityScore();
            double clientScore = 15.0 * clientMatchStrength * (0.20 + 0.80 * rarity);
            tempScore += clientScore;
            reasons.add(String.format(Locale.ROOT,
                    "Client/protocol fingerprint match (+%.2f; match=%.0f%%, rarity=%.2f).",
                    clientScore, clientMatchStrength * 100.0, rarity));
        }
        if (candidate.accountFirstSeenOnServer()) {
            tempScore += 5.0;
            reasons.add("Account first seen on server after ban (+5.00).");
        }
        tempScore = clamp(tempScore, 0.0, MAX_TEMPORAL_CLIENT_SCORE);

        // 3. Behavioral Channel (capped <= 35)
        double behScore = 0.0;
        if (candidate.approachedBannedTerritoryOrVictim()) {
            behScore += 20.0;
            reasons.add("Navigated directly to banned account's territory or victim (+20.00).");
        }
        if (candidate.repeatedExploitSignature()) {
            behScore += 15.0;
            reasons.add("Repeated cheat/exploit signature observed (+15.00).");
        }
        behScore = clamp(behScore, 0.0, MAX_BEHAVIORAL_SCORE);

        // Hard Signal Check (ONLY condition permitting automatic ban)
        if (candidate.exactHardLink()) {
            reasons.add(0, "Exact cryptographic/platform hard link confirmed; auto-ban permitted.");
            return new EvasionVerdict(
                    100.0,
                    round2(netScore),
                    round2(tempScore),
                    round2(behScore),
                    EvasionDisposition.HARD_MATCH_CONFIRMED,
                    true,
                    reasons
            );
        }

        // Composite probabilistic correlation (autoBanAllowed is ALWAYS false)
        double compositeScore = clamp(netScore + tempScore + behScore, 0.0, 100.0);
        EvasionDisposition disposition;
        if (compositeScore < ALERT_THRESHOLD) {
            disposition = EvasionDisposition.NO_ACTION;
            reasons.add(String.format(Locale.ROOT,
                    "Composite evasion score %.2f < %.0f: NO_ACTION (zero blind IP enforcement).",
                    compositeScore, ALERT_THRESHOLD));
        } else if (compositeScore < HUMAN_REVIEW_THRESHOLD) {
            disposition = EvasionDisposition.SILENT_STAFF_ALERT;
            reasons.add(String.format(Locale.ROOT,
                    "Composite evasion score %.2f in [45, 70): SILENT_STAFF_ALERT (auto-ban forbidden).",
                    compositeScore));
        } else if (candidate.bannedWantedLevel().isAtLeast(WantedLevel.L3_WATCHLIST)) {
            disposition = EvasionDisposition.SOFT_QUARANTINE_AND_REVIEW;
            reasons.add(String.format(Locale.ROOT,
                    "Composite evasion score %.2f >= 70 with banned account at %s: SOFT_QUARANTINE_AND_REVIEW (human review required; auto-ban forbidden).",
                    compositeScore, candidate.bannedWantedLevel().name()));
        } else {
            disposition = EvasionDisposition.HUMAN_REVIEW_QUEUE;
            reasons.add(String.format(Locale.ROOT,
                    "Composite evasion score %.2f >= 70: HUMAN_REVIEW_QUEUE (auto-ban forbidden).",
                    compositeScore));
        }

        return new EvasionVerdict(
                round2(compositeScore),
                round2(netScore),
                round2(tempScore),
                round2(behScore),
                disposition,
                false,
                reasons
        );
    }

    private static double resolveAsnMultiplier(IpRiskVerdict verdict) {
        if (verdict == null) {
            return IpCategory.UNKNOWN.evasionMultiplier();
        }
        double mult = verdict.evasionWeightMultiplier();
        if (!Double.isFinite(mult)) {
            return IpCategory.UNKNOWN.evasionMultiplier();
        }
        return clamp(mult, 0.0, 1.0);
    }

    private static double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }
}
