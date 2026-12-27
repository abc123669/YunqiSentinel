package cn.yunqimc.sentinel.risk;

import java.util.List;

/**
 * Result of multi-channel ban evasion correlation.
 *
 * <p>Governance invariant: {@code autoBanAllowed} is strictly {@code false} unless
 * {@code disposition == EvasionDisposition.HARD_MATCH_CONFIRMED} (cryptographic/platform hard link).
 */
public record EvasionVerdict(
        double score,
        double netScore,
        double tempScore,
        double behScore,
        EvasionDisposition disposition,
        boolean autoBanAllowed,
        List<String> reasons
) {
    public EvasionVerdict {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
    }
}
