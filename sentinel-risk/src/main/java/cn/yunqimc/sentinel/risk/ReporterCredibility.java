package cn.yunqimc.sentinel.risk;

/**
 * Beta-Binomial reporter accuracy {@code A_r} and quadratic governance voting weight {@code v_r}.
 */
public record ReporterCredibility(
        double accuracy,
        double votingWeight
) {}
