package cn.yunqimc.sentinel.risk;

import java.util.Objects;

/**
 * Result of evaluating the rogue-owner governance circuit breaker on a member server.
 */
public record CircuitBreakerVerdict(
        boolean triggered,
        boolean permanentRevoke,
        double newSlashFactor,
        String reason
) {
    public CircuitBreakerVerdict {
        Objects.requireNonNull(reason, "reason");
        if (!Double.isFinite(newSlashFactor)) {
            newSlashFactor = 0.0;
        } else {
            newSlashFactor = Math.max(0.0, Math.min(1.0, newSlashFactor));
        }
    }
}
