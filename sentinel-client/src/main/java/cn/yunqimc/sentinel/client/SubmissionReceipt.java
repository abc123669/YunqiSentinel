package cn.yunqimc.sentinel.client;

/**
 * Result of submitting a report or anomaly alert to the Federation Hub.
 */
public record SubmissionReceipt(
        Status status,
        int httpStatus,
        String referenceId,
        String bundleSha256,
        String appealToken,
        String message
) {
    public enum Status {
        /** Accepted directly by the Federation Hub. */
        ACCEPTED,
        /** Hub unreachable or returned transient 5xx/timeout; persisted in {@link OfflineSpoolQueue}. */
        SPOOLED_OFFLINE,
        /** Blocked locally before any network egress due to configured {@code ConsentTier}. */
        BLOCKED_BY_CONSENT,
        /** Permanently rejected (e.g. non-federatable identity, missing keypair, or HTTP 4xx). */
        REJECTED
    }

    public boolean isAccepted() {
        return status == Status.ACCEPTED;
    }

    public boolean isSpooled() {
        return status == Status.SPOOLED_OFFLINE;
    }

    public boolean isBlockedByConsent() {
        return status == Status.BLOCKED_BY_CONSENT;
    }

    public static SubmissionReceipt accepted(
            int httpStatus,
            String referenceId,
            String bundleSha256,
            String appealToken,
            String message
    ) {
        return new SubmissionReceipt(
                Status.ACCEPTED,
                httpStatus,
                referenceId == null ? "" : referenceId,
                bundleSha256 == null ? "" : bundleSha256,
                appealToken == null ? "" : appealToken,
                message == null ? "OK" : message
        );
    }

    public static SubmissionReceipt spooled(
            String referenceId,
            String bundleSha256,
            int httpStatus,
            String message
    ) {
        return new SubmissionReceipt(
                Status.SPOOLED_OFFLINE,
                httpStatus,
                referenceId == null ? "" : referenceId,
                bundleSha256 == null ? "" : bundleSha256,
                "",
                message == null ? "Spooled offline for retry" : message
        );
    }

    public static SubmissionReceipt blockedByConsent(String referenceId, String message) {
        return new SubmissionReceipt(
                Status.BLOCKED_BY_CONSENT,
                0,
                referenceId == null ? "" : referenceId,
                "",
                "",
                message == null ? "Blocked by ConsentTier" : message
        );
    }

    public static SubmissionReceipt rejected(String referenceId, int httpStatus, String message) {
        return new SubmissionReceipt(
                Status.REJECTED,
                httpStatus,
                referenceId == null ? "" : referenceId,
                "",
                "",
                message == null ? "Rejected" : message
        );
    }
}
