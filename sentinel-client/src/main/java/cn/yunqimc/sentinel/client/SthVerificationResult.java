package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.SignedTreeHead;

/**
 * Outcome of verifying and pinning a Hub's {@link SignedTreeHead} against the locally pinned state.
 */
public record SthVerificationResult(
        Status status,
        boolean verified,
        SignedTreeHead previousPinned,
        SignedTreeHead latestSth,
        boolean consistencyProofChecked,
        String message,
        HubEquivocationAlert equivocationAlert
) {
    public enum Status {
        /** First valid Hub STH pinned locally (trust-on-first-use bootstrap). */
        BOOTSTRAPPED,
        /** Tree size and root hash match the pinned STH. */
        UNCHANGED,
        /** Tree grew and RFC 9162 consistency proof verified append-only extension. */
        CONSISTENT_GROWTH,
        /** Hub unreachable or blocked by local ConsentTier. */
        OFFLINE_OR_BLOCKED,
        /** Cryptographic signature failure, rollback, root divergence, or forged consistency proof. */
        EQUIVOCATION_DETECTED
    }

    public boolean isEquivocation() {
        return status == Status.EQUIVOCATION_DETECTED;
    }

    public void throwIfEquivocation() {
        if (equivocationAlert != null) {
            throw equivocationAlert;
        }
    }

    public static SthVerificationResult bootstrapped(SignedTreeHead latestSth) {
        return new SthVerificationResult(
                Status.BOOTSTRAPPED,
                true,
                null,
                latestSth,
                false,
                "Bootstrapped initial STH pin at treeSize=" + latestSth.treeSize(),
                null
        );
    }

    public static SthVerificationResult unchanged(SignedTreeHead previousPinned, SignedTreeHead latestSth) {
        return new SthVerificationResult(
                Status.UNCHANGED,
                true,
                previousPinned,
                latestSth,
                false,
                "STH unchanged at treeSize=" + latestSth.treeSize(),
                null
        );
    }

    public static SthVerificationResult consistentGrowth(SignedTreeHead previousPinned, SignedTreeHead latestSth) {
        return new SthVerificationResult(
                Status.CONSISTENT_GROWTH,
                true,
                previousPinned,
                latestSth,
                true,
                "Verified RFC 9162 append-only growth from " + previousPinned.treeSize()
                        + " to " + latestSth.treeSize(),
                null
        );
    }

    public static SthVerificationResult offlineOrBlocked(SignedTreeHead previousPinned, String message) {
        return new SthVerificationResult(
                Status.OFFLINE_OR_BLOCKED,
                false,
                previousPinned,
                null,
                false,
                message == null ? "Offline or blocked" : message,
                null
        );
    }

    public static SthVerificationResult equivocation(HubEquivocationAlert alert) {
        return new SthVerificationResult(
                Status.EQUIVOCATION_DETECTED,
                false,
                alert.pinnedSth(),
                alert.offendingSth(),
                alert.reason() == HubEquivocationAlert.Reason.INVALID_CONSISTENCY_PROOF,
                alert.getMessage(),
                alert
        );
    }
}
