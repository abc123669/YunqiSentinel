package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.SignedTreeHead;

import java.util.Objects;

/**
 * Raised when a Federation Hub presents an invalid Signed Tree Head (STH), attempts to roll back
 * its transparency log ({@code newTreeSize < pinnedTreeSize}), rewrites history for the same tree
 * size, or supplies a missing/forged RFC 9162 consistency proof.
 */
public final class HubEquivocationAlert extends RuntimeException {
    public enum Reason {
        INVALID_SIGNATURE,
        ORIGIN_MISMATCH,
        TREE_ROLLBACK,
        ROOT_MISMATCH_SAME_SIZE,
        MISSING_CONSISTENCY_PROOF,
        INVALID_CONSISTENCY_PROOF
    }

    private final Reason reason;
    private final SignedTreeHead pinnedSth;
    private final SignedTreeHead offendingSth;

    public HubEquivocationAlert(
            Reason reason,
            String message,
            SignedTreeHead pinnedSth,
            SignedTreeHead offendingSth
    ) {
        super(message);
        this.reason = Objects.requireNonNull(reason, "reason");
        this.pinnedSth = pinnedSth;
        this.offendingSth = offendingSth;
    }

    public Reason reason() {
        return reason;
    }

    public SignedTreeHead pinnedSth() {
        return pinnedSth;
    }

    public SignedTreeHead offendingSth() {
        return offendingSth;
    }
}
