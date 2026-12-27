package cn.yunqimc.sentinel.risk;

/**
 * Graduated ban-evasion response dispositions.
 * Only {@link #HARD_MATCH_CONFIRMED} permits automatic ban enforcement.
 */
public enum EvasionDisposition {
    NO_ACTION,
    SILENT_STAFF_ALERT,
    HUMAN_REVIEW_QUEUE,
    SOFT_QUARANTINE_AND_REVIEW,
    HARD_MATCH_CONFIRMED
}
