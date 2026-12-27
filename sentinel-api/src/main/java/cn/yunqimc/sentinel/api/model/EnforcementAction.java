package cn.yunqimc.sentinel.api.model;

public enum EnforcementAction {
    NONE("无操作", "None"),
    STAFF_ALERT("仅提醒管理员", "Silent Staff Alert"),
    ELEVATED_MONITOR("加强行为审计", "Elevated Forensic Monitoring"),
    SOFT_QUARANTINE("软隔离观察 (禁止破坏/交互)", "Soft Quarantine (Read-Only)"),
    TEMP_BAN("临时封禁", "Temporary Ban"),
    DENY_JOIN("拒绝加入 (附申诉凭证)", "Deny Join (With Appeal Token)"),
    UNBAN_REVOKE("撤销处罚", "Revoke / Unban");

    private final String labelZh;
    private final String labelEn;

    EnforcementAction(String labelZh, String labelEn) {
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }
}
