package cn.yunqimc.sentinel.api.model;

/**
 * Categorized security, griefing, and governance abuse incident types.
 */
public enum IncidentCategory {
    GRIEF_MASS_DESTRUCTION("大规模破坏建筑", "Mass Grief / Destruction", Severity.SEVERE),
    TNT_ABUSE("恶意大量放置/引爆 TNT", "Malicious TNT Abuse", Severity.SEVERE),
    NPC_ENTITY_STORM("恶意生成大量 NPC/实体卡服", "NPC / Entity Lag Storm", Severity.SEVERE),
    ADMIN_POWER_ABUSE("管理员/服主滥用职权", "Admin / Owner Power Abuse", Severity.CRITICAL),
    CONTAINER_THEFT("恶意偷盗容器物品", "Container Theft", Severity.MODERATE),
    BAN_EVASION("换号/多IP规避封禁", "Verified Ban Evasion", Severity.SEVERE),
    EXPLOIT_CRASH("恶意崩服/漏洞利用", "Crash / Exploit Abuse", Severity.CRITICAL),
    CHEAT_COMBAT("战斗类作弊", "Combat Cheating", Severity.MODERATE),
    CHEAT_XRAY("矿透/透视作弊", "X-Ray / World Cheating", Severity.MODERATE),
    HARASSMENT_RAID("恶意骚扰/组织性炸服", "Harassment / Coordinated Raid", Severity.SEVERE),
    FALSE_REPORT_ABUSE("恶意诬告/伪造证据", "Malicious False Reporting", Severity.MODERATE),
    OTHER("其他安全事件", "Other Security Incident", Severity.MINOR);

    private final String labelZh;
    private final String labelEn;
    private final Severity defaultSeverity;

    IncidentCategory(String labelZh, String labelEn, Severity defaultSeverity) {
        this.labelZh = labelZh;
        this.labelEn = labelEn;
        this.defaultSeverity = defaultSeverity;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }

    public Severity defaultSeverity() {
        return defaultSeverity;
    }
}
