package cn.yunqimc.sentinel.api.model;

import java.util.List;
import java.util.Set;

public enum IpCategory {
    RESIDENTIAL(false, 1.0, 0, "家庭宽带", "Residential"),
    MOBILE_CGNAT(true, 0.25, 5, "移动/CGNAT共享网", "Mobile / CGNAT"),
    GAME_ACCELERATOR(true, 0.10, 10, "游戏加速器", "Game Accelerator"),
    CN_CLOUD_RELAY(true, 0.12, 15, "云中转/加速器出口", "Cloud Relay / Accelerator"),
    DATACENTER(true, 0.15, 35, "数据中心/机房", "Datacenter / Hosting"),
    VPN(true, 0.10, 45, "商业 VPN", "Commercial VPN"),
    PROXY(true, 0.10, 55, "公开代理", "Open Proxy"),
    TOR_EXIT(true, 0.05, 70, "Tor 出口节点", "Tor Exit Node"),
    MALICIOUS_DROP(false, 0.20, 95, "恶意僵尸网/DROP", "Malicious / Spamhaus DROP"),
    TRUSTED_CDN(true, 0.05, 0, "可信 CDN/代理", "Trusted CDN"),
    PRIVATE_BOGON(true, 0.0, 0, "内网/保留地址", "Private / Bogon"),
    UNKNOWN(false, 0.50, 5, "未知网络", "Unknown");

    private final boolean sharedByDefault;
    private final double evasionMultiplier;
    private final int baseRisk;
    private final String labelZh;
    private final String labelEn;

    IpCategory(boolean sharedByDefault, double evasionMultiplier, int baseRisk, String labelZh, String labelEn) {
        this.sharedByDefault = sharedByDefault;
        this.evasionMultiplier = evasionMultiplier;
        this.baseRisk = baseRisk;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public boolean isSharedByDefault() {
        return sharedByDefault;
    }

    public double evasionMultiplier() {
        return evasionMultiplier;
    }

    public int baseRisk() {
        return baseRisk;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }
}
