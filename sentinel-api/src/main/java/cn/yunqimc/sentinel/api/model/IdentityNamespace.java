package cn.yunqimc.sentinel.api.model;

public enum IdentityNamespace {
    /** Authenticated Mojang/Microsoft online-mode UUID (federatable). */
    MOJANG_ONLINE(true),
    /** Authenticated Xbox Live XUID via Floodgate/Geyser (federatable). */
    BEDROCK_XUID(true),
    /** Offline/cracked server UUID — strictly local-scoped, NEVER federated globally. */
    OFFLINE_LOCAL(false);

    private final boolean federatable;

    IdentityNamespace(boolean federatable) {
        this.federatable = federatable;
    }

    public boolean isFederatable() {
        return federatable;
    }
}
