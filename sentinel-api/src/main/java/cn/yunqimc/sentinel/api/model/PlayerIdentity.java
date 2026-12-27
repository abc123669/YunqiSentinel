package cn.yunqimc.sentinel.api.model;

import java.util.Locale;
import java.util.Objects;

/**
 * Canonical player identity ensuring offline-mode UUIDs never pollute global federation scores.
 */
public record PlayerIdentity(
        IdentityNamespace namespace,
        String uuid,
        String username,
        String localServerId
) {
    public PlayerIdentity {
        Objects.requireNonNull(namespace, "namespace");
        Objects.requireNonNull(uuid, "uuid");
        uuid = uuid.toLowerCase(Locale.ROOT).trim();
        username = username == null ? "" : username.trim();
        localServerId = localServerId == null ? "" : localServerId.trim();
    }

    public String canonicalKey() {
        return switch (namespace) {
            case MOJANG_ONLINE -> "mojang:" + uuid;
            case BEDROCK_XUID -> "xuid:" + uuid;
            case OFFLINE_LOCAL -> "offline:" + localServerId + ":" + uuid;
        };
    }

    public boolean isFederatable() {
        return namespace.isFederatable();
    }

    public static PlayerIdentity online(String uuid, String username) {
        return new PlayerIdentity(IdentityNamespace.MOJANG_ONLINE, uuid, username, "");
    }

    public static PlayerIdentity offline(String serverId, String uuid, String username) {
        return new PlayerIdentity(IdentityNamespace.OFFLINE_LOCAL, uuid, username, serverId);
    }
}
