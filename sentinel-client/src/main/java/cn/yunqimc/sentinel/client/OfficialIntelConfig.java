package cn.yunqimc.sentinel.client;

import java.net.URI;
import java.util.Locale;

/**
 * Immutable configuration for {@link OfficialIntelClient} (pull-only, zero-upload signed risk
 * intelligence receiver).
 *
 * <p>Privacy &amp; security invariants:
 * <ul>
 *   <li>Contains ZERO secrets, ZERO enrollment tokens, and ZERO server identity credentials.</li>
 *   <li>Remote non-loopback endpoints require HTTPS ({@code https://}) to protect TOFU pinning
 *       and transport integrity against plaintext MITM.</li>
 *   <li>By default ({@code directConnection == false}), {@link OfficialIntelClient} strictly obeys
 *       JVM/system proxy settings without automatic fallback. Setting {@code directConnection == true}
 *       applies {@link java.net.http.HttpClient.Builder#NO_PROXY} strictly to that client instance
 *       without mutating global JVM proxy state, while preserving TLS, signature, and STH checks.</li>
 * </ul>
 */
public record OfficialIntelConfig(
        boolean enabled,
        String hubUrl,
        String pinnedHubPublicKeyBase64,
        int refreshIntervalSeconds,
        int connectTimeoutMs,
        int requestTimeoutMs,
        boolean verifySth,
        boolean egressAuditEnabled,
        boolean directConnection
) {
    public static final String DEFAULT_OFFICIAL_HUB_URL = "https://sentinel.yunqimc.cn";
    public static final String LEGACY_OFFICIAL_HUB_URL = "https://yunqimc.cn/sentinel";
    public static final int DEFAULT_REFRESH_INTERVAL_SECONDS = 300;
    public static final int MIN_REFRESH_INTERVAL_SECONDS = 30;
    public static final int MAX_REFRESH_INTERVAL_SECONDS = 86_400;
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 3_000;
    public static final int DEFAULT_REQUEST_TIMEOUT_MS = 8_000;

    /**
     * Backwards-compatible 8-argument constructor (defaults {@code directConnection = false},
     * strictly obeying JVM/system proxy settings).
     */
    public OfficialIntelConfig(
            boolean enabled,
            String hubUrl,
            String pinnedHubPublicKeyBase64,
            int refreshIntervalSeconds,
            int connectTimeoutMs,
            int requestTimeoutMs,
            boolean verifySth,
            boolean egressAuditEnabled
    ) {
        this(
                enabled,
                hubUrl,
                pinnedHubPublicKeyBase64,
                refreshIntervalSeconds,
                connectTimeoutMs,
                requestTimeoutMs,
                verifySth,
                egressAuditEnabled,
                false
        );
    }

    public OfficialIntelConfig {
        hubUrl = normalizeHubUrl(hubUrl);
        pinnedHubPublicKeyBase64 = (pinnedHubPublicKeyBase64 == null) ? "" : pinnedHubPublicKeyBase64.trim();
        refreshIntervalSeconds = Math.max(MIN_REFRESH_INTERVAL_SECONDS,
                Math.min(MAX_REFRESH_INTERVAL_SECONDS,
                        refreshIntervalSeconds <= 0 ? DEFAULT_REFRESH_INTERVAL_SECONDS : refreshIntervalSeconds));
        connectTimeoutMs = (connectTimeoutMs <= 0) ? DEFAULT_CONNECT_TIMEOUT_MS : connectTimeoutMs;
        requestTimeoutMs = (requestTimeoutMs <= 0) ? DEFAULT_REQUEST_TIMEOUT_MS : requestTimeoutMs;
    }

    public boolean hasHubUrl() {
        return !hubUrl.isEmpty();
    }

    /**
     * Returns {@code true} if {@code hubUrl} uses HTTPS or targets a local loopback host
     * ({@code localhost}, {@code 127.0.0.1}, {@code ::1}) for local testing / LAN self-hosting.
     */
    public boolean isTransportAllowed() {
        if (hubUrl.isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(hubUrl);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            if ("https".equals(scheme)) {
                return !host.isEmpty();
            }
            if ("http".equals(scheme)) {
                return "127.0.0.1".equals(host) || "localhost".equals(host) || "::1".equals(host) || "[::1]".equals(host);
            }
            return false;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static OfficialIntelConfig defaultsEnabled() {
        return new OfficialIntelConfig(
                true,
                DEFAULT_OFFICIAL_HUB_URL,
                "",
                DEFAULT_REFRESH_INTERVAL_SECONDS,
                DEFAULT_CONNECT_TIMEOUT_MS,
                DEFAULT_REQUEST_TIMEOUT_MS,
                true,
                true,
                false
        );
    }

    public static OfficialIntelConfig disabled() {
        return new OfficialIntelConfig(
                false,
                DEFAULT_OFFICIAL_HUB_URL,
                "",
                DEFAULT_REFRESH_INTERVAL_SECONDS,
                DEFAULT_CONNECT_TIMEOUT_MS,
                DEFAULT_REQUEST_TIMEOUT_MS,
                true,
                true,
                false
        );
    }

    public static String normalizeHubUrl(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        while (trimmed.endsWith("/") && trimmed.length() > 1) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    /**
     * Returns {@code true} if {@code raw} matches either the canonical official root domain
     * ({@value #DEFAULT_OFFICIAL_HUB_URL}) or the legacy path-prefixed official URL
     * ({@value #LEGACY_OFFICIAL_HUB_URL}).
     */
    public static boolean isOfficialHubUrl(String raw) {
        String norm = normalizeHubUrl(raw);
        return norm.equalsIgnoreCase(DEFAULT_OFFICIAL_HUB_URL)
                || norm.equalsIgnoreCase(LEGACY_OFFICIAL_HUB_URL);
    }

    /**
     * Returns {@code true} if two Hub URLs represent the same endpoint, or both refer to the
     * official YunqiSentinel Hub (canonical root or legacy {@code /sentinel} path).
     */
    public static boolean isSameHubOrOfficialPair(String hubUrlA, String hubUrlB) {
        String a = normalizeHubUrl(hubUrlA);
        String b = normalizeHubUrl(hubUrlB);
        if (a.isEmpty() || b.isEmpty()) {
            return false;
        }
        if (a.equalsIgnoreCase(b)) {
            return true;
        }
        return isOfficialHubUrl(a) && isOfficialHubUrl(b);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private boolean enabled = true;
        private String hubUrl = DEFAULT_OFFICIAL_HUB_URL;
        private String pinnedHubPublicKeyBase64 = "";
        private int refreshIntervalSeconds = DEFAULT_REFRESH_INTERVAL_SECONDS;
        private int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
        private int requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS;
        private boolean verifySth = true;
        private boolean egressAuditEnabled = true;
        private boolean directConnection = false;

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public Builder hubUrl(String hubUrl) {
            this.hubUrl = hubUrl;
            return this;
        }

        public Builder pinnedHubPublicKeyBase64(String pinnedHubPublicKeyBase64) {
            this.pinnedHubPublicKeyBase64 = pinnedHubPublicKeyBase64;
            return this;
        }

        public Builder refreshIntervalSeconds(int refreshIntervalSeconds) {
            this.refreshIntervalSeconds = refreshIntervalSeconds;
            return this;
        }

        public Builder connectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = connectTimeoutMs;
            return this;
        }

        public Builder requestTimeoutMs(int requestTimeoutMs) {
            this.requestTimeoutMs = requestTimeoutMs;
            return this;
        }

        public Builder verifySth(boolean verifySth) {
            this.verifySth = verifySth;
            return this;
        }

        public Builder egressAuditEnabled(boolean egressAuditEnabled) {
            this.egressAuditEnabled = egressAuditEnabled;
            return this;
        }

        public Builder directConnection(boolean directConnection) {
            this.directConnection = directConnection;
            return this;
        }

        public OfficialIntelConfig build() {
            return new OfficialIntelConfig(
                    enabled,
                    hubUrl,
                    pinnedHubPublicKeyBase64,
                    refreshIntervalSeconds,
                    connectTimeoutMs,
                    requestTimeoutMs,
                    verifySth,
                    egressAuditEnabled,
                    directConnection
            );
        }
    }
}
