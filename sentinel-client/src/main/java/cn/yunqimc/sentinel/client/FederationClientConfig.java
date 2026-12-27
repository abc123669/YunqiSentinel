package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.ConsentTier;

import java.util.Objects;

/**
 * Immutable configuration for {@link FederationClient}.
 *
 * <p>Defaults to fail-closed {@link ConsentTier#TIER_0_LOCAL_ONLY} if no consent tier is provided,
 * and redacts {@code enrollmentToken} in {@link #toString()} to avoid accidental credential leaks in logs.
 */
public record FederationClientConfig(
        String hubUrl,
        ConsentTier consentTier,
        String serverKeyId,
        String serverName,
        String operatorClusterId,
        String enrollmentToken,
        int connectTimeoutMs,
        int requestTimeoutMs,
        boolean egressAuditEnabled,
        String updateCheckRepo
) {
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
    public static final int DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
    public static final String DEFAULT_UPDATE_CHECK_REPO = "abc123669/YunqiSentinel";

    public FederationClientConfig {
        hubUrl = normalizeHubUrl(hubUrl);
        consentTier = (consentTier == null) ? ConsentTier.TIER_0_LOCAL_ONLY : consentTier;
        serverKeyId = normalizeText(serverKeyId);
        serverName = normalizeText(serverName);
        operatorClusterId = normalizeText(operatorClusterId);
        enrollmentToken = normalizeText(enrollmentToken);
        connectTimeoutMs = (connectTimeoutMs <= 0) ? DEFAULT_CONNECT_TIMEOUT_MS : connectTimeoutMs;
        requestTimeoutMs = (requestTimeoutMs <= 0) ? DEFAULT_REQUEST_TIMEOUT_MS : requestTimeoutMs;
        updateCheckRepo = (updateCheckRepo == null || updateCheckRepo.isBlank())
                ? DEFAULT_UPDATE_CHECK_REPO
                : updateCheckRepo.trim();
    }

    public boolean hasHubUrl() {
        return !hubUrl.isEmpty();
    }

    public FederationClientConfig withConsentTier(ConsentTier newTier) {
        return new FederationClientConfig(
                hubUrl,
                Objects.requireNonNull(newTier, "newTier"),
                serverKeyId,
                serverName,
                operatorClusterId,
                enrollmentToken,
                connectTimeoutMs,
                requestTimeoutMs,
                egressAuditEnabled,
                updateCheckRepo
        );
    }

    public FederationClientConfig withServerKeyId(String newServerKeyId) {
        return new FederationClientConfig(
                hubUrl,
                consentTier,
                newServerKeyId,
                serverName,
                operatorClusterId,
                enrollmentToken,
                connectTimeoutMs,
                requestTimeoutMs,
                egressAuditEnabled,
                updateCheckRepo
        );
    }

    @Override
    public String toString() {
        return "FederationClientConfig["
                + "hubUrl=" + hubUrl
                + ", consentTier=" + consentTier
                + ", serverKeyId=" + serverKeyId
                + ", serverName=" + serverName
                + ", operatorClusterId=" + operatorClusterId
                + ", enrollmentToken=" + (enrollmentToken.isEmpty() ? "<empty>" : "[REDACTED]")
                + ", connectTimeoutMs=" + connectTimeoutMs
                + ", requestTimeoutMs=" + requestTimeoutMs
                + ", egressAuditEnabled=" + egressAuditEnabled
                + ", updateCheckRepo=" + updateCheckRepo
                + ']';
    }

    public static Builder builder() {
        return new Builder();
    }

    private static String normalizeHubUrl(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private static String normalizeText(String raw) {
        return raw == null ? "" : raw.trim();
    }

    public static final class Builder {
        private String hubUrl = "";
        private ConsentTier consentTier = ConsentTier.TIER_0_LOCAL_ONLY;
        private String serverKeyId = "";
        private String serverName = "";
        private String operatorClusterId = "";
        private String enrollmentToken = "";
        private int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
        private int requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS;
        private boolean egressAuditEnabled = false;
        private String updateCheckRepo = DEFAULT_UPDATE_CHECK_REPO;

        public Builder hubUrl(String hubUrl) {
            this.hubUrl = hubUrl;
            return this;
        }

        public Builder consentTier(ConsentTier consentTier) {
            this.consentTier = consentTier;
            return this;
        }

        public Builder serverKeyId(String serverKeyId) {
            this.serverKeyId = serverKeyId;
            return this;
        }

        public Builder serverName(String serverName) {
            this.serverName = serverName;
            return this;
        }

        public Builder operatorClusterId(String operatorClusterId) {
            this.operatorClusterId = operatorClusterId;
            return this;
        }

        public Builder enrollmentToken(String enrollmentToken) {
            this.enrollmentToken = enrollmentToken;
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

        public Builder egressAuditEnabled(boolean egressAuditEnabled) {
            this.egressAuditEnabled = egressAuditEnabled;
            return this;
        }

        public Builder updateCheckRepo(String updateCheckRepo) {
            this.updateCheckRepo = updateCheckRepo;
            return this;
        }

        public FederationClientConfig build() {
            return new FederationClientConfig(
                    hubUrl,
                    consentTier,
                    serverKeyId,
                    serverName,
                    operatorClusterId,
                    enrollmentToken,
                    connectTimeoutMs,
                    requestTimeoutMs,
                    egressAuditEnabled,
                    updateCheckRepo
            );
        }
    }
}
