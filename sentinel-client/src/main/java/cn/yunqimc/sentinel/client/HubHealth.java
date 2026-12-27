package cn.yunqimc.sentinel.client;

/**
 * Health and transparency-log status snapshot returned by {@code GET /api/v1/health}.
 */
public record HubHealth(
        String status,
        String version,
        String hubKeyId,
        String hubName,
        long treeSize,
        String rootHashHex,
        int connectedServers,
        int openReports,
        int pendingAppeals,
        long ipdbLoadedRanges,
        long uptimeSec,
        String hubPublicKeyBase64
) {
    public HubHealth(
            String status,
            String version,
            String hubKeyId,
            String hubName,
            long treeSize,
            String rootHashHex,
            int connectedServers,
            int openReports,
            int pendingAppeals,
            long ipdbLoadedRanges,
            long uptimeSec
    ) {
        this(
                status,
                version,
                hubKeyId,
                hubName,
                treeSize,
                rootHashHex,
                connectedServers,
                openReports,
                pendingAppeals,
                ipdbLoadedRanges,
                uptimeSec,
                null
        );
    }

    public boolean isHealthy() {
        return status != null && ("ok".equalsIgnoreCase(status) || "healthy".equalsIgnoreCase(status) || "UP".equalsIgnoreCase(status));
    }
}
