package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.ServerNodeInfo;

/**
 * Outcome of enrolling a server node with the Federation Hub via {@code POST /api/v1/servers/register}.
 */
public record RegistrationResult(
        boolean success,
        int httpStatus,
        String serverKeyId,
        String hubKeyId,
        String hubPublicKeyBase64,
        ServerNodeInfo node,
        String message
) {
    public static RegistrationResult ok(
            int httpStatus,
            String serverKeyId,
            String hubKeyId,
            String hubPublicKeyBase64,
            ServerNodeInfo node,
            String message
    ) {
        return new RegistrationResult(true, httpStatus, serverKeyId, hubKeyId, hubPublicKeyBase64, node, message);
    }

    public static RegistrationResult failure(int httpStatus, String serverKeyId, String message) {
        return new RegistrationResult(false, httpStatus, serverKeyId, "", "", null, message == null ? "" : message);
    }
}
