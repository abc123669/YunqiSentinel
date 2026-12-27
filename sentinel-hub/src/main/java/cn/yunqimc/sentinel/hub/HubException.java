package cn.yunqimc.sentinel.hub;

import java.util.Map;

/**
 * Typed HTTP status exception mapped cleanly to structured JSON error responses by {@link SentinelHubServer}.
 */
public final class HubException extends RuntimeException {
    private final int statusCode;
    private final Map<String, Object> extraFields;

    public HubException(int statusCode, String message) {
        this(statusCode, message, Map.of());
    }

    public HubException(int statusCode, String message, Map<String, Object> extraFields) {
        super(message);
        this.statusCode = statusCode;
        this.extraFields = extraFields == null ? Map.of() : Map.copyOf(extraFields);
    }

    public int statusCode() {
        return statusCode;
    }

    public Map<String, Object> extraFields() {
        return extraFields;
    }

    public static HubException badRequest(String message) {
        return new HubException(400, message);
    }

    public static HubException badRequest(String message, Map<String, Object> extra) {
        return new HubException(400, message, extra);
    }

    public static HubException unauthorized(String message) {
        return new HubException(401, message);
    }

    public static HubException forbidden(String message) {
        return new HubException(403, message);
    }

    public static HubException notFound(String message) {
        return new HubException(404, message);
    }

    public static HubException conflict(String message) {
        return new HubException(409, message);
    }

    public static HubException tooManyRequests(String message) {
        return new HubException(429, message);
    }
}
