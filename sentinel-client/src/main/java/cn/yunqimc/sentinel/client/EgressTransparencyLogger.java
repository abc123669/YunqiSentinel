package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Opt-in outbound transparency audit logger writing structured JSONL records to
 * {@code <dataDir>/egress-audit.jsonl} with automatic bounded rotation ({@code .1}).
 *
 * <p>Designed so proprietary and commercial server owners can inspect 100% of data leaving their
 * server while guaranteeing that secrets, private keys, and enrollment/auth tokens are scrubbed
 * from {@code payloadPreview}.
 */
public final class EgressTransparencyLogger {
    private static final Logger LOG = LoggerFactory.getLogger(EgressTransparencyLogger.class);

    public static final String AUDIT_FILE_NAME = "egress-audit.jsonl";
    public static final long DEFAULT_MAX_FILE_BYTES = 10L * 1024L * 1024L; // 10 MiB
    public static final int DEFAULT_MAX_PREVIEW_CHARS = 1024;
    private static final String REDACTED = "[REDACTED]";

    private static final Set<String> SENSITIVE_KEYS = Set.of(
            "privatekey",
            "private_key",
            "passphrase",
            "password",
            "secret",
            "enrollmenttoken",
            "enrollment_token",
            "appealtoken",
            "appeal_token",
            "apikey",
            "api_key",
            "authorization",
            "accesstoken",
            "access_token",
            "refreshtoken",
            "refresh_token",
            "admintoken",
            "admin_token",
            "bearertoken",
            "bearer_token",
            "authtoken",
            "auth_token",
            "credential",
            "credentials",
            "encryptedprivatekeybase64url"
    );

    private static final Pattern PEM_PRIVATE_KEY_PATTERN = Pattern.compile(
            "-----BEGIN [^-]*PRIVATE KEY-----[\\s\\S]*?-----END [^-]*PRIVATE KEY-----",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern BEARER_PATTERN = Pattern.compile(
            "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]+"
    );

    private static final Pattern SENSITIVE_QUERY_PARAM_PATTERN = Pattern.compile(
            "(?i)([?&](?:token|secret|password|passphrase|apikey|api_key|enrollmentToken|appealToken|auth)=)([^&#]*)"
    );

    /**
     * Single JSONL entry written to {@code egress-audit.jsonl}.
     */
    public record EgressRecord(
            String timestampUtc,
            String method,
            String path,
            String consentTier,
            String bodySha256,
            long bodyBytes,
            int httpStatus,
            String payloadPreview
    ) {}

    private final Path dataDir;
    private final Path auditFile;
    private final Path rotatedFile;
    private final long maxFileBytes;
    private final int maxPreviewChars;
    private final Clock clock;
    private final Object writeLock = new Object();
    private volatile boolean enabled;

    public EgressTransparencyLogger(Path dataDir, boolean enabled) {
        this(dataDir, enabled, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_PREVIEW_CHARS, Clock.systemUTC());
    }

    public EgressTransparencyLogger(Path dataDir, boolean enabled, long maxFileBytes, int maxPreviewChars) {
        this(dataDir, enabled, maxFileBytes, maxPreviewChars, Clock.systemUTC());
    }

    public EgressTransparencyLogger(
            Path dataDir,
            boolean enabled,
            long maxFileBytes,
            int maxPreviewChars,
            Clock clock
    ) {
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
        if (maxFileBytes <= 0) {
            throw new IllegalArgumentException("maxFileBytes must be positive: " + maxFileBytes);
        }
        if (maxPreviewChars < 0) {
            throw new IllegalArgumentException("maxPreviewChars must be >= 0: " + maxPreviewChars);
        }
        this.auditFile = dataDir.resolve(AUDIT_FILE_NAME);
        this.rotatedFile = dataDir.resolve(AUDIT_FILE_NAME + ".1");
        this.enabled = enabled;
        this.maxFileBytes = maxFileBytes;
        this.maxPreviewChars = maxPreviewChars;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Path auditFilePath() {
        return auditFile;
    }

    public Path rotatedFilePath() {
        return rotatedFile;
    }

    public long maxFileBytes() {
        return maxFileBytes;
    }

    /**
     * Records an outbound HTTP request with raw body bytes. No-op when disabled.
     */
    public void log(
            String method,
            String path,
            ConsentTier consentTier,
            byte[] requestBody,
            int httpStatus
    ) {
        if (!enabled) {
            return;
        }
        byte[] safeBody = (requestBody == null) ? new byte[0] : requestBody;
        String sha256 = CryptoUtils.sha256Hex(safeBody);
        String rawText = (safeBody.length == 0) ? "" : new String(safeBody, StandardCharsets.UTF_8);
        log(method, path, consentTier, sha256, safeBody.length, httpStatus, rawText);
    }

    /**
     * Records an outbound HTTP request with pre-computed digest and payload text. No-op when disabled.
     */
    public void log(
            String method,
            String path,
            ConsentTier consentTier,
            String bodySha256,
            long bodyBytes,
            int httpStatus,
            String rawPayload
    ) {
        if (!enabled) {
            return;
        }
        String timestampUtc = DateTimeFormatter.ISO_INSTANT.format(clock.instant());
        String safeMethod = (method == null) ? "" : method.trim().toUpperCase(Locale.ROOT);
        String safePath = sanitizePath(path);
        String tierName = (consentTier == null) ? ConsentTier.TIER_0_LOCAL_ONLY.name() : consentTier.name();
        String safeSha = (bodySha256 == null) ? CryptoUtils.EMPTY_SHA256_HEX : bodySha256.toLowerCase(Locale.ROOT);
        String preview = sanitizeAndTruncatePayload(rawPayload, maxPreviewChars);

        EgressRecord record = new EgressRecord(
                timestampUtc,
                safeMethod,
                safePath,
                tierName,
                safeSha,
                Math.max(0L, bodyBytes),
                httpStatus,
                preview
        );
        byte[] lineBytes = (SentinelGson.compact().toJson(record) + "\n").getBytes(StandardCharsets.UTF_8);

        synchronized (writeLock) {
            if (!enabled) {
                return;
            }
            try {
                Files.createDirectories(dataDir);
                rotateIfNeededLocked(lineBytes.length);
                Files.write(
                        auditFile,
                        lineBytes,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.APPEND,
                        StandardOpenOption.WRITE
                );
            } catch (IOException e) {
                LOG.warn("Failed to write egress transparency audit log to {}", auditFile, e);
            }
        }
    }

    /**
     * Reads up to {@code maxLines} most recent records from the active audit log file.
     */
    public List<EgressRecord> readRecent(int maxLines) {
        if (maxLines <= 0) {
            return List.of();
        }
        synchronized (writeLock) {
            if (!Files.exists(auditFile)) {
                return List.of();
            }
            try {
                List<String> lines = Files.readAllLines(auditFile, StandardCharsets.UTF_8);
                int start = Math.max(0, lines.size() - maxLines);
                List<EgressRecord> result = new ArrayList<>(lines.size() - start);
                for (int i = start; i < lines.size(); i++) {
                    String line = lines.get(i).trim();
                    if (line.isEmpty()) {
                        continue;
                    }
                    try {
                        EgressRecord rec = SentinelGson.compact().fromJson(line, EgressRecord.class);
                        if (rec != null) {
                            result.add(rec);
                        }
                    } catch (JsonSyntaxException ignored) {
                        // Skip truncated/corrupt lines defensively
                    }
                }
                return List.copyOf(result);
            } catch (IOException e) {
                LOG.warn("Failed to read egress transparency audit log from {}", auditFile, e);
                return List.of();
            }
        }
    }

    private void rotateIfNeededLocked(int incomingBytes) throws IOException {
        if (!Files.exists(auditFile)) {
            return;
        }
        long currentSize = Files.size(auditFile);
        if (currentSize > 0 && currentSize + incomingBytes > maxFileBytes) {
            try {
                Files.move(auditFile, rotatedFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(auditFile, rotatedFile, StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }

    static String sanitizePath(String path) {
        if (path == null || path.isEmpty()) {
            return "";
        }
        return SENSITIVE_QUERY_PARAM_PATTERN.matcher(path).replaceAll("$1" + REDACTED);
    }

    static String sanitizeAndTruncatePayload(String rawPayload, int maxChars) {
        if (rawPayload == null || rawPayload.isEmpty() || maxChars == 0) {
            return "";
        }
        String sanitized = sanitizePayload(rawPayload);
        return truncateSafely(sanitized, maxChars);
    }

    static String sanitizePayload(String rawPayload) {
        String trimmed = rawPayload.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        if ((trimmed.startsWith("{") && trimmed.endsWith("}"))
                || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
            try {
                JsonElement parsed = JsonParser.parseString(trimmed);
                JsonElement scrubbed = scrubJsonElement(parsed);
                return SentinelGson.compact().toJson(scrubbed);
            } catch (JsonSyntaxException ignored) {
                // Fall through to text scrubbing
            }
        }
        return scrubRawText(trimmed);
    }

    private static JsonElement scrubJsonElement(JsonElement element) {
        if (element == null || element.isJsonNull()) {
            return element;
        }
        if (element.isJsonObject()) {
            JsonObject in = element.getAsJsonObject();
            JsonObject out = new JsonObject();
            for (Map.Entry<String, JsonElement> entry : in.entrySet()) {
                String key = entry.getKey();
                if (isSensitiveKey(key)) {
                    out.addProperty(key, REDACTED);
                } else {
                    out.add(key, scrubJsonElement(entry.getValue()));
                }
            }
            return out;
        }
        if (element.isJsonArray()) {
            JsonArray in = element.getAsJsonArray();
            JsonArray out = new JsonArray(in.size());
            for (JsonElement item : in) {
                out.add(scrubJsonElement(item));
            }
            return out;
        }
        if (element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()) {
            String value = element.getAsString();
            String scrubbed = scrubRawText(value);
            return scrubbed.equals(value) ? element : new JsonPrimitive(scrubbed);
        }
        return element;
    }

    private static boolean isSensitiveKey(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        String lower = key.toLowerCase(Locale.ROOT);
        if (SENSITIVE_KEYS.contains(lower)) {
            return true;
        }
        return lower.contains("privatekey")
                || lower.contains("private_key")
                || lower.contains("passphrase")
                || lower.contains("password")
                || lower.contains("secret")
                || lower.contains("apikey")
                || lower.contains("api_key");
    }

    private static String scrubRawText(String text) {
        String out = PEM_PRIVATE_KEY_PATTERN.matcher(text).replaceAll(REDACTED);
        out = BEARER_PATTERN.matcher(out).replaceAll("Bearer " + REDACTED);
        return out;
    }

    private static String truncateSafely(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return text;
        }
        if (maxChars <= 3) {
            return text.substring(0, maxChars);
        }
        int cut = maxChars - 3;
        // Avoid splitting a UTF-16 surrogate pair
        if (cut > 0 && Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        return text.substring(0, cut) + "...";
    }
}
