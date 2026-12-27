package cn.yunqimc.sentinel.crypto;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical HTTP request signer and verifier for YunqiSentinel server-to-hub authentication.
 *
 * <p>Canonical request string:
 * <pre>{@code
 * YUNQISENTINEL-REQ-V1\n<METHOD>\n<PATH>\n<KEY_ID>\n<TIMESTAMP_SEC>\n<NONCE>\n<BODY_SHA256_HEX>
 * }</pre>
 */
public final class RequestSigner {
    public static final String REQUEST_DOMAIN = "YUNQISENTINEL-REQ-V1";

    public static final String HEADER_KEY_ID = "X-YS-KeyId";
    public static final String HEADER_TIMESTAMP = "X-YS-Timestamp";
    public static final String HEADER_NONCE = "X-YS-Nonce";
    public static final String HEADER_BODY_SHA256 = "X-YS-Body-SHA256";
    public static final String HEADER_SIGNATURE = "X-YS-Signature";

    public static final int DEFAULT_NONCE_BYTES = 16;

    private RequestSigner() {}

    /**
     * Signed authentication headers produced for a single HTTP request.
     */
    public record SignedHeaders(
            String keyId,
            long timestampSec,
            String nonce,
            String bodySha256Hex,
            String signature
    ) {
        public Map<String, String> toHeaderMap() {
            Map<String, String> headers = new LinkedHashMap<>(8);
            headers.put(HEADER_KEY_ID, keyId);
            headers.put(HEADER_TIMESTAMP, Long.toString(timestampSec));
            headers.put(HEADER_NONCE, nonce);
            headers.put(HEADER_BODY_SHA256, bodySha256Hex);
            headers.put(HEADER_SIGNATURE, signature);
            return Collections.unmodifiableMap(headers);
        }

        /**
         * Extracts {@link SignedHeaders} from an HTTP header map using case-insensitive header name matching.
         * Returns {@code null} if any required header is missing or {@code X-YS-Timestamp} is not a valid integer.
         */
        public static SignedHeaders fromHeaderMap(Map<String, String> headers) {
            if (headers == null || headers.isEmpty()) {
                return null;
            }
            String keyId = findHeaderIgnoreCase(headers, HEADER_KEY_ID);
            String tsRaw = findHeaderIgnoreCase(headers, HEADER_TIMESTAMP);
            String nonce = findHeaderIgnoreCase(headers, HEADER_NONCE);
            String bodySha = findHeaderIgnoreCase(headers, HEADER_BODY_SHA256);
            String sig = findHeaderIgnoreCase(headers, HEADER_SIGNATURE);
            if (isBlank(keyId) || isBlank(tsRaw) || isBlank(nonce) || isBlank(bodySha) || isBlank(sig)) {
                return null;
            }
            long ts;
            try {
                ts = Long.parseLong(tsRaw.trim());
            } catch (NumberFormatException e) {
                return null;
            }
            return new SignedHeaders(keyId.trim(), ts, nonce.trim(), bodySha.trim().toLowerCase(Locale.ROOT), sig.trim());
        }

        private static String findHeaderIgnoreCase(Map<String, String> headers, String target) {
            String direct = headers.get(target);
            if (direct != null) {
                return direct;
            }
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(target)) {
                    return entry.getValue();
                }
            }
            return null;
        }

        private static boolean isBlank(String s) {
            return s == null || s.isBlank();
        }
    }

    /**
     * Builds the exact canonical request string signed by Ed25519.
     */
    public static String buildCanonicalRequest(
            String method,
            String path,
            String keyId,
            long timestampSec,
            String nonce,
            String bodySha256Hex
    ) {
        String normMethod = requireSingleLine(method, "method").toUpperCase(Locale.ROOT);
        String normPath = requireSingleLine(path, "path");
        String normKeyId = requireSingleLine(keyId, "keyId");
        String normNonce = requireSingleLine(nonce, "nonce");
        String normBodySha = requireSingleLine(bodySha256Hex, "bodySha256Hex").toLowerCase(Locale.ROOT);

        return REQUEST_DOMAIN + "\n"
                + normMethod + "\n"
                + normPath + "\n"
                + normKeyId + "\n"
                + timestampSec + "\n"
                + normNonce + "\n"
                + normBodySha;
    }

    /**
     * Signs an HTTP request using the current UTC epoch second and a fresh 128-bit random nonce.
     */
    public static SignedHeaders signRequest(
            PrivateKey privateKey,
            String keyId,
            String method,
            String path,
            byte[] body
    ) {
        return signRequest(privateKey, keyId, method, path, body, Instant.now().getEpochSecond());
    }

    /**
     * Signs an HTTP request with a specified epoch timestamp and a fresh 128-bit random nonce.
     */
    public static SignedHeaders signRequest(
            PrivateKey privateKey,
            String keyId,
            String method,
            String path,
            byte[] body,
            long timestampSec
    ) {
        String nonce = CryptoUtils.randomNonceBase64Url(DEFAULT_NONCE_BYTES);
        return signRequest(privateKey, keyId, method, path, body, timestampSec, nonce);
    }

    /**
     * Signs an HTTP request with explicit timestamp and nonce (useful for deterministic vectors/tests).
     */
    public static SignedHeaders signRequest(
            PrivateKey privateKey,
            String keyId,
            String method,
            String path,
            byte[] body,
            long timestampSec,
            String nonce
    ) {
        Objects.requireNonNull(privateKey, "privateKey");
        byte[] safeBody = (body == null) ? new byte[0] : body;
        String bodySha256Hex = CryptoUtils.sha256Hex(safeBody);
        String canonical = buildCanonicalRequest(method, path, keyId, timestampSec, nonce, bodySha256Hex);
        String signature = Ed25519KeyManager.sign(
                privateKey,
                REQUEST_DOMAIN,
                canonical.getBytes(StandardCharsets.UTF_8)
        );
        return new SignedHeaders(keyId, timestampSec, nonce, bodySha256Hex, signature);
    }

    /**
     * Verifies both the body SHA-256 digest and the Ed25519 signature over the canonical request string
     * (without timestamp skew or replay checks; use {@link ReplayGuard} for full server-side verification).
     */
    public static boolean verifySignature(
            PublicKey publicKey,
            String method,
            String path,
            byte[] body,
            SignedHeaders headers
    ) {
        if (publicKey == null || headers == null) {
            return false;
        }
        byte[] safeBody = (body == null) ? new byte[0] : body;
        String actualBodySha = CryptoUtils.sha256Hex(safeBody);
        if (headers.bodySha256Hex() == null
                || !CryptoUtils.constantTimeEquals(actualBodySha, headers.bodySha256Hex().toLowerCase(Locale.ROOT))) {
            return false;
        }
        String canonical;
        try {
            canonical = buildCanonicalRequest(
                    method,
                    path,
                    headers.keyId(),
                    headers.timestampSec(),
                    headers.nonce(),
                    actualBodySha
            );
        } catch (IllegalArgumentException | NullPointerException e) {
            return false;
        }
        return Ed25519KeyManager.verify(
                publicKey,
                REQUEST_DOMAIN,
                canonical.getBytes(StandardCharsets.UTF_8),
                headers.signature()
        );
    }

    static String requireSingleLine(String value, String fieldName) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be null or empty");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\n' || c == '\r' || c == '\0') {
                throw new IllegalArgumentException(fieldName + " must not contain CR, LF, or NUL");
            }
        }
        return value;
    }
}
