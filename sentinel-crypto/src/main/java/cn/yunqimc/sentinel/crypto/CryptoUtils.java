package cn.yunqimc.sentinel.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Low-level pure-JDK 21 cryptographic primitives for YunqiSentinel:
 * SHA-256, RFC 9162 domain-separated Merkle hashing, HMAC-SHA256, Base64URL,
 * constant-time comparison, and secure random nonces.
 */
public final class CryptoUtils {
    /** RFC 9162 Section 2.1 leaf node domain separation prefix. */
    public static final byte MERKLE_LEAF_PREFIX = 0x00;

    /** RFC 9162 Section 2.1 interior node domain separation prefix. */
    public static final byte MERKLE_NODE_PREFIX = 0x01;

    private static final HexFormat HEX = HexFormat.of();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder B64URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DECODER = Base64.getUrlDecoder();

    private static final ThreadLocal<MessageDigest> SHA256_LOCAL = ThreadLocal.withInitial(() -> {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("SHA-256 algorithm unavailable in JDK", e);
        }
    });

    /** SHA-256 digest of empty byte array (RFC 9162 MTH({})). */
    public static final byte[] EMPTY_SHA256 = sha256(new byte[0]);

    /** Lowercase hex SHA-256 digest of empty byte array. */
    public static final String EMPTY_SHA256_HEX = toHex(EMPTY_SHA256);

    private CryptoUtils() {}

    public static byte[] sha256(byte[] data) {
        Objects.requireNonNull(data, "data");
        MessageDigest md = SHA256_LOCAL.get();
        md.reset();
        return md.digest(data);
    }

    public static byte[] sha256(String utf8) {
        Objects.requireNonNull(utf8, "utf8");
        return sha256(utf8.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(byte[] data) {
        return toHex(sha256(data));
    }

    public static String sha256Hex(String utf8) {
        Objects.requireNonNull(utf8, "utf8");
        return toHex(sha256(utf8.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * RFC 9162 Section 2.1 leaf hash: {@code SHA-256(0x00 || data)}.
     */
    public static byte[] merkleLeaf(byte[] data) {
        Objects.requireNonNull(data, "data");
        MessageDigest md = SHA256_LOCAL.get();
        md.reset();
        md.update(MERKLE_LEAF_PREFIX);
        md.update(data);
        return md.digest();
    }

    /**
     * RFC 9162 Section 2.1 interior node hash: {@code SHA-256(0x01 || left || right)}.
     */
    public static byte[] merkleNode(byte[] left, byte[] right) {
        Objects.requireNonNull(left, "left");
        Objects.requireNonNull(right, "right");
        MessageDigest md = SHA256_LOCAL.get();
        md.reset();
        md.update(MERKLE_NODE_PREFIX);
        md.update(left);
        md.update(right);
        return md.digest();
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(data, "data");
        if (key.length == 0) {
            throw new IllegalArgumentException("HMAC key must not be empty");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to compute HMAC-SHA256", e);
        }
    }

    public static String base64UrlEncode(byte[] data) {
        Objects.requireNonNull(data, "data");
        return B64URL_ENCODER.encodeToString(data);
    }

    public static byte[] base64UrlDecode(String encoded) {
        Objects.requireNonNull(encoded, "encoded");
        return B64URL_DECODER.decode(encoded);
    }

    public static String toHex(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        return HEX.formatHex(bytes);
    }

    public static byte[] fromHex(String hex) {
        Objects.requireNonNull(hex, "hex");
        return HEX.parseHex(hex);
    }

    /**
     * Constant-time byte-array equality check. Returns {@code false} if either input is {@code null}.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a, b);
    }

    /**
     * Constant-time UTF-8 string equality check. Returns {@code false} if either input is {@code null}.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static byte[] randomBytes(int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("length must be positive: " + length);
        }
        byte[] buf = new byte[length];
        SECURE_RANDOM.nextBytes(buf);
        return buf;
    }

    public static String randomNonceBase64Url(int bytes) {
        return base64UrlEncode(randomBytes(bytes));
    }

    public static void zeroize(byte[] buffer) {
        if (buffer != null) {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    public static void zeroize(char[] buffer) {
        if (buffer != null) {
            Arrays.fill(buffer, '\0');
        }
    }
}
