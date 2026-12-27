package cn.yunqimc.sentinel.crypto;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Privacy-preserving IP address pseudonymizer with rotating 30-day HMAC-SHA256 epoch keys,
 * canonical IPv4/IPv6 byte normalization (unwrapping IPv4-mapped IPv6 {@code ::ffff:0:0/96} to IPv4),
 * RFC 5952 prefix normalization ({@code /24} IPv4, {@code /64} &amp; {@code /56} IPv6),
 * and explicit in-memory key shredding.
 */
public final class IpPseudonymizer implements AutoCloseable {
    /** Default key rotation epoch duration: 30 days. */
    public static final long DEFAULT_EPOCH_DURATION_SEC = 30L * 24L * 3600L;

    /** HMAC-SHA256 domain separation prefix for exact-IP pseudonymization. */
    public static final String IP_DOMAIN_PREFIX = "YS-IP-V1|";
    private static final byte[] IP_DOMAIN_BYTES = IP_DOMAIN_PREFIX.getBytes(StandardCharsets.UTF_8);

    /** HMAC-SHA256 domain separation prefix for subnet-prefix pseudonymization. */
    public static final String PREFIX_DOMAIN_PREFIX = "YS-IP-PREFIX-V1|";
    private static final byte[] PREFIX_DOMAIN_BYTES = PREFIX_DOMAIN_PREFIX.getBytes(StandardCharsets.UTF_8);

    private static final int KEY_BYTES = 32;

    /**
     * Structured pseudonymization output binding the token to its rotation epoch and coarse prefix.
     */
    public record PseudonymResult(
            long epochId,
            String ipTokenHex,
            String normalizedPrefix
    ) {}

    private static final class EpochKey {
        final long epochId;
        final byte[] keyBytes;

        EpochKey(long epochId, byte[] keyBytes) {
            this.epochId = epochId;
            this.keyBytes = keyBytes;
        }
    }

    private final Clock clock;
    private final long epochDurationSec;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final List<EpochKey> retiredKeys = new ArrayList<>();
    private EpochKey currentKey;
    private boolean closed;

    public IpPseudonymizer() {
        this(Clock.systemUTC(), DEFAULT_EPOCH_DURATION_SEC);
    }

    public IpPseudonymizer(Clock clock) {
        this(clock, DEFAULT_EPOCH_DURATION_SEC);
    }

    public IpPseudonymizer(Clock clock, long epochDurationSec) {
        this(clock, epochDurationSec, CryptoUtils.randomBytes(KEY_BYTES));
    }

    /**
     * Constructs an {@link IpPseudonymizer} initialized with a caller-supplied 32-byte epoch key
     * (copied defensively so caller arrays are independent).
     */
    public IpPseudonymizer(Clock clock, long epochDurationSec, byte[] initialEpochKey) {
        this.clock = Objects.requireNonNull(clock, "clock");
        if (epochDurationSec <= 0) {
            throw new IllegalArgumentException("epochDurationSec must be positive");
        }
        Objects.requireNonNull(initialEpochKey, "initialEpochKey");
        if (initialEpochKey.length < 16) {
            throw new IllegalArgumentException("initialEpochKey must be at least 16 bytes");
        }
        this.epochDurationSec = epochDurationSec;
        long initialEpoch = computeClockEpoch();
        this.currentKey = new EpochKey(initialEpoch, initialEpochKey.clone());
    }

    /**
     * Computes {@code HMAC-SHA256(K_epoch, "YS-IP-V1|" || canonicalIpBytes)} encoded as lowercase hex.
     * Automatically advances to a fresh key when the 30-day epoch rolls over.
     */
    public String pseudonymize(InetAddress address) {
        return CryptoUtils.toHex(pseudonymizeBytes(address));
    }

    /**
     * Parses a numeric IP literal (without DNS resolution) and pseudonymizes it.
     */
    public String pseudonymize(String ipLiteral) {
        return pseudonymize(parseIpLiteral(ipLiteral));
    }

    /**
     * Computes raw 32-byte {@code HMAC-SHA256(K_epoch, "YS-IP-V1|" || canonicalIpBytes)}.
     */
    public byte[] pseudonymizeBytes(InetAddress address) {
        byte[] canonical = canonicalIpBytes(address);
        byte[] input = concat(IP_DOMAIN_BYTES, canonical);
        ensureClockEpochCurrent();
        lock.readLock().lock();
        try {
            ensureNotClosed();
            return CryptoUtils.hmacSha256(currentKey.keyBytes, input);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Returns the epoch ID, IP pseudonym token, and coarse normalized prefix ({@code /24} v4, {@code /64} v6).
     */
    public PseudonymResult pseudonymizeWithEpoch(InetAddress address) {
        byte[] canonical = canonicalIpBytes(address);
        byte[] input = concat(IP_DOMAIN_BYTES, canonical);
        String prefix = normalizePrefixFromCanonical(canonical, 24, 64);
        ensureClockEpochCurrent();
        lock.readLock().lock();
        try {
            ensureNotClosed();
            String tokenHex = CryptoUtils.toHex(CryptoUtils.hmacSha256(currentKey.keyBytes, input));
            return new PseudonymResult(currentKey.epochId, tokenHex, prefix);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Pseudonymizes the coarse normalized prefix ({@code /24} IPv4 or {@code /64} IPv6) under the active epoch key.
     */
    public String pseudonymizePrefix(InetAddress address) {
        String prefix = normalizePrefix(address);
        byte[] input = concat(PREFIX_DOMAIN_BYTES, prefix.getBytes(StandardCharsets.UTF_8));
        ensureClockEpochCurrent();
        lock.readLock().lock();
        try {
            ensureNotClosed();
            return CryptoUtils.toHex(CryptoUtils.hmacSha256(currentKey.keyBytes, input));
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Rotates immediately to a new epoch with a newly generated 256-bit random key.
     * The previous key is moved to the retired key list until {@link #shredOldKeys()} is called.
     *
     * @return the new active epoch ID
     */
    public long rotateEpoch() {
        lock.writeLock().lock();
        try {
            ensureNotClosed();
            retiredKeys.add(currentKey);
            long nextEpoch = Math.max(currentKey.epochId + 1L, computeClockEpoch());
            currentKey = new EpochKey(nextEpoch, CryptoUtils.randomBytes(KEY_BYTES));
            return currentKey.epochId;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Zeroes every retired epoch key byte array in memory and removes all references to them.
     *
     * @return number of old keys zeroed and purged
     */
    public int shredOldKeys() {
        lock.writeLock().lock();
        try {
            int count = retiredKeys.size();
            for (EpochKey old : retiredKeys) {
                CryptoUtils.zeroize(old.keyBytes);
            }
            retiredKeys.clear();
            return count;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Zeroes both retired keys and the active epoch key in memory and marks this instance closed.
     */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            for (EpochKey old : retiredKeys) {
                CryptoUtils.zeroize(old.keyBytes);
            }
            retiredKeys.clear();
            if (currentKey != null) {
                CryptoUtils.zeroize(currentKey.keyBytes);
            }
            closed = true;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public long currentEpochId() {
        ensureClockEpochCurrent();
        lock.readLock().lock();
        try {
            ensureNotClosed();
            return currentKey.epochId;
        } finally {
            lock.readLock().unlock();
        }
    }

    public int retainedOldKeyCount() {
        lock.readLock().lock();
        try {
            return retiredKeys.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Package-private test hook exposing the exact backing array of the active key so tests can
     * verify physical in-memory zeroization after {@link #rotateEpoch()} and {@link #shredOldKeys()}.
     */
    byte[] activeKeyBytesForTest() {
        lock.readLock().lock();
        try {
            return currentKey.keyBytes;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Returns canonical IP bytes: {@code byte[4]} for IPv4 or IPv4-mapped IPv6 ({@code ::ffff:0:0/96}),
     * and {@code byte[16]} for native IPv6.
     */
    public static byte[] canonicalIpBytes(InetAddress address) {
        Objects.requireNonNull(address, "address");
        byte[] raw = address.getAddress();
        if (raw.length == 4) {
            return raw;
        }
        if (raw.length == 16) {
            if (isIpv4MappedIpv6(raw)) {
                return Arrays.copyOfRange(raw, 12, 16);
            }
            return raw;
        }
        throw new IllegalArgumentException("Unexpected InetAddress length: " + raw.length);
    }

    public static byte[] canonicalIpBytes(String ipLiteral) {
        return canonicalIpBytes(parseIpLiteral(ipLiteral));
    }

    /**
     * Normalizes an address to a coarse subnet prefix: {@code /24} for IPv4 (and IPv4-mapped IPv6),
     * {@code /64} for native IPv6 (formatted per RFC 5952).
     */
    public static String normalizePrefix(InetAddress address) {
        return normalizePrefixFromCanonical(canonicalIpBytes(address), 24, 64);
    }

    public static String normalizePrefix(String ipLiteral) {
        return normalizePrefix(parseIpLiteral(ipLiteral));
    }

    /**
     * Normalizes an IPv6 address to a {@code /56} residential allocation prefix (RFC 5952),
     * or {@code /24} for IPv4 / IPv4-mapped IPv6 addresses.
     */
    public static String normalizePrefix56(InetAddress address) {
        return normalizePrefixFromCanonical(canonicalIpBytes(address), 24, 56);
    }

    public static String normalizePrefix56(String ipLiteral) {
        return normalizePrefix56(parseIpLiteral(ipLiteral));
    }

    /**
     * Parses a numeric IPv4 or IPv6 literal string (optionally bracketed and/or with a {@code %zone} suffix)
     * strictly in memory using {@link InetAddress#getByAddress(byte[])}, without ever performing a DNS lookup.
     */
    public static InetAddress parseIpLiteral(String ipLiteral) {
        if (ipLiteral == null || ipLiteral.isBlank()) {
            throw new IllegalArgumentException("IP address literal must not be blank");
        }
        String s = ipLiteral.trim();
        boolean bracketed = false;
        if (s.startsWith("[") || s.endsWith("]")) {
            if (!s.startsWith("[") || !s.endsWith("]") || s.length() < 3) {
                throw new IllegalArgumentException("Malformed bracketed IP literal: " + ipLiteral);
            }
            s = s.substring(1, s.length() - 1);
            bracketed = true;
        }
        int zoneIdx = s.indexOf('%');
        if (zoneIdx >= 0) {
            if (zoneIdx == 0 || zoneIdx == s.length() - 1) {
                throw new IllegalArgumentException("Malformed IPv6 zone identifier: " + ipLiteral);
            }
            s = s.substring(0, zoneIdx);
            if (s.indexOf(':') < 0) {
                throw new IllegalArgumentException("Zone identifier is only valid for IPv6 literals: " + ipLiteral);
            }
        }
        if (s.isEmpty()) {
            throw new IllegalArgumentException("IP address literal must not be blank");
        }
        boolean hasColon = s.indexOf(':') >= 0;
        if (bracketed && !hasColon) {
            throw new IllegalArgumentException("Bracketed notation is only valid for IPv6 literals: " + ipLiteral);
        }
        byte[] bytes = hasColon ? parseIpv6Bytes(s) : parseIpv4Bytes(s);
        if (bytes == null) {
            throw new IllegalArgumentException("Not a valid numeric IPv4/IPv6 literal (DNS names disallowed): " + ipLiteral);
        }
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Invalid IP literal: " + ipLiteral, e);
        }
    }

    private void ensureClockEpochCurrent() {
        long targetEpoch = computeClockEpoch();
        lock.readLock().lock();
        boolean needsRotation;
        try {
            ensureNotClosed();
            needsRotation = targetEpoch > currentKey.epochId;
        } finally {
            lock.readLock().unlock();
        }
        if (needsRotation) {
            lock.writeLock().lock();
            try {
                ensureNotClosed();
                if (targetEpoch > currentKey.epochId) {
                    retiredKeys.add(currentKey);
                    currentKey = new EpochKey(targetEpoch, CryptoUtils.randomBytes(KEY_BYTES));
                }
            } finally {
                lock.writeLock().unlock();
            }
        }
    }

    private long computeClockEpoch() {
        long nowSec = clock.instant().getEpochSecond();
        return Math.floorDiv(nowSec, epochDurationSec);
    }

    private void ensureNotClosed() {
        if (closed) {
            throw new IllegalStateException("IpPseudonymizer has been closed and all keys shredded");
        }
    }

    private static boolean isIpv4MappedIpv6(byte[] bytes16) {
        for (int i = 0; i < 10; i++) {
            if (bytes16[i] != 0) {
                return false;
            }
        }
        return (bytes16[10] == (byte) 0xFF) && (bytes16[11] == (byte) 0xFF);
    }

    private static String normalizePrefixFromCanonical(byte[] canonical, int ipv4Bits, int ipv6Bits) {
        if (canonical.length == 4) {
            byte[] masked = applyMask(canonical, ipv4Bits);
            return (masked[0] & 0xFF) + "."
                    + (masked[1] & 0xFF) + "."
                    + (masked[2] & 0xFF) + "."
                    + (masked[3] & 0xFF) + "/" + ipv4Bits;
        }
        byte[] masked = applyMask(canonical, ipv6Bits);
        return formatIpv6Rfc5952(masked) + "/" + ipv6Bits;
    }

    private static byte[] applyMask(byte[] bytes, int prefixBits) {
        int maxBits = bytes.length * 8;
        if (prefixBits < 0 || prefixBits > maxBits) {
            throw new IllegalArgumentException("Invalid prefix length " + prefixBits + " for " + maxBits + "-bit IP");
        }
        byte[] masked = new byte[bytes.length];
        int fullBytes = prefixBits / 8;
        int remBits = prefixBits % 8;
        System.arraycopy(bytes, 0, masked, 0, fullBytes);
        if (remBits > 0) {
            int mask = 0xFF << (8 - remBits);
            masked[fullBytes] = (byte) (bytes[fullBytes] & mask);
        }
        return masked;
    }

    /**
     * Formats 16 IPv6 bytes in canonical RFC 5952 lowercase compressed notation.
     */
    static String formatIpv6Rfc5952(byte[] bytes16) {
        int[] hextets = new int[8];
        for (int i = 0; i < 8; i++) {
            hextets[i] = ((bytes16[2 * i] & 0xFF) << 8) | (bytes16[2 * i + 1] & 0xFF);
        }

        // Find longest run of >= 2 consecutive zero hextets (first run wins ties per RFC 5952 §4.2.3).
        int bestStart = -1;
        int bestLen = 0;
        int curStart = -1;
        int curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (hextets[i] == 0) {
                if (curStart < 0) {
                    curStart = i;
                    curLen = 1;
                } else {
                    curLen++;
                }
                if (curLen > bestLen && curLen >= 2) {
                    bestStart = curStart;
                    bestLen = curLen;
                }
            } else {
                curStart = -1;
                curLen = 0;
            }
        }

        StringBuilder sb = new StringBuilder(39);
        int i = 0;
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen;
                continue;
            }
            if (i > 0 && i != bestStart + bestLen) {
                sb.append(':');
            }
            sb.append(Integer.toHexString(hextets[i]));
            i++;
        }
        return sb.toString();
    }

    /**
     * Strict pure-Java dotted-quad IPv4 literal parser returning 4 network-order bytes,
     * or {@code null} if invalid (rejects leading zeros, non-ASCII digits, and shorthands).
     */
    private static byte[] parseIpv4Bytes(String s) {
        if (s == null || s.length() < 7 || s.length() > 15) {
            return null;
        }
        byte[] out = new byte[4];
        int octetIndex = 0;
        int partStart = 0;
        int len = s.length();
        for (int i = 0; i <= len; i++) {
            if (i == len || s.charAt(i) == '.') {
                if (octetIndex >= 4) {
                    return null;
                }
                int partLen = i - partStart;
                if (partLen == 0 || partLen > 3) {
                    return null;
                }
                if (partLen > 1 && s.charAt(partStart) == '0') {
                    return null;
                }
                int value = 0;
                for (int j = partStart; j < i; j++) {
                    char c = s.charAt(j);
                    if (c < '0' || c > '9') {
                        return null;
                    }
                    value = value * 10 + (c - '0');
                }
                if (value > 255) {
                    return null;
                }
                out[octetIndex++] = (byte) value;
                partStart = i + 1;
            }
        }
        return octetIndex == 4 ? out : null;
    }

    /**
     * Strict pure-Java IPv6 literal parser supporting {@code ::} zero compression and
     * embedded IPv4 dotted-quad tails (e.g., {@code ::ffff:a.b.c.d}, {@code 64:ff9b::a.b.c.d}),
     * returning 16 network-order bytes or {@code null} if invalid.
     */
    private static byte[] parseIpv6Bytes(String s) {
        if (s == null || s.length() < 2 || s.indexOf(':') < 0 || s.contains(":::")) {
            return null;
        }

        byte[] embeddedIpv4 = null;
        String hextetPart = s;
        int dotIdx = s.indexOf('.');
        if (dotIdx >= 0) {
            int lastColon = s.lastIndexOf(':');
            if (lastColon <= 0 || dotIdx < lastColon) {
                return null;
            }
            embeddedIpv4 = parseIpv4Bytes(s.substring(lastColon + 1));
            if (embeddedIpv4 == null) {
                return null;
            }
            if (s.charAt(lastColon - 1) == ':') {
                // Preceded by "::", keep the trailing "::" in hextetPart.
                hextetPart = s.substring(0, lastColon + 1);
            } else {
                hextetPart = s.substring(0, lastColon);
            }
        }

        int targetHextets = (embeddedIpv4 != null) ? 6 : 8;
        int doubleColon = hextetPart.indexOf("::");
        int[] leftGroups;
        int[] rightGroups;
        if (doubleColon >= 0) {
            if (hextetPart.indexOf("::", doubleColon + 2) >= 0) {
                return null;
            }
            String leftStr = hextetPart.substring(0, doubleColon);
            String rightStr = hextetPart.substring(doubleColon + 2);
            leftGroups = parseHextetList(leftStr);
            rightGroups = parseHextetList(rightStr);
            if (leftGroups == null || rightGroups == null) {
                return null;
            }
            if (leftGroups.length + rightGroups.length >= targetHextets) {
                return null;
            }
        } else {
            leftGroups = parseHextetList(hextetPart);
            if (leftGroups == null || leftGroups.length != targetHextets) {
                return null;
            }
            rightGroups = new int[0];
        }

        byte[] out = new byte[16];
        int pos = 0;
        for (int g : leftGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        int zeroGroups = targetHextets - leftGroups.length - rightGroups.length;
        pos += zeroGroups * 2;
        for (int g : rightGroups) {
            out[pos++] = (byte) ((g >>> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        if (embeddedIpv4 != null) {
            System.arraycopy(embeddedIpv4, 0, out, 12, 4);
        }
        return out;
    }

    private static int[] parseHextetList(String part) {
        if (part.isEmpty()) {
            return new int[0];
        }
        if (part.charAt(0) == ':' || part.charAt(part.length() - 1) == ':') {
            return null;
        }
        int count = 1;
        for (int i = 0; i < part.length(); i++) {
            if (part.charAt(i) == ':') {
                count++;
                if (count > 8) {
                    return null;
                }
            }
        }
        int[] groups = new int[count];
        int groupIdx = 0;
        int start = 0;
        int len = part.length();
        for (int i = 0; i <= len; i++) {
            if (i == len || part.charAt(i) == ':') {
                int segLen = i - start;
                if (segLen == 0 || segLen > 4) {
                    return null;
                }
                int val = 0;
                for (int j = start; j < i; j++) {
                    int digit = hexDigit(part.charAt(j));
                    if (digit < 0) {
                        return null;
                    }
                    val = (val << 4) | digit;
                }
                groups[groupIdx++] = val;
                start = i + 1;
            }
        }
        return groups;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return 10 + (c - 'a');
        }
        if (c >= 'A' && c <= 'F') {
            return 10 + (c - 'A');
        }
        return -1;
    }

    private static byte[] concat(byte[] prefix, byte[] body) {
        byte[] out = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, out, 0, prefix.length);
        System.arraycopy(body, 0, out, prefix.length, body.length);
        return out;
    }
}
