package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Pure, zero-DNS IPv4/IPv6 literal parsing, IPv4-mapped IPv6 canonicalization,
 * unsigned 32-bit and 128-bit CIDR/range arithmetic, bogon/private/CGNAT classification,
 * and RFC 5952 prefix normalization.
 */
public final class IpAddressUtil {

    /**
     * Exact unsigned IPv4 CIDR block.
     */
    public record Ipv4Cidr(int network, int prefixLength) {
        public Ipv4Cidr {
            if (prefixLength < 0 || prefixLength > 32) {
                throw new IllegalArgumentException("Invalid IPv4 prefix length: " + prefixLength);
            }
            network = maskIpv4(network, prefixLength);
        }

        public long startUnsigned() {
            return Integer.toUnsignedLong(network);
        }

        public long endUnsigned() {
            return ipv4RangeEndUnsigned(network, prefixLength);
        }

        public int startInt() {
            return network;
        }

        public int endInt() {
            return (int) endUnsigned();
        }

        @Override
        public String toString() {
            return formatIpv4(network) + "/" + prefixLength;
        }
    }

    /**
     * Exact unsigned IPv6 CIDR block represented as two unsigned 64-bit halves (hi, lo).
     */
    public record Ipv6Cidr(long networkHi, long networkLo, int prefixLength) {
        public Ipv6Cidr {
            if (prefixLength < 0 || prefixLength > 128) {
                throw new IllegalArgumentException("Invalid IPv6 prefix length: " + prefixLength);
            }
            if (prefixLength == 0) {
                networkHi = 0L;
                networkLo = 0L;
            } else if (prefixLength < 64) {
                networkHi &= (-1L << (64 - prefixLength));
                networkLo = 0L;
            } else if (prefixLength == 64) {
                networkLo = 0L;
            } else if (prefixLength < 128) {
                networkLo &= (-1L << (128 - prefixLength));
            }
        }

        public long endHi() {
            if (prefixLength == 0) {
                return -1L;
            }
            if (prefixLength < 64) {
                long maskHi = -1L << (64 - prefixLength);
                return networkHi | ~maskHi;
            }
            return networkHi;
        }

        public long endLo() {
            if (prefixLength <= 64) {
                return -1L;
            }
            if (prefixLength == 128) {
                return networkLo;
            }
            long maskLo = -1L << (128 - prefixLength);
            return networkLo | ~maskLo;
        }

        @Override
        public String toString() {
            return formatIpv6(networkHi, networkLo) + "/" + prefixLength;
        }
    }

    /**
     * Canonical sorted, disjoint IPv4 private/bogon/CGNAT intervals [startUnsigned, endUnsigned].
     * Covers:
     * - 0.0.0.0/8 (RFC 1122)
     * - 10.0.0.0/8 (RFC 1918)
     * - 100.64.0.0/10 (RFC 6598 CGNAT)
     * - 127.0.0.0/8 (Loopback)
     * - 169.254.0.0/16 (Link-local)
     * - 172.16.0.0/12 (RFC 1918)
     * - 192.0.0.0/24 (IETF Protocol Assignments)
     * - 192.0.2.0/24 (TEST-NET-1)
     * - 192.168.0.0/16 (RFC 1918)
     * - 198.18.0.0/15 (Benchmarking)
     * - 198.51.100.0/24 (TEST-NET-2)
     * - 203.0.113.0/24 (TEST-NET-3)
     * - 224.0.0.0/3 (224.0.0.0/4 Multicast + 240.0.0.0/4 Reserved/Broadcast)
     */
    private static final long[] V4_BOGON_STARTS = {
            0x00000000L, // 0.0.0.0/8
            0x0A000000L, // 10.0.0.0/8
            0x64400000L, // 100.64.0.0/10 (RFC 6598 CGNAT)
            0x7F000000L, // 127.0.0.0/8
            0xA9FE0000L, // 169.254.0.0/16
            0xAC100000L, // 172.16.0.0/12
            0xC0000000L, // 192.0.0.0/24
            0xC0000200L, // 192.0.2.0/24 (TEST-NET-1)
            0xC0A80000L, // 192.168.0.0/16
            0xC6120000L, // 198.18.0.0/15
            0xC6336400L, // 198.51.100.0/24 (TEST-NET-2)
            0xCB007100L, // 203.0.113.0/24 (TEST-NET-3)
            0xE0000000L  // 224.0.0.0/4 + 240.0.0.0/4
    };

    private static final long[] V4_BOGON_ENDS = {
            0x00FFFFFFL,
            0x0AFFFFFFL,
            0x647FFFFFL,
            0x7FFFFFFFL,
            0xA9FEFFFFL,
            0xAC1FFFFFL,
            0xC00000FFL,
            0xC00002FFL,
            0xC0A8FFFFL,
            0xC613FFFFL,
            0xC63364FFL,
            0xCB0071FFL,
            0xFFFFFFFFL
    };

    /**
     * Canonical sorted, disjoint IPv6 private/bogon intervals.
     * Covers:
     * - ::/128 and ::1/128 (merged: :: .. ::1)
     * - ::ffff:0:0/96 (IPv4-mapped)
     * - 64:ff9b::/96 (NAT64 well-known)
     * - 64:ff9b:1::/48 (NAT64 local-use)
     * - 100::/64 (Discard-only)
     * - 2001:db8::/32 (Documentation)
     * - fc00::/7 (ULA)
     * - fe80::/10 (Link-local)
     * - ff00::/8 (Multicast)
     */
    private static final long[] V6_BOGON_START_HI = {
            0x0000_0000_0000_0000L, // :: .. ::1
            0x0000_0000_0000_0000L, // ::ffff:0:0/96
            0x0064_ff9b_0000_0000L, // 64:ff9b::/96
            0x0064_ff9b_0001_0000L, // 64:ff9b:1::/48
            0x0100_0000_0000_0000L, // 100::/64
            0x2001_0db8_0000_0000L, // 2001:db8::/32
            0xfc00_0000_0000_0000L, // fc00::/7
            0xfe80_0000_0000_0000L, // fe80::/10
            0xff00_0000_0000_0000L  // ff00::/8
    };

    private static final long[] V6_BOGON_START_LO = {
            0x0000_0000_0000_0000L,
            0x0000_ffff_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L
    };

    private static final long[] V6_BOGON_END_HI = {
            0x0000_0000_0000_0000L,
            0x0000_0000_0000_0000L,
            0x0064_ff9b_0000_0000L,
            0x0064_ff9b_0001_ffffL,
            0x0100_0000_0000_0000L,
            0x2001_0db8_ffff_ffffL,
            0xfdff_ffff_ffff_ffffL,
            0xfebf_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL
    };

    private static final long[] V6_BOGON_END_LO = {
            0x0000_0000_0000_0001L,
            0x0000_ffff_ffff_ffffL,
            0x0000_0000_ffff_ffffL,
            0xffff_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL,
            0xffff_ffff_ffff_ffffL
    };

    private IpAddressUtil() {}

    /**
     * Parses an IPv4 or IPv6 literal string without ever performing DNS resolution.
     * IPv4-mapped IPv6 addresses (e.g. {@code ::ffff:1.1.1.1}) are canonicalized to 4-byte {@link Inet4Address}.
     *
     * @throws IllegalArgumentException if the string is not a valid IPv4 or IPv6 literal
     */
    public static InetAddress parse(String ip) {
        InetAddress addr = parseOrNull(ip);
        if (addr == null) {
            throw new IllegalArgumentException("Invalid IP address literal: " + ip);
        }
        return addr;
    }

    /**
     * Parses an IPv4 or IPv6 literal string without DNS resolution, returning {@link Optional#empty()} if invalid.
     */
    public static Optional<InetAddress> tryParse(String ip) {
        return Optional.ofNullable(parseOrNull(ip));
    }

    /**
     * Parses an IPv4 or IPv6 literal string without DNS resolution, returning {@code null} if invalid.
     * Automatically canonicalizes IPv4-mapped IPv6 ({@code ::ffff:a.b.c.d}) to 4-byte {@link Inet4Address}.
     */
    public static InetAddress parseOrNull(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        // Strip optional IPv6 brackets [::1]
        if (s.charAt(0) == '[' && s.charAt(s.length() - 1) == ']') {
            s = s.substring(1, s.length() - 1);
            if (s.isEmpty()) {
                return null;
            }
        }
        // Strip optional IPv6 zone identifier (%eth0)
        int zoneIdx = s.indexOf('%');
        if (zoneIdx >= 0) {
            s = s.substring(0, zoneIdx);
            if (s.isEmpty()) {
                return null;
            }
        }

        if (s.indexOf(':') >= 0) {
            long[] out = new long[2];
            if (!parseIpv6ToLongs(s, 0, s.length(), out)) {
                return null;
            }
            if (isIpv4Mapped(out[0], out[1])) {
                return ipv4FromInt((int) out[1]);
            }
            return ipv6FromLongs(out[0], out[1]);
        } else {
            long v4 = parseIpv4ToUnsignedLong(s, 0, s.length());
            if (v4 < 0L) {
                return null;
            }
            return ipv4FromInt((int) v4);
        }
    }

    /**
     * Canonicalizes an {@link InetAddress}: IPv4-mapped IPv6 ({@code ::ffff:0:0/96}) is converted
     * to a 4-byte {@link Inet4Address}; all other addresses are returned as-is.
     */
    public static InetAddress canonicalize(InetAddress address) {
        Objects.requireNonNull(address, "address");
        if (address instanceof Inet4Address) {
            return address;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            return address;
        }
        if (bytes.length == 16) {
            long hi = bytesToLong(bytes, 0);
            long lo = bytesToLong(bytes, 8);
            if (isIpv4Mapped(hi, lo)) {
                return ipv4FromInt((int) lo);
            }
        }
        return address;
    }

    /**
     * Returns {@code true} if the 128-bit IPv6 address falls inside {@code ::ffff:0:0/96}.
     */
    public static boolean isIpv4Mapped(long hi, long lo) {
        return hi == 0L && (lo >>> 32) == 0x0000FFFFL;
    }

    /**
     * Converts an IPv4 {@link InetAddress} (or IPv4-mapped IPv6) into a 32-bit int (unsigned bit pattern).
     */
    public static int ipv4ToInt(InetAddress address) {
        InetAddress canonical = canonicalize(address);
        byte[] b = canonical.getAddress();
        if (b.length != 4) {
            throw new IllegalArgumentException("Not an IPv4 address: " + address.getHostAddress());
        }
        return ((b[0] & 0xFF) << 24)
                | ((b[1] & 0xFF) << 16)
                | ((b[2] & 0xFF) << 8)
                | (b[3] & 0xFF);
    }

    /**
     * Converts an IPv4 {@link InetAddress} into an unsigned 32-bit value stored in a non-negative {@code long} ({@code 0..4294967295}).
     */
    public static long ipv4ToUnsignedLong(InetAddress address) {
        return Integer.toUnsignedLong(ipv4ToInt(address));
    }

    /**
     * Extracts the two 64-bit unsigned halves {@code [hi, lo]} from an {@link Inet6Address}.
     */
    public static void ipv6ToLongs(InetAddress address, long[] outHiLo) {
        byte[] b = address.getAddress();
        if (b.length != 16) {
            throw new IllegalArgumentException("Not an IPv6 address: " + address.getHostAddress());
        }
        outHiLo[0] = bytesToLong(b, 0);
        outHiLo[1] = bytesToLong(b, 8);
    }

    public static Inet4Address ipv4FromInt(int ipv4) {
        byte[] b = {
                (byte) (ipv4 >>> 24),
                (byte) (ipv4 >>> 16),
                (byte) (ipv4 >>> 8),
                (byte) ipv4
        };
        try {
            return (Inet4Address) InetAddress.getByAddress(b);
        } catch (UnknownHostException e) {
            throw new AssertionError("4-byte array is always valid", e);
        }
    }

    public static InetAddress ipv6FromLongs(long hi, long lo) {
        if (isIpv4Mapped(hi, lo)) {
            return ipv4FromInt((int) lo);
        }
        byte[] b = new byte[16];
        longToBytes(hi, b, 0);
        longToBytes(lo, b, 8);
        try {
            return InetAddress.getByAddress(b);
        } catch (UnknownHostException e) {
            throw new AssertionError("16-byte array is always valid", e);
        }
    }

    /**
     * Fast zero-allocation parser for a dotted-quad IPv4 literal substring {@code [start, end)}.
     * Returns unsigned 32-bit value {@code 0..0xFFFFFFFFL}, or {@code -1L} if invalid.
     */
    public static long parseIpv4ToUnsignedLong(CharSequence s, int start, int end) {
        if (start >= end || end - start > 15) {
            return -1L;
        }
        int octets = 0;
        int current = 0;
        int digits = 0;
        long result = 0L;

        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                if (digits == 1 && current == 0) {
                    // Reject ambiguous leading zeros (e.g. "010.0.0.1")
                    return -1L;
                }
                current = current * 10 + (c - '0');
                digits++;
                if (digits > 3 || current > 255) {
                    return -1L;
                }
            } else if (c == '.') {
                if (digits == 0 || octets == 3) {
                    return -1L;
                }
                result = (result << 8) | current;
                octets++;
                current = 0;
                digits = 0;
            } else {
                return -1L;
            }
        }
        if (octets != 3 || digits == 0) {
            return -1L;
        }
        return (result << 8) | current;
    }

    /**
     * Fast parser for an IPv6 literal substring {@code [start, end)} into {@code out[0] = hi, out[1] = lo}.
     * Supports {@code ::} zero-compression and embedded IPv4 dotted-quad suffix (e.g. {@code ::ffff:1.1.1.1}).
     */
    public static boolean parseIpv6ToLongs(CharSequence s, int start, int end, long[] out) {
        if (start >= end || end - start > 45) {
            return false;
        }
        int[] groups = new int[8];
        int groupCount = 0;
        int compressIndex = -1;

        int i = start;
        if (s.charAt(i) == ':') {
            if (i + 1 >= end || s.charAt(i + 1) != ':') {
                return false; // single leading ':'
            }
            compressIndex = 0;
            i += 2;
            if (i == end) {
                out[0] = 0L;
                out[1] = 0L;
                return true; // "::"
            }
        }

        while (i < end) {
            if (groupCount >= 8) {
                return false;
            }
            // Scan current segment up to ':' or end
            int segStart = i;
            boolean hasDot = false;
            while (i < end && s.charAt(i) != ':') {
                if (s.charAt(i) == '.') {
                    hasDot = true;
                }
                i++;
            }
            if (hasDot) {
                // Embedded IPv4 must be at the very end and takes 2 16-bit groups
                if (i != end || groupCount > 6) {
                    return false;
                }
                long v4 = parseIpv4ToUnsignedLong(s, segStart, end);
                if (v4 < 0L) {
                    return false;
                }
                groups[groupCount++] = (int) ((v4 >>> 16) & 0xFFFFL);
                groups[groupCount++] = (int) (v4 & 0xFFFFL);
                break;
            }

            int segLen = i - segStart;
            if (segLen == 0 || segLen > 4) {
                return false;
            }
            int val = 0;
            for (int j = segStart; j < i; j++) {
                int hex = hexDigit(s.charAt(j));
                if (hex < 0) {
                    return false;
                }
                val = (val << 4) | hex;
            }
            groups[groupCount++] = val;

            if (i == end) {
                break;
            }
            // s.charAt(i) == ':'
            i++;
            if (i == end) {
                return false; // single trailing ':'
            }
            if (s.charAt(i) == ':') {
                if (compressIndex >= 0) {
                    return false; // multiple "::"
                }
                compressIndex = groupCount;
                i++;
                if (i == end) {
                    break; // trailing "::"
                }
            }
        }

        int[] full = new int[8];
        if (compressIndex >= 0) {
            if (groupCount >= 8) {
                return false; // "::" must compress at least one 16-bit group
            }
            int zeros = 8 - groupCount;
            System.arraycopy(groups, 0, full, 0, compressIndex);
            System.arraycopy(groups, compressIndex, full, compressIndex + zeros, groupCount - compressIndex);
        } else {
            if (groupCount != 8) {
                return false;
            }
            System.arraycopy(groups, 0, full, 0, 8);
        }

        out[0] = ((long) full[0] << 48)
                | ((long) full[1] << 32)
                | ((long) full[2] << 16)
                | (full[3] & 0xFFFFL);
        out[1] = ((long) full[4] << 48)
                | ((long) full[5] << 32)
                | ((long) full[6] << 16)
                | (full[7] & 0xFFFFL);
        return true;
    }

    // ---- Unsigned CIDR & Range Arithmetic ----

    /**
     * Masks an IPv4 address to {@code prefixLength} bits ({@code 0..32}) with zero Java shift-overflow bugs.
     */
    public static int maskIpv4(int ipv4, int prefixLength) {
        if (prefixLength == 0) {
            return 0;
        }
        if (prefixLength == 32) {
            return ipv4;
        }
        if (prefixLength < 0 || prefixLength > 32) {
            throw new IllegalArgumentException("Invalid IPv4 prefix length: " + prefixLength);
        }
        int mask = -1 << (32 - prefixLength);
        return ipv4 & mask;
    }

    /**
     * Computes the inclusive unsigned start address of an IPv4 CIDR ({@code 0..0xFFFFFFFFL}).
     */
    public static long ipv4RangeStartUnsigned(int ipv4, int prefixLength) {
        return Integer.toUnsignedLong(maskIpv4(ipv4, prefixLength));
    }

    /**
     * Computes the inclusive unsigned end address of an IPv4 CIDR ({@code 0..0xFFFFFFFFL}).
     */
    public static long ipv4RangeEndUnsigned(int ipv4, int prefixLength) {
        if (prefixLength == 0) {
            return 0xFFFFFFFFL;
        }
        if (prefixLength == 32) {
            return Integer.toUnsignedLong(ipv4);
        }
        if (prefixLength < 0 || prefixLength > 32) {
            throw new IllegalArgumentException("Invalid IPv4 prefix length: " + prefixLength);
        }
        long mask = (0xFFFFFFFFL << (32 - prefixLength)) & 0xFFFFFFFFL;
        long start = Integer.toUnsignedLong(ipv4) & mask;
        return start | (~mask & 0xFFFFFFFFL);
    }

    /**
     * Parses an IPv4 CIDR string (e.g. {@code "192.0.2.1/24"}) or single IPv4 literal (treated as {@code /32}).
     */
    public static Ipv4Cidr parseIpv4Cidr(String cidr) {
        Objects.requireNonNull(cidr, "cidr");
        String s = cidr.trim();
        int slash = s.indexOf('/');
        if (slash < 0) {
            long ip = parseIpv4ToUnsignedLong(s, 0, s.length());
            if (ip < 0L) {
                throw new IllegalArgumentException("Invalid IPv4 CIDR: " + cidr);
            }
            return new Ipv4Cidr((int) ip, 32);
        }
        long ip = parseIpv4ToUnsignedLong(s, 0, slash);
        int prefix = parseNonNegativeInt(s, slash + 1, s.length());
        if (ip < 0L || prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException("Invalid IPv4 CIDR: " + cidr);
        }
        return new Ipv4Cidr((int) ip, prefix);
    }

    /**
     * Parses an IPv6 CIDR string (e.g. {@code "2606:4700::/32"}) or single IPv6 literal (treated as {@code /128}).
     */
    public static Ipv6Cidr parseIpv6Cidr(String cidr) {
        Objects.requireNonNull(cidr, "cidr");
        String s = cidr.trim();
        int slash = s.indexOf('/');
        long[] hiLo = new long[2];
        int prefix;
        if (slash < 0) {
            if (!parseIpv6ToLongs(s, 0, s.length(), hiLo)) {
                throw new IllegalArgumentException("Invalid IPv6 CIDR: " + cidr);
            }
            prefix = 128;
        } else {
            if (!parseIpv6ToLongs(s, 0, slash, hiLo)) {
                throw new IllegalArgumentException("Invalid IPv6 CIDR: " + cidr);
            }
            prefix = parseNonNegativeInt(s, slash + 1, s.length());
            if (prefix < 0 || prefix > 128) {
                throw new IllegalArgumentException("Invalid IPv6 CIDR: " + cidr);
            }
        }
        return new Ipv6Cidr(hiLo[0], hiLo[1], prefix);
    }

    /**
     * Unsigned 128-bit comparison between {@code (hi1, lo1)} and {@code (hi2, lo2)}.
     */
    public static int compareIpv6(long hi1, long lo1, long hi2, long lo2) {
        int cmp = Long.compareUnsigned(hi1, hi2);
        return cmp != 0 ? cmp : Long.compareUnsigned(lo1, lo2);
    }

    /**
     * Decomposes an arbitrary inclusive unsigned IPv4 range {@code [startUnsigned, endUnsigned]}
     * into the minimal set of exact non-overlapping {@link Ipv4Cidr} blocks.
     */
    public static List<Ipv4Cidr> rangeToCidrsV4(long startUnsigned, long endUnsigned) {
        if (startUnsigned < 0L || endUnsigned > 0xFFFFFFFFL || startUnsigned > endUnsigned) {
            throw new IllegalArgumentException("Invalid IPv4 range: [" + startUnsigned + ", " + endUnsigned + "]");
        }
        List<Ipv4Cidr> out = new ArrayList<>();
        long cur = startUnsigned;
        while (cur <= endUnsigned) {
            int maxTrail = (cur == 0L) ? 32 : Long.numberOfTrailingZeros(cur);
            long remaining = endUnsigned - cur + 1L;
            int maxSizeBits = 63 - Long.numberOfLeadingZeros(remaining);
            int hostBits = Math.min(maxTrail, maxSizeBits);
            out.add(new Ipv4Cidr((int) cur, 32 - hostBits));
            cur += (1L << hostBits);
        }
        return out;
    }

    /**
     * Decomposes an arbitrary inclusive unsigned 128-bit IPv6 range {@code [(startHi, startLo), (endHi, endLo)]}
     * into the minimal set of exact non-overlapping {@link Ipv6Cidr} blocks.
     */
    public static List<Ipv6Cidr> rangeToCidrsV6(long startHi, long startLo, long endHi, long endLo) {
        if (compareIpv6(startHi, startLo, endHi, endLo) > 0) {
            throw new IllegalArgumentException("Invalid IPv6 range: start > end");
        }
        List<Ipv6Cidr> out = new ArrayList<>();
        long curHi = startHi;
        long curLo = startLo;
        while (compareIpv6(curHi, curLo, endHi, endLo) <= 0) {
            int maxTrail;
            if (curLo != 0L) {
                maxTrail = Long.numberOfTrailingZeros(curLo);
            } else if (curHi != 0L) {
                maxTrail = 64 + Long.numberOfTrailingZeros(curHi);
            } else {
                maxTrail = 128;
            }

            long diffLo = endLo - curLo;
            long borrow = Long.compareUnsigned(endLo, curLo) < 0 ? 1L : 0L;
            long diffHi = endHi - curHi - borrow;

            int maxSizeBits;
            if (diffHi == -1L && diffLo == -1L) {
                maxSizeBits = 128;
            } else {
                long remLo = diffLo + 1L;
                long remHi = diffHi + (remLo == 0L ? 1L : 0L);
                if (remHi != 0L) {
                    maxSizeBits = 64 + (63 - Long.numberOfLeadingZeros(remHi));
                } else {
                    maxSizeBits = 63 - Long.numberOfLeadingZeros(remLo);
                }
            }

            int hostBits = Math.min(maxTrail, maxSizeBits);
            out.add(new Ipv6Cidr(curHi, curLo, 128 - hostBits));

            if (hostBits == 128) {
                break;
            }
            if (hostBits < 64) {
                long stepLo = 1L << hostBits;
                long nextLo = curLo + stepLo;
                long carry = Long.compareUnsigned(nextLo, curLo) < 0 ? 1L : 0L;
                long nextHi = curHi + carry;
                if (carry != 0L && nextHi == 0L) {
                    break; // 128-bit overflow
                }
                curHi = nextHi;
                curLo = nextLo;
            } else {
                long stepHi = 1L << (hostBits - 64);
                long nextHi = curHi + stepHi;
                if (Long.compareUnsigned(nextHi, curHi) < 0) {
                    break; // 128-bit overflow
                }
                curHi = nextHi;
            }
        }
        return out;
    }

    // ---- Private / Bogon / RFC 6598 CGNAT Classification ----

    /**
     * Returns {@code true} if the address is in RFC 6598 Shared Address Space (CGNAT: {@code 100.64.0.0/10}).
     */
    public static boolean isCgnat(InetAddress address) {
        InetAddress canonical = canonicalize(address);
        if (!(canonical instanceof Inet4Address)) {
            return false;
        }
        return isCgnatV4(ipv4ToUnsignedLong(canonical));
    }

    /**
     * Returns {@code true} if the unsigned IPv4 address is in {@code 100.64.0.0/10}.
     */
    public static boolean isCgnatV4(long ipv4Unsigned) {
        return ipv4Unsigned >= 0x64400000L && ipv4Unsigned <= 0x647FFFFFL;
    }

    /**
     * Returns {@code true} if the address is private, bogon, CGNAT, loopback, link-local, multicast,
     * reserved, TEST-NET, ULA, or NAT64.
     *
     * <p>Covers:
     * <ul>
     *   <li>IPv4: RFC 1918 ({@code 10/8}, {@code 172.16/12}, {@code 192.168/16}), RFC 6598 CGNAT ({@code 100.64/10}),
     *       loopback ({@code 127/8}), link-local ({@code 169.254/16}), multicast ({@code 224/4}),
     *       {@code 0.0.0.0/8}, {@code 240/4}, IETF protocol ({@code 192.0.0/24}), benchmarking ({@code 198.18/15}),
     *       and TEST-NETs ({@code 192.0.2/24}, {@code 198.51.100/24}, {@code 203.0.113/24}).</li>
     *   <li>IPv6: {@code ::/128}, {@code ::1/128}, ULA ({@code fc00::/7}), link-local ({@code fe80::/10}),
     *       multicast ({@code ff00::/8}), NAT64 ({@code 64:ff9b::/96}, {@code 64:ff9b:1::/48}),
     *       discard ({@code 100::/64}), documentation ({@code 2001:db8::/32}).</li>
     * </ul>
     */
    public static boolean isPrivateOrBogon(InetAddress address) {
        InetAddress canonical = canonicalize(address);
        if (canonical instanceof Inet4Address) {
            return isPrivateOrBogonV4(ipv4ToUnsignedLong(canonical));
        }
        long[] hiLo = new long[2];
        ipv6ToLongs(canonical, hiLo);
        return isPrivateOrBogonV6(hiLo[0], hiLo[1]);
    }

    /**
     * Classifies a special-use address into {@link IpCategory#MOBILE_CGNAT} (for RFC 6598 {@code 100.64.0.0/10})
     * or {@link IpCategory#PRIVATE_BOGON} (for all other private/bogon ranges), or empty if globally routable.
     */
    public static Optional<IpCategory> classifySpecialAddress(InetAddress address) {
        InetAddress canonical = canonicalize(address);
        if (canonical instanceof Inet4Address) {
            long u = ipv4ToUnsignedLong(canonical);
            if (isCgnatV4(u)) {
                return Optional.of(IpCategory.MOBILE_CGNAT);
            }
            if (isPrivateOrBogonV4(u)) {
                return Optional.of(IpCategory.PRIVATE_BOGON);
            }
            return Optional.empty();
        }
        long[] hiLo = new long[2];
        ipv6ToLongs(canonical, hiLo);
        if (isPrivateOrBogonV6(hiLo[0], hiLo[1])) {
            return Optional.of(IpCategory.PRIVATE_BOGON);
        }
        return Optional.empty();
    }

    public static boolean isPrivateOrBogonV4(long ipv4Unsigned) {
        for (int i = 0; i < V4_BOGON_STARTS.length; i++) {
            if (ipv4Unsigned < V4_BOGON_STARTS[i]) {
                return false;
            }
            if (ipv4Unsigned <= V4_BOGON_ENDS[i]) {
                return true;
            }
        }
        return false;
    }

    public static boolean isPrivateOrBogonV6(long hi, long lo) {
        if (isIpv4Mapped(hi, lo)) {
            return isPrivateOrBogonV4(lo & 0xFFFFFFFFL);
        }
        for (int i = 0; i < V6_BOGON_START_HI.length; i++) {
            if (compareIpv6(hi, lo, V6_BOGON_START_HI[i], V6_BOGON_START_LO[i]) < 0) {
                return false;
            }
            if (compareIpv6(hi, lo, V6_BOGON_END_HI[i], V6_BOGON_END_LO[i]) <= 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Subtracts all canonical IPv4 private/bogon/CGNAT ranges from an IPv4 CIDR block,
     * returning the remaining globally routable CIDR blocks (empty if entirely private/bogon/CGNAT).
     */
    public static List<Ipv4Cidr> stripBogonsV4(Ipv4Cidr cidr) {
        long start = cidr.startUnsigned();
        long end = cidr.endUnsigned();

        // Fast check: does it overlap any bogon at all?
        boolean overlaps = false;
        for (int i = 0; i < V4_BOGON_STARTS.length; i++) {
            long bs = V4_BOGON_STARTS[i];
            long be = V4_BOGON_ENDS[i];
            if (bs > end) {
                break;
            }
            if (be >= start) {
                // Fully contained inside a single bogon block -> fast reject!
                if (bs <= start && be >= end) {
                    return List.of();
                }
                overlaps = true;
                break;
            }
        }
        if (!overlaps) {
            return List.of(cidr);
        }

        // Subtract overlapping bogon intervals and decompose leftovers into minimal CIDRs
        List<Ipv4Cidr> result = new ArrayList<>();
        long cur = start;
        for (int i = 0; i < V4_BOGON_STARTS.length && cur <= end; i++) {
            long bs = V4_BOGON_STARTS[i];
            long be = V4_BOGON_ENDS[i];
            if (be < cur) {
                continue;
            }
            if (bs > end) {
                break;
            }
            if (cur < bs) {
                result.addAll(rangeToCidrsV4(cur, bs - 1L));
            }
            cur = be + 1L;
        }
        if (cur <= end) {
            result.addAll(rangeToCidrsV4(cur, end));
        }
        return result;
    }

    /**
     * Subtracts all canonical IPv6 private/bogon ranges from an IPv6 CIDR block,
     * returning the remaining globally routable CIDR blocks (empty if entirely private/bogon).
     */
    public static List<Ipv6Cidr> stripBogonsV6(Ipv6Cidr cidr) {
        long startHi = cidr.networkHi();
        long startLo = cidr.networkLo();
        long endHi = cidr.endHi();
        long endLo = cidr.endLo();

        boolean overlaps = false;
        for (int i = 0; i < V6_BOGON_START_HI.length; i++) {
            long bsHi = V6_BOGON_START_HI[i];
            long bsLo = V6_BOGON_START_LO[i];
            long beHi = V6_BOGON_END_HI[i];
            long beLo = V6_BOGON_END_LO[i];
            if (compareIpv6(bsHi, bsLo, endHi, endLo) > 0) {
                break;
            }
            if (compareIpv6(beHi, beLo, startHi, startLo) >= 0) {
                if (compareIpv6(bsHi, bsLo, startHi, startLo) <= 0
                        && compareIpv6(beHi, beLo, endHi, endLo) >= 0) {
                    return List.of();
                }
                overlaps = true;
                break;
            }
        }
        if (!overlaps) {
            return List.of(cidr);
        }

        List<Ipv6Cidr> result = new ArrayList<>();
        long curHi = startHi;
        long curLo = startLo;
        boolean exhausted = false;

        for (int i = 0; i < V6_BOGON_START_HI.length && !exhausted && compareIpv6(curHi, curLo, endHi, endLo) <= 0; i++) {
            long bsHi = V6_BOGON_START_HI[i];
            long bsLo = V6_BOGON_START_LO[i];
            long beHi = V6_BOGON_END_HI[i];
            long beLo = V6_BOGON_END_LO[i];
            if (compareIpv6(beHi, beLo, curHi, curLo) < 0) {
                continue;
            }
            if (compareIpv6(bsHi, bsLo, endHi, endLo) > 0) {
                break;
            }
            if (compareIpv6(curHi, curLo, bsHi, bsLo) < 0) {
                // [cur, bs - 1]
                long segEndLo = bsLo - 1L;
                long segEndHi = bsHi - (bsLo == 0L ? 1L : 0L);
                result.addAll(rangeToCidrsV6(curHi, curLo, segEndHi, segEndLo));
            }
            if (beHi == -1L && beLo == -1L) {
                exhausted = true;
            } else {
                curLo = beLo + 1L;
                curHi = beHi + (curLo == 0L ? 1L : 0L);
            }
        }
        if (!exhausted && compareIpv6(curHi, curLo, endHi, endLo) <= 0) {
            result.addAll(rangeToCidrsV6(curHi, curLo, endHi, endLo));
        }
        return result;
    }

    // ---- Tracking Prefix Normalization & RFC 5952 Formatting ----

    /**
     * Normalizes an IP address to a privacy-preserving, aggregation-safe tracking prefix:
     * <ul>
     *   <li>IPv4 (and IPv4-mapped IPv6): {@code /24} (e.g. {@code 203.0.113.42 -> "203.0.113.0/24"})</li>
     *   <li>IPv6: {@code /64} in RFC 5952 canonical form (e.g. {@code 2606:4700:4700::1111 -> "2606:4700:4700::/64"})</li>
     * </ul>
     * Never returns {@code /128} or {@code /48} for IPv6.
     */
    public static String normalizeTrackingPrefix(InetAddress address) {
        InetAddress canonical = canonicalize(address);
        if (canonical instanceof Inet4Address) {
            int masked = ipv4ToInt(canonical) & 0xFFFFFF00;
            return formatIpv4(masked) + "/24";
        }
        long[] hiLo = new long[2];
        ipv6ToLongs(canonical, hiLo);
        return formatIpv6(hiLo[0], 0L) + "/64";
    }

    /**
     * Convenience overload accepting an IP literal string.
     */
    public static String normalizeTrackingPrefix(String ip) {
        return normalizeTrackingPrefix(parse(ip));
    }

    /**
     * Formats an unsigned 32-bit IPv4 int as dotted-quad decimal.
     */
    public static String formatIpv4(int ipv4) {
        return ((ipv4 >>> 24) & 0xFF) + "."
                + ((ipv4 >>> 16) & 0xFF) + "."
                + ((ipv4 >>> 8) & 0xFF) + "."
                + (ipv4 & 0xFF);
    }

    /**
     * Formats a 128-bit IPv6 address {@code (hi, lo)} strictly according to RFC 5952:
     * lowercase hex, no leading zeros, compressing the leftmost longest run of {@code >= 2} zero groups.
     */
    public static String formatIpv6(long hi, long lo) {
        int[] g = {
                (int) ((hi >>> 48) & 0xFFFFL),
                (int) ((hi >>> 32) & 0xFFFFL),
                (int) ((hi >>> 16) & 0xFFFFL),
                (int) (hi & 0xFFFFL),
                (int) ((lo >>> 48) & 0xFFFFL),
                (int) ((lo >>> 32) & 0xFFFFL),
                (int) ((lo >>> 16) & 0xFFFFL),
                (int) (lo & 0xFFFFL)
        };

        int bestStart = -1;
        int bestLen = 0;
        int curStart = -1;
        int curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (g[i] == 0) {
                if (curStart < 0) {
                    curStart = i;
                    curLen = 1;
                } else {
                    curLen++;
                }
                if (curLen > bestLen) {
                    bestStart = curStart;
                    bestLen = curLen;
                }
            } else {
                curStart = -1;
                curLen = 0;
            }
        }
        if (bestLen < 2) {
            bestStart = -1;
            bestLen = 0;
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
            sb.append(Integer.toHexString(g[i]));
            i++;
        }
        return sb.toString();
    }

    // ---- Internal Helpers ----

    static int parseNonNegativeInt(CharSequence s, int start, int end) {
        if (start >= end || end - start > 10) {
            return -1;
        }
        long val = 0L;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            val = val * 10L + (c - '0');
            if (val > Integer.MAX_VALUE) {
                return -1;
            }
        }
        return (int) val;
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

    private static long bytesToLong(byte[] b, int off) {
        return ((b[off] & 0xFFL) << 56)
                | ((b[off + 1] & 0xFFL) << 48)
                | ((b[off + 2] & 0xFFL) << 40)
                | ((b[off + 3] & 0xFFL) << 32)
                | ((b[off + 4] & 0xFFL) << 24)
                | ((b[off + 5] & 0xFFL) << 16)
                | ((b[off + 6] & 0xFFL) << 8)
                | (b[off + 7] & 0xFFL);
    }

    private static void longToBytes(long v, byte[] b, int off) {
        b[off] = (byte) (v >>> 56);
        b[off + 1] = (byte) (v >>> 48);
        b[off + 2] = (byte) (v >>> 40);
        b[off + 3] = (byte) (v >>> 32);
        b[off + 4] = (byte) (v >>> 24);
        b[off + 5] = (byte) (v >>> 16);
        b[off + 6] = (byte) (v >>> 8);
        b[off + 7] = (byte) v;
    }
}
