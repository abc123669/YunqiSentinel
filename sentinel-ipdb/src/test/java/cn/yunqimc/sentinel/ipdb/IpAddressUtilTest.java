package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;
import org.junit.jupiter.api.Test;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class IpAddressUtilTest {

    @Test
    void parsesIpv4AndIpv6AndCanonicalizesIpv4MappedIpv6() {
        InetAddress v4 = IpAddressUtil.parse("1.1.1.1");
        assertInstanceOf(Inet4Address.class, v4);
        assertEquals("1.1.1.1", v4.getHostAddress());

        InetAddress mappedDotted = IpAddressUtil.parse("::ffff:1.1.1.1");
        assertInstanceOf(Inet4Address.class, mappedDotted);
        assertEquals(4, mappedDotted.getAddress().length);
        assertEquals("1.1.1.1", mappedDotted.getHostAddress());

        InetAddress mappedHex = IpAddressUtil.parse("0:0:0:0:0:ffff:0101:0101");
        assertInstanceOf(Inet4Address.class, mappedHex);
        assertEquals("1.1.1.1", mappedHex.getHostAddress());

        InetAddress mappedBracketed = IpAddressUtil.parse("[::ffff:192.168.10.25]");
        assertInstanceOf(Inet4Address.class, mappedBracketed);
        assertEquals("192.168.10.25", mappedBracketed.getHostAddress());

        InetAddress v6 = IpAddressUtil.parse("2606:4700:4700::1111");
        assertInstanceOf(Inet6Address.class, v6);
        assertEquals(16, v6.getAddress().length);

        InetAddress v6Zone = IpAddressUtil.parse("fe80::1%eth0");
        assertInstanceOf(Inet6Address.class, v6Zone);

        // Reject invalid literals without DNS resolution
        assertTrue(IpAddressUtil.tryParse("not-an-ip.example.com").isEmpty());
        assertTrue(IpAddressUtil.tryParse("256.1.1.1").isEmpty());
        assertTrue(IpAddressUtil.tryParse("010.0.0.1").isEmpty());
        assertTrue(IpAddressUtil.tryParse("2001::db8::1").isEmpty());
        assertTrue(IpAddressUtil.tryParse("").isEmpty());
        assertThrows(IllegalArgumentException.class, () -> IpAddressUtil.parse("invalid.host"));
    }

    @Test
    void unsignedIpv4CidrMathHandlesAllPrefixLengthsZeroTo32() {
        IpAddressUtil.Ipv4Cidr all = IpAddressUtil.parseIpv4Cidr("123.45.67.89/0");
        assertEquals(0L, all.startUnsigned());
        assertEquals(0xFFFFFFFFL, all.endUnsigned());
        assertEquals("0.0.0.0/0", all.toString());

        IpAddressUtil.Ipv4Cidr upperHalf = IpAddressUtil.parseIpv4Cidr("128.0.0.1/1");
        assertEquals(0x80000000L, upperHalf.startUnsigned());
        assertEquals(0xFFFFFFFFL, upperHalf.endUnsigned());

        IpAddressUtil.Ipv4Cidr lowerHalf = IpAddressUtil.parseIpv4Cidr("127.255.255.255/1");
        assertEquals(0x00000000L, lowerHalf.startUnsigned());
        assertEquals(0x7FFFFFFFL, lowerHalf.endUnsigned());

        IpAddressUtil.Ipv4Cidr maxSingle = IpAddressUtil.parseIpv4Cidr("255.255.255.255/32");
        assertEquals(0xFFFFFFFFL, maxSingle.startUnsigned());
        assertEquals(0xFFFFFFFFL, maxSingle.endUnsigned());

        IpAddressUtil.Ipv4Cidr slash24 = IpAddressUtil.parseIpv4Cidr("198.51.100.77/24");
        assertEquals("198.51.100.0/24", slash24.toString());
        assertEquals(0xC6336400L, slash24.startUnsigned());
        assertEquals(0xC63364FFL, slash24.endUnsigned());

        // Verify every prefix length 0..32 produces exact span 2^(32 - p)
        for (int p = 0; p <= 32; p++) {
            IpAddressUtil.Ipv4Cidr c = new IpAddressUtil.Ipv4Cidr(0xDEADBEEF, p);
            long expectedCount = 1L << (32 - p);
            assertEquals(expectedCount, c.endUnsigned() - c.startUnsigned() + 1L, "Span mismatch for /" + p);
        }
    }

    @Test
    void unsignedIpv6CidrMathHandlesAllPrefixLengthsZeroTo128() {
        IpAddressUtil.Ipv6Cidr all = IpAddressUtil.parseIpv6Cidr("ffff::1/0");
        assertEquals(0L, all.networkHi());
        assertEquals(0L, all.networkLo());
        assertEquals(-1L, all.endHi());
        assertEquals(-1L, all.endLo());
        assertEquals("::/0", all.toString());

        IpAddressUtil.Ipv6Cidr slash1High = IpAddressUtil.parseIpv6Cidr("8000::1/1");
        assertEquals(0x8000_0000_0000_0000L, slash1High.networkHi());
        assertEquals(0L, slash1High.networkLo());
        assertEquals(-1L, slash1High.endHi());
        assertEquals(-1L, slash1High.endLo());

        IpAddressUtil.Ipv6Cidr slash64 = IpAddressUtil.parseIpv6Cidr("2606:4700:4700:1234:abcd::1/64");
        assertEquals(0x2606_4700_4700_1234L, slash64.networkHi());
        assertEquals(0L, slash64.networkLo());
        assertEquals(0x2606_4700_4700_1234L, slash64.endHi());
        assertEquals(-1L, slash64.endLo());

        IpAddressUtil.Ipv6Cidr slash65 = IpAddressUtil.parseIpv6Cidr("2606:4700::8000:0:0:1/65");
        assertEquals(0x2606_4700_0000_0000L, slash65.networkHi());
        assertEquals(0x8000_0000_0000_0000L, slash65.networkLo());
        assertEquals(0x2606_4700_0000_0000L, slash65.endHi());
        assertEquals(-1L, slash65.endLo());

        IpAddressUtil.Ipv6Cidr slash128 = IpAddressUtil.parseIpv6Cidr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128");
        assertEquals(-1L, slash128.networkHi());
        assertEquals(-1L, slash128.networkLo());
        assertEquals(-1L, slash128.endHi());
        assertEquals(-1L, slash128.endLo());
    }

    @Test
    void classifiesPrivateBogonAndRfc6598CgnatAccurately() {
        // RFC 6598 CGNAT (100.64.0.0/10) -> specifically MOBILE_CGNAT
        InetAddress cgnat = IpAddressUtil.parse("100.64.1.5");
        assertTrue(IpAddressUtil.isCgnat(cgnat));
        assertTrue(IpAddressUtil.isPrivateOrBogon(cgnat));
        assertEquals(Optional.of(IpCategory.MOBILE_CGNAT), IpAddressUtil.classifySpecialAddress(cgnat));

        assertTrue(IpAddressUtil.isCgnat(IpAddressUtil.parse("100.127.255.254")));
        assertFalse(IpAddressUtil.isCgnat(IpAddressUtil.parse("100.63.255.255")));
        assertFalse(IpAddressUtil.isCgnat(IpAddressUtil.parse("100.128.0.1")));

        // RFC 1918 & IPv4 bogons -> PRIVATE_BOGON
        String[] v4Bogons = {
                "0.0.0.0", "0.255.255.255",
                "10.0.0.1", "10.255.255.254",
                "172.16.0.1", "172.31.255.254",
                "192.168.0.1", "192.168.255.254",
                "127.0.0.1", "127.255.255.254",
                "169.254.1.1",
                "192.0.2.1", "198.51.100.42", "203.0.113.9",
                "224.0.0.1", "239.255.255.255",
                "240.0.0.1", "255.255.255.255",
                "::ffff:10.0.0.5"
        };
        for (String ip : v4Bogons) {
            InetAddress addr = IpAddressUtil.parse(ip);
            assertTrue(IpAddressUtil.isPrivateOrBogon(addr), "Expected bogon: " + ip);
            assertEquals(Optional.of(IpCategory.PRIVATE_BOGON), IpAddressUtil.classifySpecialAddress(addr), "Expected PRIVATE_BOGON for " + ip);
        }

        // IPv6 bogons: loopback, unspecified, link-local, ULA, NAT64, multicast, docs
        String[] v6Bogons = {
                "::", "::1",
                "fe80::1", "febf::1234",
                "fc00::1", "fd12:3456:789a::1",
                "ff02::1",
                "64:ff9b::1.2.3.4",
                "2001:db8::1"
        };
        for (String ip : v6Bogons) {
            InetAddress addr = IpAddressUtil.parse(ip);
            assertTrue(IpAddressUtil.isPrivateOrBogon(addr), "Expected IPv6 bogon: " + ip);
            assertEquals(Optional.of(IpCategory.PRIVATE_BOGON), IpAddressUtil.classifySpecialAddress(addr), "Expected PRIVATE_BOGON for " + ip);
        }

        // Public routable IPs
        String[] publics = {"1.1.1.1", "8.8.8.8", "172.15.255.255", "172.32.0.1", "2606:4700::1111", "2a01:4f8::1"};
        for (String ip : publics) {
            InetAddress addr = IpAddressUtil.parse(ip);
            assertFalse(IpAddressUtil.isPrivateOrBogon(addr), "Should be public: " + ip);
            assertTrue(IpAddressUtil.classifySpecialAddress(addr).isEmpty(), "Should not be special: " + ip);
        }
    }

    @Test
    void normalizesTrackingPrefixesToSlash24AndSlash64Rfc5952() {
        assertEquals("1.1.1.0/24", IpAddressUtil.normalizeTrackingPrefix("1.1.1.42"));
        assertEquals("1.1.1.0/24", IpAddressUtil.normalizeTrackingPrefix("::ffff:1.1.1.99"));
        assertEquals("2606:4700:4700::/64", IpAddressUtil.normalizeTrackingPrefix("2606:4700:4700::1111"));
        assertEquals("2001:db8:0:1::/64", IpAddressUtil.normalizeTrackingPrefix("2001:0db8:0000:0001:abcd:ef01:2345:6789"));
        assertEquals("2a01:4f8:1c17:4a2b::/64", IpAddressUtil.normalizeTrackingPrefix("2a01:4f8:1c17:4a2b:ffff:ffff:ffff:ffff"));
        assertEquals("::/64", IpAddressUtil.normalizeTrackingPrefix("::1"));
    }

    @Test
    void stripsBogonsFromSupernetsCleanly() {
        // Pure bogon blocks -> completely removed
        assertTrue(IpAddressUtil.stripBogonsV4(IpAddressUtil.parseIpv4Cidr("10.0.0.0/8")).isEmpty());
        assertTrue(IpAddressUtil.stripBogonsV4(IpAddressUtil.parseIpv4Cidr("100.64.0.0/10")).isEmpty());
        assertTrue(IpAddressUtil.stripBogonsV4(IpAddressUtil.parseIpv4Cidr("224.0.0.0/3")).isEmpty());
        assertTrue(IpAddressUtil.stripBogonsV6(IpAddressUtil.parseIpv6Cidr("fc00::/7")).isEmpty());
        assertTrue(IpAddressUtil.stripBogonsV6(IpAddressUtil.parseIpv6Cidr("64:ff9b::/96")).isEmpty());

        // Supernet 100.0.0.0/8 overlapping CGNAT 100.64.0.0/10 -> splits cleanly into 100.0.0.0/10 + 100.128.0.0/9
        List<IpAddressUtil.Ipv4Cidr> stripped = IpAddressUtil.stripBogonsV4(IpAddressUtil.parseIpv4Cidr("100.0.0.0/8"));
        assertEquals(2, stripped.size());
        assertEquals("100.0.0.0/10", stripped.get(0).toString());
        assertEquals("100.128.0.0/9", stripped.get(1).toString());
    }

    @Test
    void rangeToCidrsRoundTripsFullAndArbitraryRanges() {
        List<IpAddressUtil.Ipv4Cidr> fullV4 = IpAddressUtil.rangeToCidrsV4(0L, 0xFFFFFFFFL);
        assertEquals(1, fullV4.size());
        assertEquals("0.0.0.0/0", fullV4.get(0).toString());

        List<IpAddressUtil.Ipv6Cidr> fullV6 = IpAddressUtil.rangeToCidrsV6(0L, 0L, -1L, -1L);
        assertEquals(1, fullV6.size());
        assertEquals("::/0", fullV6.get(0).toString());
    }
}
