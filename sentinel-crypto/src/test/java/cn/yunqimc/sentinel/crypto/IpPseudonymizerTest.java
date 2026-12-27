package cn.yunqimc.sentinel.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class IpPseudonymizerTest {

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(long epochSec) {
            this.current = Instant.ofEpochSecond(epochSec);
        }

        void advanceSeconds(long sec) {
            this.current = this.current.plusSeconds(sec);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }

    @Test
    void exactHmacFormulaAndIpv4MappedIpv6Canonicalization() throws Exception {
        byte[] fixedKey = new byte[32];
        for (int i = 0; i < 32; i++) {
            fixedKey[i] = (byte) (0x40 + i);
        }
        MutableClock clock = new MutableClock(1_750_000_000L);
        IpPseudonymizer pseudonymizer = new IpPseudonymizer(clock, IpPseudonymizer.DEFAULT_EPOCH_DURATION_SEC, fixedKey);

        InetAddress ipv4 = IpPseudonymizer.parseIpLiteral("192.0.2.42");
        InetAddress mappedFromString = IpPseudonymizer.parseIpLiteral("::ffff:192.0.2.42");
        InetAddress mappedBracketed = IpPseudonymizer.parseIpLiteral("[::ffff:192.0.2.42]");
        // Explicit 16-byte Inet6Address with ::ffff:192.0.2.42
        byte[] rawMapped16 = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF,
                (byte) 192, 0, 2, 42
        };
        Inet6Address explicitMappedV6 = Inet6Address.getByAddress(null, rawMapped16, null);

        byte[] canonV4 = IpPseudonymizer.canonicalIpBytes(ipv4);
        assertEquals(4, canonV4.length);
        assertArrayEquals(canonV4, IpPseudonymizer.canonicalIpBytes(mappedFromString));
        assertArrayEquals(canonV4, IpPseudonymizer.canonicalIpBytes(mappedBracketed));
        assertArrayEquals(canonV4, IpPseudonymizer.canonicalIpBytes(explicitMappedV6));

        // Verify exact HMAC-SHA256(K_epoch, "YS-IP-V1|" || canonicalIpBytes)
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(fixedKey, "HmacSHA256"));
        mac.update("YS-IP-V1|".getBytes(StandardCharsets.UTF_8));
        mac.update(canonV4);
        String expectedV4Token = CryptoUtils.toHex(mac.doFinal());

        assertEquals(expectedV4Token, pseudonymizer.pseudonymize(ipv4));
        assertEquals(expectedV4Token, pseudonymizer.pseudonymize(mappedFromString));
        assertEquals(expectedV4Token, pseudonymizer.pseudonymize(explicitMappedV6));
        assertEquals(expectedV4Token, pseudonymizer.pseudonymize("::ffff:192.0.2.42"));

        // Native IPv6 uses exact 16 canonical bytes
        InetAddress ipv6 = IpPseudonymizer.parseIpLiteral("2001:db8:85a3::8a2e:370:7334");
        byte[] canonV6 = IpPseudonymizer.canonicalIpBytes(ipv6);
        assertEquals(16, canonV6.length);

        mac.reset();
        mac.update("YS-IP-V1|".getBytes(StandardCharsets.UTF_8));
        mac.update(canonV6);
        assertEquals(CryptoUtils.toHex(mac.doFinal()), pseudonymizer.pseudonymize(ipv6));
    }

    @Test
    void prefixNormalizationIpv4AndIpv6Rfc5952() throws Exception {
        assertEquals("203.0.113.0/24", IpPseudonymizer.normalizePrefix("203.0.113.45"));
        assertEquals("192.0.2.0/24", IpPseudonymizer.normalizePrefix("::ffff:192.0.2.99"));
        assertEquals("192.0.2.0/24", IpPseudonymizer.normalizePrefix56("192.0.2.99"));

        assertEquals("2001:db8:85a3::/64",
                IpPseudonymizer.normalizePrefix("2001:0db8:85a3:0000:1234:5678:9abc:def0"));
        assertEquals("2001:db8:85a3:ab00::/56",
                IpPseudonymizer.normalizePrefix56("2001:0db8:85a3:ab12:1234:5678:9abc:def0"));
        assertEquals("fe80::/64",
                IpPseudonymizer.normalizePrefix("fe80::1%eth0"));
        assertEquals("::/64",
                IpPseudonymizer.normalizePrefix("::1"));

        // DNS hostnames must be rejected without DNS resolution
        assertThrows(IllegalArgumentException.class, () -> IpPseudonymizer.parseIpLiteral("mc.yunqimc.cn"));
        assertThrows(IllegalArgumentException.class, () -> IpPseudonymizer.parseIpLiteral("localhost"));
        assertThrows(IllegalArgumentException.class, () -> IpPseudonymizer.parseIpLiteral("999.0.0.1"));
    }

    @Test
    void epochAutoRotationManualRotationAndPhysicalKeyShredding() {
        long startSec = IpPseudonymizer.DEFAULT_EPOCH_DURATION_SEC * 100L; // Exact epoch boundary
        MutableClock clock = new MutableClock(startSec);
        IpPseudonymizer pseudonymizer = new IpPseudonymizer(clock);

        byte[] epoch0KeyRef = pseudonymizer.activeKeyBytesForTest();
        assertFalse(isAllZero(epoch0KeyRef));

        long epoch0 = pseudonymizer.currentEpochId();
        String tok0 = pseudonymizer.pseudonymize("198.51.100.7");

        // Still within same 30-day epoch -> identical token
        clock.advanceSeconds(IpPseudonymizer.DEFAULT_EPOCH_DURATION_SEC - 1);
        assertEquals(epoch0, pseudonymizer.currentEpochId());
        assertEquals(tok0, pseudonymizer.pseudonymize("198.51.100.7"));

        // Crossing 30-day boundary triggers automatic rotation
        clock.advanceSeconds(1);
        long epoch1 = pseudonymizer.currentEpochId();
        assertEquals(epoch0 + 1, epoch1);
        String tok1 = pseudonymizer.pseudonymize("198.51.100.7");
        assertNotEquals(tok0, tok1);
        assertEquals(1, pseudonymizer.retainedOldKeyCount());

        byte[] epoch1KeyRef = pseudonymizer.activeKeyBytesForTest();
        assertNotSame(epoch0KeyRef, epoch1KeyRef);

        // Manual rotateEpoch() rotates immediately again
        long epoch2 = pseudonymizer.rotateEpoch();
        assertEquals(epoch1 + 1, epoch2);
        String tok2 = pseudonymizer.pseudonymize("198.51.100.7");
        assertNotEquals(tok1, tok2);
        assertEquals(2, pseudonymizer.retainedOldKeyCount());

        // shredOldKeys() physically zeroes BOTH retired key arrays in memory while keeping active key working
        int shredded = pseudonymizer.shredOldKeys();
        assertEquals(2, shredded);
        assertEquals(0, pseudonymizer.retainedOldKeyCount());
        assertArrayEquals(new byte[32], epoch0KeyRef, "Epoch 0 key array must be physically zeroed");
        assertArrayEquals(new byte[32], epoch1KeyRef, "Epoch 1 key array must be physically zeroed");
        assertEquals(tok2, pseudonymizer.pseudonymize("198.51.100.7"));

        // close() shreds active key as well
        byte[] epoch2KeyRef = pseudonymizer.activeKeyBytesForTest();
        pseudonymizer.close();
        assertArrayEquals(new byte[32], epoch2KeyRef, "Active key array must be zeroed on close()");
        assertThrows(IllegalStateException.class, () -> pseudonymizer.pseudonymize("198.51.100.7"));
    }

    @Test
    void parseIpLiteralRejectsMalformedInputsStrictlyWithoutDnsLookup() {
        String[] malformed = new String[] {
                "a:b.c",
                "a:b:c.d",
                "f:e.d",
                ":::",
                "2001:::1",
                "2001::db8::1",
                ":1:2:3:4:5:6:7",
                "1:2:3:4:5:6:7:",
                "::ffff:",
                "1:2:3:4:5:6:7:8:9",
                "1:2:3:4:5:6:7",
                "1:2:3:4:5:6:7::8",
                "12345::1",
                "::ffff:999.0.0.1",
                "::ffff:1.2.3.4:5",
                "::ffff:1.2.3.4::",
                "::1.2.3.4.",
                "::ffff:01.02.03.04",
                "1:2:3:4:5:6::192.0.2.1",
                ":192.0.2.1",
                "192.0.2.1:80",
                "01.2.3.4",
                "[192.0.2.1]",
                "[2001:db8::1",
                "192.0.2.1%eth0",
                "fe80::1%",
                ":",
                "",
                "   "
        };
        long startNs = System.nanoTime();
        for (String bad : malformed) {
            assertThrows(IllegalArgumentException.class,
                    () -> IpPseudonymizer.parseIpLiteral(bad),
                    "Malformed literal must be rejected: " + bad);
        }
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertTrue(elapsedMs < 1_000L,
                "Pure literal rejection must never perform blocking DNS lookups (took " + elapsedMs + "ms)");
    }

    @Test
    void parseIpLiteralHandlesValidIpv4Ipv6CompressionAndEmbeddedIpv4Forms() {
        assertArrayEquals(new byte[] {0, 0, 0, 0}, IpPseudonymizer.canonicalIpBytes("0.0.0.0"));
        assertArrayEquals(new byte[] {(byte) 255, (byte) 255, (byte) 255, (byte) 255},
                IpPseudonymizer.canonicalIpBytes("255.255.255.255"));

        assertArrayEquals(new byte[16], IpPseudonymizer.canonicalIpBytes("::"));
        byte[] loopbackV6 = new byte[16];
        loopbackV6[15] = 1;
        assertArrayEquals(loopbackV6, IpPseudonymizer.canonicalIpBytes("::1"));

        byte[] linkLocal = new byte[16];
        linkLocal[0] = (byte) 0xfe;
        linkLocal[1] = (byte) 0x80;
        assertArrayEquals(linkLocal, IpPseudonymizer.canonicalIpBytes("fe80::"));
        linkLocal[15] = 1;
        assertArrayEquals(linkLocal, IpPseudonymizer.canonicalIpBytes("[fe80::1%eth0]"));

        // IPv4-mapped IPv6 in full & compressed forms canonicalizes to 4-byte IPv4
        byte[] expectedV4 = new byte[] {(byte) 192, 0, 2, 42};
        assertArrayEquals(expectedV4, IpPseudonymizer.canonicalIpBytes("0:0:0:0:0:ffff:192.0.2.42"));
        assertArrayEquals(expectedV4, IpPseudonymizer.canonicalIpBytes("::FFFF:192.0.2.42"));

        // NAT64 well-known prefix 64:ff9b::192.0.2.33 and IPv4-compatible ::192.0.2.42 stay 16-byte IPv6
        byte[] nat64 = IpPseudonymizer.canonicalIpBytes("64:ff9b::192.0.2.33");
        assertEquals(16, nat64.length);
        assertEquals((byte) 0x00, nat64[0]);
        assertEquals((byte) 0x64, nat64[1]);
        assertEquals((byte) 0xff, nat64[2]);
        assertEquals((byte) 0x9b, nat64[3]);
        assertEquals((byte) 192, nat64[12]);
        assertEquals((byte) 33, nat64[15]);

        byte[] ipv4Compat = IpPseudonymizer.canonicalIpBytes("::192.0.2.42");
        assertEquals(16, ipv4Compat.length);
        assertEquals((byte) 192, ipv4Compat[12]);
        assertEquals((byte) 42, ipv4Compat[15]);

        byte[] singleZeroCompressed = IpPseudonymizer.canonicalIpBytes("1:2:3:4:5:6::8");
        assertEquals(16, singleZeroCompressed.length);
        assertEquals((byte) 0, singleZeroCompressed[12]);
        assertEquals((byte) 0, singleZeroCompressed[13]);
        assertEquals((byte) 8, singleZeroCompressed[15]);
    }

    private static boolean isAllZero(byte[] arr) {
        for (byte b : arr) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }
}
