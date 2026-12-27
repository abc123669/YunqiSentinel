package cn.yunqimc.sentinel.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class CryptoUtilsTest {

    @Test
    void sha256MatchesNistVectors() {
        assertEquals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                CryptoUtils.sha256Hex("")
        );
        assertEquals(CryptoUtils.EMPTY_SHA256_HEX, CryptoUtils.sha256Hex(new byte[0]));
        assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                CryptoUtils.sha256Hex("abc")
        );
    }

    @Test
    void merkleDomainSeparationPreventsSecondPreimage() {
        byte[] left = CryptoUtils.sha256("left");
        byte[] right = CryptoUtils.sha256("right");

        byte[] combined = new byte[left.length + right.length];
        System.arraycopy(left, 0, combined, 0, left.length);
        System.arraycopy(right, 0, combined, left.length, right.length);

        byte[] leafOfCombined = CryptoUtils.merkleLeaf(combined);
        byte[] internalNode = CryptoUtils.merkleNode(left, right);
        assertFalse(CryptoUtils.constantTimeEquals(leafOfCombined, internalNode));

        // Verify exact prefix bytes 0x00 and 0x01.
        byte[] expectedLeafInput = new byte[1 + combined.length];
        expectedLeafInput[0] = 0x00;
        System.arraycopy(combined, 0, expectedLeafInput, 1, combined.length);
        assertArrayEquals(CryptoUtils.sha256(expectedLeafInput), leafOfCombined);

        byte[] expectedNodeInput = new byte[1 + combined.length];
        expectedNodeInput[0] = 0x01;
        System.arraycopy(combined, 0, expectedNodeInput, 1, combined.length);
        assertArrayEquals(CryptoUtils.sha256(expectedNodeInput), internalNode);
    }

    @Test
    void hmacSha256MatchesRfc4231TestCase2() {
        byte[] key = "Jefe".getBytes(StandardCharsets.UTF_8);
        byte[] data = "what do ya want for nothing?".getBytes(StandardCharsets.UTF_8);
        assertEquals(
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                CryptoUtils.toHex(CryptoUtils.hmacSha256(key, data))
        );
    }

    @Test
    void base64UrlRoundTripAndUnpadded() {
        byte[] raw = new byte[] { (byte) 0xfb, (byte) 0xff, (byte) 0xfe, 0x01, 0x02 };
        String encoded = CryptoUtils.base64UrlEncode(raw);
        assertFalse(encoded.contains("+"));
        assertFalse(encoded.contains("/"));
        assertFalse(encoded.contains("="));
        assertArrayEquals(raw, CryptoUtils.base64UrlDecode(encoded));
    }

    @Test
    void constantTimeEqualsAndRandomNonces() {
        assertTrue(CryptoUtils.constantTimeEquals("abc".getBytes(StandardCharsets.UTF_8), "abc".getBytes(StandardCharsets.UTF_8)));
        assertFalse(CryptoUtils.constantTimeEquals("abc".getBytes(StandardCharsets.UTF_8), "abd".getBytes(StandardCharsets.UTF_8)));
        assertFalse(CryptoUtils.constantTimeEquals((byte[]) null, (byte[]) null));
        assertFalse(CryptoUtils.constantTimeEquals("abc", null));
        assertTrue(CryptoUtils.constantTimeEquals("hello", "hello"));

        Set<String> nonces = new HashSet<>();
        for (int i = 0; i < 64; i++) {
            String n = CryptoUtils.randomNonceBase64Url(16);
            assertEquals(16, CryptoUtils.base64UrlDecode(n).length);
            assertTrue(nonces.add(n));
        }
        assertThrows(IllegalArgumentException.class, () -> CryptoUtils.randomNonceBase64Url(0));
    }
}
