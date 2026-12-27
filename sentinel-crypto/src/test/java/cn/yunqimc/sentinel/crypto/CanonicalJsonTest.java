package cn.yunqimc.sentinel.crypto;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class CanonicalJsonTest {

    @Test
    void rfc8785Utf16PropertySortingVector() {
        // RFC 8785 Section 3.2.3 official sorting test vector:
        // U+000D < U+0031 < U+0080 < U+20AC < U+1F600 (0xD83D 0xDE00) < U+FB33
        String input = """
                {
                  "\\u20ac": "Euro Sign",
                  "\\r": "Carriage Return",
                  "1": "One",
                  "\\u0080": "Control",
                  "\\ufb33": "Hebrew Letter Dalet With Dagesh",
                  "\\ud83d\\ude00": "Emoji: Grinning Face"
                }
                """;
        String canonical = CanonicalJson.canonicalizeJson(input);
        String expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\","
                + "\"\u20ac\":\"Euro Sign\",\"\ud83d\ude00\":\"Emoji: Grinning Face\","
                + "\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}";
        assertEquals(expected, canonical);
    }

    @Test
    void rfc8785NumberNormalizationVectors() {
        String input = """
                {
                  "numbers": [
                    333333333.33333329,
                    1E30,
                    4.50,
                    2e-3,
                    0.000000000000000000000000001,
                    -0.0,
                    0.0,
                    -0,
                    100.0,
                    1e2,
                    1e20,
                    1e21,
                    1e-6,
                    1e-7
                  ]
                }
                """;
        String expected = "{\"numbers\":["
                + "333333333.3333333,"
                + "1e+30,"
                + "4.5,"
                + "0.002,"
                + "1e-27,"
                + "0,"
                + "0,"
                + "0,"
                + "100,"
                + "100,"
                + "100000000000000000000,"
                + "1e+21,"
                + "0.000001,"
                + "1e-7"
                + "]}";
        assertEquals(expected, CanonicalJson.canonicalizeJson(input));
    }

    @Test
    void stringEscapingFollowsRfc8785() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("slashes", "https://mc.yunqimc.cn/a/b?x=1&y=<tag>");
        map.put("controls", "\u0000\u0007\b\t\n\u000b\f\r\u001f");
        map.put("quotes", "\"quoted\\path\"");
        map.put("unicode", "云栖哨兵-Sentinel");

        String canonical = CanonicalJson.canonicalize(map);
        String expected = "{\"controls\":\"\\u0000\\u0007\\b\\t\\n\\u000b\\f\\r\\u001f\","
                + "\"quotes\":\"\\\"quoted\\\\path\\\"\","
                + "\"slashes\":\"https://mc.yunqimc.cn/a/b?x=1&y=<tag>\","
                + "\"unicode\":\"云栖哨兵-Sentinel\"}";
        assertEquals(expected, canonical);
    }

    @Test
    void deterministicAcrossDifferentKeyOrdersAndWhitespace() {
        String a = "{ \"z\": 1, \"a\": { \"d\": true, \"c\": [3, 2, 1] }, \"m\": null }";
        String b = "{\"m\":null,\"a\":{\"c\":[3.0,2.0,1.0],\"d\":true},\"z\":1e0}";
        assertEquals(CanonicalJson.canonicalizeJson(a), CanonicalJson.canonicalizeJson(b));
        assertEquals("{\"a\":{\"c\":[3,2,1],\"d\":true},\"m\":null,\"z\":1}", CanonicalJson.canonicalizeJson(a));
    }

    @Test
    void preservesExact64BitLongAcrossObjectAndJson() {
        record Holder(long maxVal, long minVal, long zero) {}
        Holder h = new Holder(Long.MAX_VALUE, Long.MIN_VALUE, 0L);
        String fromObj = CanonicalJson.canonicalize(h);
        String fromJson = CanonicalJson.canonicalizeJson(fromObj);
        assertEquals("{\"maxVal\":9223372036854775807,\"minVal\":-9223372036854775808,\"zero\":0}", fromObj);
        assertEquals(fromObj, fromJson);
    }

    @Test
    void rejectsNonFiniteNumbersAndBlankJson() {
        assertEquals("null", CanonicalJson.canonicalize(null));
        assertThrows(IllegalArgumentException.class, () -> CanonicalJson.formatEcmaDouble(Double.NaN, new StringBuilder()));
        assertThrows(IllegalArgumentException.class, () -> CanonicalJson.formatEcmaDouble(Double.POSITIVE_INFINITY, new StringBuilder()));
        assertThrows(IllegalArgumentException.class, () -> CanonicalJson.formatEcmaDouble(Double.NEGATIVE_INFINITY, new StringBuilder()));
        assertThrows(IllegalArgumentException.class, () -> CanonicalJson.canonicalizeJson("   "));
        assertThrows(RuntimeException.class, () -> CanonicalJson.canonicalizeJson("{invalid"));
    }

    @Test
    void rejectsLoneUtf16SurrogatesBeforeUtf8Encoding() {
        String[] badStrings = new String[] {
                "\uD800",
                "\uD800a",
                "\uD800\uD801",
                "\uDC00",
                "abc\uDC00xyz",
                "\uDC00\uD800",
                "\uD83D\uDE00\uD800"
        };
        for (String bad : badStrings) {
            assertThrows(IllegalArgumentException.class,
                    () -> CanonicalJson.canonicalize(Map.of("v", bad)),
                    "Lone surrogate value must be rejected");
            assertThrows(IllegalArgumentException.class,
                    () -> CanonicalJson.canonicalizeUtf8(Map.of("v", bad)),
                    "Lone surrogate value must be rejected before UTF-8 encoding");
            assertThrows(IllegalArgumentException.class,
                    () -> CanonicalJson.canonicalize(Map.of(bad, "v")),
                    "Lone surrogate key must be rejected");
        }

        // JSON escape sequences producing lone surrogates must also be rejected
        assertThrows(IllegalArgumentException.class,
                () -> CanonicalJson.canonicalizeJson("{\"k\":\"\\ud800\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> CanonicalJson.canonicalizeJsonUtf8("{\"\\udc00\":\"v\"}"));
        assertThrows(IllegalArgumentException.class,
                () -> CanonicalJson.canonicalizeJson("{\"k\":\"\\udc00\\ud800\"}"));

        // Valid surrogate pair (U+1F600) continues to serialize and encode cleanly as 4-byte UTF-8
        byte[] emojiUtf8 = CanonicalJson.canonicalizeUtf8(Map.of("e", "\uD83D\uDE00"));
        byte[] questionUtf8 = CanonicalJson.canonicalizeUtf8(Map.of("e", "?"));
        assertFalse(java.util.Arrays.equals(emojiUtf8, questionUtf8));
        assertEquals("{\"e\":\"\uD83D\uDE00\"}", new String(emojiUtf8, java.nio.charset.StandardCharsets.UTF_8));
    }
}
