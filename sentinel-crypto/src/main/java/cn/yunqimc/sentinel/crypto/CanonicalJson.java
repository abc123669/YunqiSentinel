package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.internal.LazilyParsedNumber;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) serializer over Gson {@link JsonElement}.
 *
 * <ul>
 *   <li>Object keys sorted strictly by UTF-16 code units (RFC 8785 Section 3.2.3).</li>
 *   <li>Zero insignificant whitespace.</li>
 *   <li>Standard RFC 8785 Section 3.2.2.2 string escaping (lowercase hex for control characters U+0000..U+001F, unescaped {@code /}).</li>
 *   <li>ECMAScript / IEEE-754 normalized number formatting (RFC 8785 Section 3.2.2.3) with exact 64-bit integer preservation.</li>
 * </ul>
 */
public final class CanonicalJson {
    private static final char[] LOWER_HEX = "0123456789abcdef".toCharArray();

    private CanonicalJson() {}

    /**
     * Serializes any Java object via {@link SentinelGson#compact()} and canonicalizes it per RFC 8785.
     */
    public static String canonicalize(Object object) {
        if (object == null) {
            return "null";
        }
        if (object instanceof JsonElement element) {
            return canonicalizeElement(element);
        }
        JsonElement tree = SentinelGson.compact().toJsonTree(object);
        return canonicalizeElement(tree);
    }

    /**
     * Parses a JSON string and returns its RFC 8785 canonical representation.
     */
    public static String canonicalizeJson(String json) {
        Objects.requireNonNull(json, "json");
        if (json.isBlank()) {
            throw new IllegalArgumentException("JSON input must not be blank");
        }
        JsonElement element = JsonParser.parseString(json);
        return canonicalizeElement(element);
    }

    /**
     * Canonicalizes a Gson {@link JsonElement} per RFC 8785.
     */
    public static String canonicalizeElement(JsonElement element) {
        StringBuilder sb = new StringBuilder();
        writeElement(element, sb);
        return sb.toString();
    }

    public static byte[] canonicalizeUtf8(Object object) {
        return canonicalize(object).getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] canonicalizeJsonUtf8(String json) {
        return canonicalizeJson(json).getBytes(StandardCharsets.UTF_8);
    }

    private static void writeElement(JsonElement element, StringBuilder sb) {
        if (element == null || element.isJsonNull()) {
            sb.append("null");
            return;
        }
        if (element.isJsonPrimitive()) {
            writePrimitive(element.getAsJsonPrimitive(), sb);
            return;
        }
        if (element.isJsonArray()) {
            writeArray(element.getAsJsonArray(), sb);
            return;
        }
        if (element.isJsonObject()) {
            writeObject(element.getAsJsonObject(), sb);
            return;
        }
        throw new IllegalArgumentException("Unsupported JsonElement type: " + element.getClass().getName());
    }

    private static void writeObject(JsonObject obj, StringBuilder sb) {
        // Java String natural order compares UTF-16 code units, matching RFC 8785 Section 3.2.3.
        TreeMap<String, JsonElement> sorted = new TreeMap<>();
        for (Map.Entry<String, JsonElement> entry : obj.entrySet()) {
            sorted.put(entry.getKey(), entry.getValue());
        }
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, JsonElement> entry : sorted.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            writeString(entry.getKey(), sb);
            sb.append(':');
            writeElement(entry.getValue(), sb);
        }
        sb.append('}');
    }

    private static void writeArray(JsonArray array, StringBuilder sb) {
        sb.append('[');
        for (int i = 0; i < array.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            writeElement(array.get(i), sb);
        }
        sb.append(']');
    }

    private static void writePrimitive(JsonPrimitive primitive, StringBuilder sb) {
        if (primitive.isBoolean()) {
            sb.append(primitive.getAsBoolean() ? "true" : "false");
        } else if (primitive.isString()) {
            writeString(primitive.getAsString(), sb);
        } else if (primitive.isNumber()) {
            writeNumber(primitive.getAsNumber(), sb);
        } else {
            throw new IllegalArgumentException("Unsupported JsonPrimitive: " + primitive);
        }
    }

    static void writeString(String value, StringBuilder sb) {
        sb.append('"');
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException(
                            "RFC 8785 forbids lone UTF-16 high surrogate U+"
                                    + String.format("%04X", (int) c) + " at index " + i
                    );
                }
                sb.append(c);
                sb.append(value.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException(
                        "RFC 8785 forbids lone UTF-16 low surrogate U+"
                                + String.format("%04X", (int) c) + " at index " + i
                );
            }
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append("\\u00");
                        sb.append(LOWER_HEX[(c >>> 4) & 0x0F]);
                        sb.append(LOWER_HEX[c & 0x0F]);
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void writeNumber(Number number, StringBuilder sb) {
        if (number instanceof Byte || number instanceof Short || number instanceof Integer || number instanceof Long) {
            sb.append(number.longValue());
            return;
        }
        if (number instanceof LazilyParsedNumber) {
            String raw = number.toString();
            if (isPlainIntegerLiteral(raw)) {
                try {
                    long parsed = Long.parseLong(raw);
                    sb.append(parsed == 0L ? "0" : Long.toString(parsed));
                    return;
                } catch (NumberFormatException ignored) {
                    // Exceeds signed 64-bit integer range (e.g. 10^20); format via IEEE-754 double per RFC 8785.
                }
            }
        }
        double d = number.doubleValue();
        formatEcmaDouble(d, sb);
    }

    private static boolean isPlainIntegerLiteral(String raw) {
        if (raw == null || raw.isEmpty()) {
            return false;
        }
        int start = 0;
        if (raw.charAt(0) == '-') {
            if (raw.length() == 1) {
                return false;
            }
            start = 1;
        }
        for (int i = start; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /**
     * Formats an IEEE 754 binary64 {@code double} according to ECMAScript {@code Number::toString}
     * as mandated by RFC 8785 Section 3.2.2.3.
     *
     * <p>Java 21's {@link Double#toString(double)} implements Schubfach shortest-round-trip decimal
     * conversion with IEEE 754 round-to-nearest-even tie breaking, matching ECMAScript's digit sequence.
     */
    static void formatEcmaDouble(double d, StringBuilder sb) {
        if (!Double.isFinite(d)) {
            throw new IllegalArgumentException("RFC 8785 forbids non-finite JSON numbers: " + d);
        }
        if (d == 0.0d) {
            // Normalizes both +0.0 and -0.0 to "0".
            sb.append('0');
            return;
        }
        if (d < 0.0d) {
            sb.append('-');
            d = -d;
        }

        // Parse Double.toString(d) into significant digits (no leading/trailing zeros) and base-10 exponent e
        // such that d = (digits[0].digits[1..]) * 10^e.
        String javaStr = Double.toString(d);
        int ePos = javaStr.indexOf('E');
        String mantissa = (ePos >= 0) ? javaStr.substring(0, ePos) : javaStr;
        int exp = (ePos >= 0) ? Integer.parseInt(javaStr.substring(ePos + 1)) : 0;

        int dotPos = mantissa.indexOf('.');
        String rawDigits;
        int firstDigitPos = -1;
        if (dotPos >= 0) {
            rawDigits = mantissa.substring(0, dotPos) + mantissa.substring(dotPos + 1);
            // Position of decimal point relative to start of rawDigits is dotPos.
            for (int i = 0; i < rawDigits.length(); i++) {
                if (rawDigits.charAt(i) != '0') {
                    firstDigitPos = i;
                    break;
                }
            }
            // Value = (rawDigits[firstDigitPos] . rest) * 10^(dotPos - 1 - firstDigitPos + exp)
            exp += (dotPos - 1 - firstDigitPos);
        } else {
            rawDigits = mantissa;
            for (int i = 0; i < rawDigits.length(); i++) {
                if (rawDigits.charAt(i) != '0') {
                    firstDigitPos = i;
                    break;
                }
            }
            exp += (rawDigits.length() - 1 - firstDigitPos);
        }

        int lastNonZero = rawDigits.length() - 1;
        while (lastNonZero > firstDigitPos && rawDigits.charAt(lastNonZero) == '0') {
            lastNonZero--;
        }
        String digits = rawDigits.substring(firstDigitPos, lastNonZero + 1);
        int k = digits.length();

        // ECMAScript Number::toString: fixed notation for 10^-6 <= |d| < 10^21 (i.e. -6 <= exp <= 20).
        if (exp >= -6 && exp <= 20) {
            if (exp >= k - 1) {
                sb.append(digits);
                for (int i = 0; i < exp - (k - 1); i++) {
                    sb.append('0');
                }
            } else if (exp >= 0) {
                sb.append(digits, 0, exp + 1);
                sb.append('.');
                sb.append(digits, exp + 1, k);
            } else {
                sb.append("0.");
                for (int i = 0; i < -exp - 1; i++) {
                    sb.append('0');
                }
                sb.append(digits);
            }
        } else {
            sb.append(digits.charAt(0));
            if (k > 1) {
                sb.append('.');
                sb.append(digits, 1, k);
            }
            sb.append('e');
            if (exp >= 0) {
                sb.append('+');
            }
            sb.append(exp);
        }
    }
}
