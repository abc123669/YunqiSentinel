package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.zip.GZIPInputStream;

/**
 * High-performance streaming parsers for all supported open IP intelligence feed formats:
 * Spamhaus DROP/ASN NDJSON, FireHOL/X4BNet/Cloudflare netset &amp; CIDR lists (with automatic
 * RFC 1918 / RFC 6598 CGNAT / bogon stripping), plain IP lists (IPsum, Tor), AWS/GCP/Fastly JSON,
 * and streaming GZIP/plain {@code ip2asn-combined.tsv.gz}.
 */
public final class FeedParsers {

    private static final int IO_BUFFER_SIZE = 64 * 1024;

    private FeedParsers() {}

    /**
     * Dispatches to the appropriate parser based on {@link OpenFeedCatalog.FeedDefinition#format()}.
     *
     * @return number of parsed and accepted entries added to the builder
     */
    public static int parse(
            OpenFeedCatalog.FeedDefinition feed,
            InputStream input,
            DualStackIpIndex.Builder builder
    ) throws IOException {
        Objects.requireNonNull(feed, "feed");
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(builder, "builder");

        return switch (feed.format()) {
            case SPAMHAUS_DROP_NDJSON ->
                    parseSpamhausDropNdjson(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case SPAMHAUS_ASN_NDJSON ->
                    parseSpamhausAsnNdjson(input, builder);
            case NETSET_CIDR ->
                    parseNetsetCidr(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case PLAIN_IP_LIST ->
                    parsePlainIpList(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case AWS_IP_RANGES_JSON ->
                    parseAwsJson(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case GCP_IP_RANGES_JSON ->
                    parseGcpJson(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case FASTLY_IP_RANGES_JSON ->
                    parseFastlyJson(input, builder, feed.category(), feed.id(), feed.stripBogons());
            case IPTOASN_TSV_GZ ->
                    parseIpToAsnTsvAuto(input, builder);
        };
    }

    /**
     * Parses Spamhaus DROP IPv4/IPv6 NDJSON ({@code drop_v4.json}, {@code drop_v6.json}).
     * Skips footer metadata records (e.g. {@code {"type":"metadata",...}}).
     */
    public static int parseSpamhausDropNdjson(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        int count = 0;
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8), IO_BUFFER_SIZE);
        String line;
        while ((line = reader.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.charAt(0) != '{') {
                continue;
            }
            try {
                JsonElement el = JsonParser.parseString(trimmed);
                if (!el.isJsonObject()) {
                    continue;
                }
                JsonObject obj = el.getAsJsonObject();
                JsonElement cidrEl = obj.get("cidr");
                if (cidrEl == null || !cidrEl.isJsonPrimitive()) {
                    continue;
                }
                count += addCidrEntry(cidrEl.getAsString(), builder, category, feedId, stripBogons);
            } catch (JsonSyntaxException ignored) {
                // Skip malformed lines resiliently
            }
        }
        return count;
    }

    /**
     * Parses Spamhaus ASN-DROP NDJSON ({@code asndrop.json}).
     */
    public static int parseSpamhausAsnNdjson(InputStream input, DualStackIpIndex.Builder builder) throws IOException {
        int count = 0;
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8), IO_BUFFER_SIZE);
        String line;
        while ((line = reader.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.charAt(0) != '{') {
                continue;
            }
            try {
                JsonElement el = JsonParser.parseString(trimmed);
                if (!el.isJsonObject()) {
                    continue;
                }
                JsonObject obj = el.getAsJsonObject();
                JsonElement asnEl = obj.get("asn");
                if (asnEl == null || !asnEl.isJsonPrimitive()) {
                    continue;
                }
                int asn = asnEl.getAsInt();
                if (asn > 0) {
                    builder.addDroppedAsn(asn);
                    count++;
                }
            } catch (JsonSyntaxException | NumberFormatException ignored) {
                // Skip metadata or malformed lines
            }
        }
        return count;
    }

    /**
     * Parses Netset / CIDR text lists (FireHOL Level 1, X4BNet VPN/DC v4 &amp; v6, Cloudflare v4 &amp; v6).
     * Automatically strips RFC 1918, RFC 6598 CGNAT, loopback, link-local, multicast, TEST-NET,
     * ULA, and NAT64 bogons when {@code stripBogons == true}.
     */
    public static int parseNetsetCidr(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        int count = 0;
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8), IO_BUFFER_SIZE);
        String line;
        while ((line = reader.readLine()) != null) {
            String token = extractFirstToken(line);
            if (token == null) {
                continue;
            }
            count += addCidrEntry(token, builder, category, feedId, stripBogons);
        }
        return count;
    }

    /**
     * Parses plain IP lists (Tor Bulk Exit List, IPsum Level 3 where lines may contain trailing hit-count columns).
     */
    public static int parsePlainIpList(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        // Supports single IPs (with optional trailing metadata columns) as well as CIDRs
        return parseNetsetCidr(input, builder, category, feedId, stripBogons);
    }

    /**
     * Parses Amazon Web Services official {@code ip-ranges.json}.
     */
    public static int parseAwsJson(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        int count = 0;
        try (InputStreamReader reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
            JsonElement rootEl = JsonParser.parseReader(reader);
            if (!rootEl.isJsonObject()) {
                return 0;
            }
            JsonObject root = rootEl.getAsJsonObject();
            JsonArray prefixes = root.getAsJsonArray("prefixes");
            if (prefixes != null) {
                for (JsonElement el : prefixes) {
                    if (el.isJsonObject()) {
                        JsonElement p = el.getAsJsonObject().get("ip_prefix");
                        if (p != null && p.isJsonPrimitive()) {
                            count += addCidrEntry(p.getAsString(), builder, category, feedId, stripBogons);
                        }
                    }
                }
            }
            JsonArray v6Prefixes = root.getAsJsonArray("ipv6_prefixes");
            if (v6Prefixes != null) {
                for (JsonElement el : v6Prefixes) {
                    if (el.isJsonObject()) {
                        JsonElement p = el.getAsJsonObject().get("ipv6_prefix");
                        if (p != null && p.isJsonPrimitive()) {
                            count += addCidrEntry(p.getAsString(), builder, category, feedId, stripBogons);
                        }
                    }
                }
            }
        } catch (JsonSyntaxException e) {
            throw new IOException("Invalid AWS IP ranges JSON", e);
        }
        return count;
    }

    /**
     * Parses Google Cloud Platform official {@code cloud.json} / {@code goog.json}.
     */
    public static int parseGcpJson(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        int count = 0;
        try (InputStreamReader reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
            JsonElement rootEl = JsonParser.parseReader(reader);
            if (!rootEl.isJsonObject()) {
                return 0;
            }
            JsonArray prefixes = rootEl.getAsJsonObject().getAsJsonArray("prefixes");
            if (prefixes != null) {
                for (JsonElement el : prefixes) {
                    if (!el.isJsonObject()) {
                        continue;
                    }
                    JsonObject obj = el.getAsJsonObject();
                    JsonElement v4 = obj.get("ipv4Prefix");
                    if (v4 != null && v4.isJsonPrimitive()) {
                        count += addCidrEntry(v4.getAsString(), builder, category, feedId, stripBogons);
                    }
                    JsonElement v6 = obj.get("ipv6Prefix");
                    if (v6 != null && v6.isJsonPrimitive()) {
                        count += addCidrEntry(v6.getAsString(), builder, category, feedId, stripBogons);
                    }
                }
            }
        } catch (JsonSyntaxException e) {
            throw new IOException("Invalid GCP IP ranges JSON", e);
        }
        return count;
    }

    /**
     * Parses Fastly official {@code public-ip-list} JSON.
     */
    public static int parseFastlyJson(
            InputStream input,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) throws IOException {
        int count = 0;
        try (InputStreamReader reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
            JsonElement rootEl = JsonParser.parseReader(reader);
            if (!rootEl.isJsonObject()) {
                return 0;
            }
            JsonObject root = rootEl.getAsJsonObject();
            count += addJsonStringArray(root.getAsJsonArray("addresses"), builder, category, feedId, stripBogons);
            count += addJsonStringArray(root.getAsJsonArray("ipv6_addresses"), builder, category, feedId, stripBogons);
        } catch (JsonSyntaxException e) {
            throw new IOException("Invalid Fastly IP ranges JSON", e);
        }
        return count;
    }

    /**
     * Streaming parser for {@code ip2asn-combined.tsv.gz} (auto-detecting GZIP magic header vs plain TSV).
     *
     * <p>Format: {@code start_ip\tend_ip\tAS_number\tcountry_code\tAS_description}.
     * Skips unrouted {@code asn == 0} rows immediately and parses IPv4/IPv6 primitives directly
     * into the compact interval tables with zero regex or per-row object allocations.
     */
    public static int parseIpToAsnTsvAuto(InputStream rawInput, DualStackIpIndex.Builder builder) throws IOException {
        BufferedInputStream buffered = new BufferedInputStream(rawInput, IO_BUFFER_SIZE);
        buffered.mark(2);
        int b1 = buffered.read();
        int b2 = buffered.read();
        buffered.reset();
        InputStream stream = (b1 == 0x1F && b2 == 0x8B)
                ? new GZIPInputStream(buffered, IO_BUFFER_SIZE)
                : buffered;
        return parseIpToAsnTsv(stream, builder);
    }

    /**
     * Parses uncompressed IPtoASN TSV stream directly into {@link DualStackIpIndex.Builder}'s
     * primitive interval tables.
     */
    public static int parseIpToAsnTsv(InputStream input, DualStackIpIndex.Builder builder) throws IOException {
        int count = 0;
        long[] startV6 = new long[2];
        long[] endV6 = new long[2];
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8), IO_BUFFER_SIZE);
        String line;
        while ((line = reader.readLine()) != null) {
            int len = line.length();
            if (len == 0 || line.charAt(0) == '#') {
                continue;
            }
            int t1 = line.indexOf('\t');
            if (t1 <= 0) {
                continue;
            }
            int t2 = line.indexOf('\t', t1 + 1);
            if (t2 <= t1 + 1) {
                continue;
            }
            int t3 = line.indexOf('\t', t2 + 1);
            if (t3 <= t2 + 1) {
                continue;
            }
            int asn = IpAddressUtil.parseNonNegativeInt(line, t2 + 1, t3);
            if (asn <= 0) {
                continue; // Fast-skip unrouted ("0\tNone\tNot routed") entries
            }
            int t4 = line.indexOf('\t', t3 + 1);
            String cc;
            String org;
            if (t4 < 0) {
                cc = line.substring(t3 + 1).trim();
                org = "";
            } else {
                cc = line.substring(t3 + 1, t4).trim();
                org = line.substring(t4 + 1).trim();
            }
            if ("None".equalsIgnoreCase(cc)) {
                cc = "";
            }

            boolean isV6 = indexOfChar(line, ':', 0, t1) >= 0;
            if (isV6) {
                if (IpAddressUtil.parseIpv6ToLongs(line, 0, t1, startV6)
                        && IpAddressUtil.parseIpv6ToLongs(line, t1 + 1, t2, endV6)) {
                    builder.addAsnRangeV6(startV6[0], startV6[1], endV6[0], endV6[1], asn, cc, org);
                    count++;
                }
            } else {
                long sV4 = IpAddressUtil.parseIpv4ToUnsignedLong(line, 0, t1);
                long eV4 = IpAddressUtil.parseIpv4ToUnsignedLong(line, t1 + 1, t2);
                if (sV4 >= 0L && eV4 >= sV4) {
                    builder.addAsnRangeV4((int) sV4, (int) eV4, asn, cc, org);
                    count++;
                }
            }
        }
        return count;
    }

    // ---- Internal Helpers ----

    private static int addJsonStringArray(
            JsonArray arr,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) {
        if (arr == null) {
            return 0;
        }
        int count = 0;
        for (JsonElement el : arr) {
            if (el.isJsonPrimitive()) {
                count += addCidrEntry(el.getAsString(), builder, category, feedId, stripBogons);
            }
        }
        return count;
    }

    private static int addCidrEntry(
            String token,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) {
        if (token == null || token.isEmpty()) {
            return 0;
        }
        String s = token.trim();
        if (s.isEmpty()) {
            return 0;
        }
        try {
            if (s.indexOf(':') >= 0) {
                IpAddressUtil.Ipv6Cidr cidr = IpAddressUtil.parseIpv6Cidr(s);
                // Canonicalize IPv4-mapped IPv6 CIDRs strictly inside ::ffff:0:0/96
                if (cidr.prefixLength() >= 96 && IpAddressUtil.isIpv4Mapped(cidr.networkHi(), cidr.networkLo())) {
                    if (cidr.prefixLength() == 96) {
                        return 0; // Never treat ::ffff:0:0/96 as 0.0.0.0/0
                    }
                    IpAddressUtil.Ipv4Cidr v4 = new IpAddressUtil.Ipv4Cidr((int) cidr.networkLo(), cidr.prefixLength() - 96);
                    return addV4Cidr(v4, builder, category, feedId, stripBogons);
                }
                if (stripBogons) {
                    List<IpAddressUtil.Ipv6Cidr> clean = IpAddressUtil.stripBogonsV6(cidr);
                    for (IpAddressUtil.Ipv6Cidr part : clean) {
                        builder.addIpv6Cidr(part.networkHi(), part.networkLo(), part.prefixLength(), category, feedId);
                    }
                    return clean.size();
                } else {
                    builder.addIpv6Cidr(cidr.networkHi(), cidr.networkLo(), cidr.prefixLength(), category, feedId);
                    return 1;
                }
            } else {
                IpAddressUtil.Ipv4Cidr cidr = IpAddressUtil.parseIpv4Cidr(s);
                return addV4Cidr(cidr, builder, category, feedId, stripBogons);
            }
        } catch (IllegalArgumentException ignored) {
            return 0;
        }
    }

    private static int addV4Cidr(
            IpAddressUtil.Ipv4Cidr cidr,
            DualStackIpIndex.Builder builder,
            IpCategory category,
            String feedId,
            boolean stripBogons
    ) {
        if (stripBogons) {
            List<IpAddressUtil.Ipv4Cidr> clean = IpAddressUtil.stripBogonsV4(cidr);
            for (IpAddressUtil.Ipv4Cidr part : clean) {
                builder.addIpv4Cidr(part.network(), part.prefixLength(), category, feedId);
            }
            return clean.size();
        } else {
            builder.addIpv4Cidr(cidr.network(), cidr.prefixLength(), category, feedId);
            return 1;
        }
    }

    /**
     * Extracts the first non-comment whitespace-delimited token from a line, or {@code null} if blank/comment.
     */
    private static String extractFirstToken(String line) {
        int len = line.length();
        int start = 0;
        while (start < len && line.charAt(start) <= ' ') {
            start++;
        }
        if (start >= len) {
            return null;
        }
        char first = line.charAt(start);
        if (first == '#' || first == ';') {
            return null;
        }
        int end = start;
        while (end < len) {
            char c = line.charAt(end);
            if (c <= ' ' || c == '#' || c == ';') {
                break;
            }
            end++;
        }
        return end > start ? line.substring(start, end) : null;
    }

    private static int indexOfChar(String s, char target, int start, int end) {
        for (int i = start; i < end; i++) {
            if (s.charAt(i) == target) {
                return i;
            }
        }
        return -1;
    }
}
