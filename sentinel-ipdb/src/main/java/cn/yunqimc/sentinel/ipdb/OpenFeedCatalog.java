package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Live-verified, zero-API-key open IPv4/IPv6 threat, VPN, datacenter, CDN, and ASN feed catalog.
 * Supports per-feed enablement overrides and {@code raw.githubusercontent.com} mirror prefix rewriting.
 */
public final class OpenFeedCatalog {

    public static final String GITHUB_RAW_HOST = "raw.githubusercontent.com";

    public enum FeedFormat {
        SPAMHAUS_DROP_NDJSON,
        SPAMHAUS_ASN_NDJSON,
        NETSET_CIDR,
        PLAIN_IP_LIST,
        AWS_IP_RANGES_JSON,
        GCP_IP_RANGES_JSON,
        FASTLY_IP_RANGES_JSON,
        IPTOASN_TSV_GZ
    }

    /**
     * Immutable definition of a single open IP intelligence feed.
     */
    public record FeedDefinition(
            String id,
            String url,
            FeedFormat format,
            IpCategory category,
            boolean enabledByDefault,
            boolean stripBogons,
            boolean optionalLarge,
            String description
    ) {
        public FeedDefinition {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(url, "url");
            Objects.requireNonNull(format, "format");
        }

        public FeedDefinition withEnabled(boolean enabled) {
            return new FeedDefinition(id, url, format, category, enabled, stripBogons, optionalLarge, description);
        }

        public FeedDefinition withUrl(String newUrl) {
            return new FeedDefinition(id, newUrl, format, category, enabledByDefault, stripBogons, optionalLarge, description);
        }
    }

    /**
     * Runtime feed catalog configuration (per-feed enable/disable overrides + GitHub mirror prefix).
     */
    public record CatalogConfig(
            String githubMirrorPrefix,
            Map<String, Boolean> enabledOverrides,
            boolean enableLargeAsnFeed
    ) {
        public CatalogConfig {
            githubMirrorPrefix = githubMirrorPrefix == null ? "" : githubMirrorPrefix.trim();
            enabledOverrides = enabledOverrides == null ? Map.of() : Map.copyOf(enabledOverrides);
        }

        public static CatalogConfig defaults() {
            return new CatalogConfig("", Map.of(), false);
        }

        public static CatalogConfig withGithubMirror(String mirrorPrefix) {
            return new CatalogConfig(mirrorPrefix, Map.of(), false);
        }

        public boolean isEnabled(FeedDefinition feed) {
            Boolean override = enabledOverrides.get(feed.id());
            if (override != null) {
                return override;
            }
            if (feed.optionalLarge()) {
                return enableLargeAsnFeed;
            }
            return feed.enabledByDefault();
        }
    }

    public static final FeedDefinition SPAMHAUS_DROP_V4 = new FeedDefinition(
            "spamhaus_drop_v4",
            "https://www.spamhaus.org/drop/drop_v4.json",
            FeedFormat.SPAMHAUS_DROP_NDJSON,
            IpCategory.MALICIOUS_DROP,
            true,
            true,
            false,
            "Spamhaus DROP IPv4 hijacked/botnet netblocks (NDJSON)"
    );

    public static final FeedDefinition SPAMHAUS_DROP_V6 = new FeedDefinition(
            "spamhaus_drop_v6",
            "https://www.spamhaus.org/drop/drop_v6.json",
            FeedFormat.SPAMHAUS_DROP_NDJSON,
            IpCategory.MALICIOUS_DROP,
            true,
            true,
            false,
            "Spamhaus DROP IPv6 hijacked/botnet netblocks (NDJSON)"
    );

    public static final FeedDefinition SPAMHAUS_ASN_DROP = new FeedDefinition(
            "spamhaus_asn_drop",
            "https://www.spamhaus.org/drop/asndrop.json",
            FeedFormat.SPAMHAUS_ASN_NDJSON,
            IpCategory.MALICIOUS_DROP,
            true,
            false,
            false,
            "Spamhaus ASN-DROP bulletproof/malicious ASNs (NDJSON)"
    );

    public static final FeedDefinition FIREHOL_L1 = new FeedDefinition(
            "firehol_l1",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            FeedFormat.NETSET_CIDR,
            IpCategory.MALICIOUS_DROP,
            true,
            true,
            false,
            "FireHOL Level 1 aggregated high-confidence blocklist (bogons/RFC1918/CGNAT auto-stripped)"
    );

    public static final FeedDefinition IPSUM_L3 = new FeedDefinition(
            "ipsum_l3",
            "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
            FeedFormat.PLAIN_IP_LIST,
            IpCategory.MALICIOUS_DROP,
            true,
            true,
            false,
            "IPsum Level 3 (>=3 blacklist consensus malicious IPs)"
    );

    public static final FeedDefinition TOR_EXITS = new FeedDefinition(
            "tor_exits",
            "https://check.torproject.org/torbulkexitlist",
            FeedFormat.PLAIN_IP_LIST,
            IpCategory.TOR_EXIT,
            true,
            true,
            false,
            "Tor Project official bulk exit node list"
    );

    public static final FeedDefinition X4BNET_VPN_V4 = new FeedDefinition(
            "x4bnet_vpn_v4",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
            FeedFormat.NETSET_CIDR,
            IpCategory.VPN,
            true,
            true,
            false,
            "X4BNet commercial VPN IPv4 ranges"
    );

    public static final FeedDefinition X4BNET_VPN_V6 = new FeedDefinition(
            "x4bnet_vpn_v6",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
            FeedFormat.NETSET_CIDR,
            IpCategory.VPN,
            true,
            true,
            false,
            "X4BNet commercial VPN IPv6 ranges"
    );

    public static final FeedDefinition X4BNET_DC_V4 = new FeedDefinition(
            "x4bnet_dc_v4",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
            FeedFormat.NETSET_CIDR,
            IpCategory.DATACENTER,
            true,
            true,
            false,
            "X4BNet datacenter/hosting IPv4 ranges"
    );

    public static final FeedDefinition X4BNET_DC_V6 = new FeedDefinition(
            "x4bnet_dc_v6",
            "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt",
            FeedFormat.NETSET_CIDR,
            IpCategory.DATACENTER,
            true,
            true,
            false,
            "X4BNet datacenter/hosting IPv6 ranges"
    );

    public static final FeedDefinition CLOUDFLARE_V4 = new FeedDefinition(
            "cloudflare_v4",
            "https://www.cloudflare.com/ips-v4",
            FeedFormat.NETSET_CIDR,
            IpCategory.TRUSTED_CDN,
            true,
            false,
            false,
            "Cloudflare official IPv4 edge CIDRs"
    );

    public static final FeedDefinition CLOUDFLARE_V6 = new FeedDefinition(
            "cloudflare_v6",
            "https://www.cloudflare.com/ips-v6",
            FeedFormat.NETSET_CIDR,
            IpCategory.TRUSTED_CDN,
            true,
            false,
            false,
            "Cloudflare official IPv6 edge CIDRs"
    );

    public static final FeedDefinition IPTOASN_COMBINED = new FeedDefinition(
            "iptoasn_combined",
            "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
            FeedFormat.IPTOASN_TSV_GZ,
            null,
            false,
            false,
            true,
            "IPtoASN combined IPv4+IPv6 global BGP ASN mapping (PDDL v1.0, ~726k ranges)"
    );

    // Optional cloud provider feeds (also supported by FeedParsers)
    public static final FeedDefinition AWS_IP_RANGES = new FeedDefinition(
            "aws_ip_ranges",
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
            FeedFormat.AWS_IP_RANGES_JSON,
            IpCategory.DATACENTER,
            false,
            true,
            false,
            "Amazon Web Services official IPv4/IPv6 ranges"
    );

    public static final FeedDefinition GCP_IP_RANGES = new FeedDefinition(
            "gcp_ip_ranges",
            "https://www.gstatic.com/ipranges/cloud.json",
            FeedFormat.GCP_IP_RANGES_JSON,
            IpCategory.DATACENTER,
            false,
            true,
            false,
            "Google Cloud Platform official IPv4/IPv6 ranges"
    );

    public static final FeedDefinition FASTLY_IP_RANGES = new FeedDefinition(
            "fastly_ip_ranges",
            "https://api.fastly.com/public-ip-list",
            FeedFormat.FASTLY_IP_RANGES_JSON,
            IpCategory.TRUSTED_CDN,
            false,
            false,
            false,
            "Fastly official CDN IPv4/IPv6 ranges"
    );

    private static final List<FeedDefinition> DEFAULT_FEEDS = List.of(
            SPAMHAUS_DROP_V4,
            SPAMHAUS_DROP_V6,
            SPAMHAUS_ASN_DROP,
            FIREHOL_L1,
            IPSUM_L3,
            TOR_EXITS,
            X4BNET_VPN_V4,
            X4BNET_VPN_V6,
            X4BNET_DC_V4,
            X4BNET_DC_V6,
            CLOUDFLARE_V4,
            CLOUDFLARE_V6,
            IPTOASN_COMBINED,
            AWS_IP_RANGES,
            GCP_IP_RANGES,
            FASTLY_IP_RANGES
    );

    private static final Map<String, FeedDefinition> BY_ID;

    static {
        Map<String, FeedDefinition> m = new LinkedHashMap<>();
        for (FeedDefinition f : DEFAULT_FEEDS) {
            m.put(f.id(), f);
        }
        BY_ID = Collections.unmodifiableMap(m);
    }

    private OpenFeedCatalog() {}

    public static List<FeedDefinition> allFeeds() {
        return DEFAULT_FEEDS;
    }

    public static Optional<FeedDefinition> byId(String id) {
        return Optional.ofNullable(BY_ID.get(id));
    }

    /**
     * Returns the list of feeds enabled under the given {@link CatalogConfig}.
     */
    public static List<FeedDefinition> enabledFeeds(List<FeedDefinition> feeds, CatalogConfig config) {
        List<FeedDefinition> result = new ArrayList<>();
        for (FeedDefinition f : feeds) {
            if (config.isEnabled(f)) {
                result.add(f);
            }
        }
        return List.copyOf(result);
    }

    /**
     * Resolves the effective download URL for a feed, applying the configured mirror prefix
     * when the feed targets {@code raw.githubusercontent.com}.
     *
     * <p>Supported mirror prefix formats:
     * <ul>
     *   <li>Template with {@code {url}}: e.g. {@code "https://proxy.example.com/?url={url}"}</li>
     *   <li>URL prefix proxy: e.g. {@code "https://ghfast.top/"} -> {@code "https://ghfast.top/https://raw.githubusercontent.com/..."}</li>
     * </ul>
     */
    public static String resolveUrl(FeedDefinition feed, String githubMirrorPrefix) {
        Objects.requireNonNull(feed, "feed");
        String url = feed.url();
        if (githubMirrorPrefix == null || githubMirrorPrefix.isBlank()) {
            return url;
        }
        if (!url.contains(GITHUB_RAW_HOST)) {
            return url;
        }
        String mirror = githubMirrorPrefix.trim();
        if (mirror.contains("{url}")) {
            return mirror.replace("{url}", url);
        }
        if (!mirror.endsWith("/")) {
            mirror = mirror + "/";
        }
        return mirror + url;
    }
}
