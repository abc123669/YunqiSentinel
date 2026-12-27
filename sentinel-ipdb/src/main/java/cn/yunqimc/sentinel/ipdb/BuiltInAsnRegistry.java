package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Curated offline ASN intelligence registry covering Chinese game accelerators,
 * Chinese cloud & accelerator relays, high-NAT carriers, major global datacenters,
 * and trusted CDNs.
 */
public final class BuiltInAsnRegistry {

    public static final String SEED_RESOURCE_PATH = "ipdb/seed-ranges.txt";
    public static final String SEED_FEED_ID = "builtin_seed";

    /**
     * Verified profile for a curated Autonomous System Number.
     */
    public record AsnProfile(
            int asn,
            String orgName,
            String countryCode,
            IpCategory category,
            String notes
    ) {
        public boolean isSharedNetwork() {
            return category.isSharedByDefault();
        }

        public double evasionMultiplier() {
            return category.evasionMultiplier();
        }
    }

    private static final Map<Integer, AsnProfile> PROFILES;

    static {
        Map<Integer, AsnProfile> map = new LinkedHashMap<>();

        // ---- Chinese Game Accelerators (GAME_ACCELERATOR) ----
        put(map, 45062, "NetEase UU / NetEase Inc.", "CN", IpCategory.GAME_ACCELERATOR, "NetEase UU Accelerator backbone");
        put(map, 137263, "NetEase UU Overseas / NetEase (Hong Kong)", "HK", IpCategory.GAME_ACCELERATOR, "NetEase UU global relay");
        put(map, 131659, "NetEase Interactive / UU Relay", "CN", IpCategory.GAME_ACCELERATOR, "NetEase game acceleration network");
        put(map, 146834, "XunYou Network Technology", "CN", IpCategory.GAME_ACCELERATOR, "XunYou game accelerator");

        // ---- CN Cloud & Accelerator Relays (CN_CLOUD_RELAY) ----
        put(map, 37963, "Alibaba Cloud (Hangzhou)", "CN", IpCategory.CN_CLOUD_RELAY, "Alibaba Cloud domestic relay");
        put(map, 45102, "Alibaba (US) Technology / AliCloud Global", "CN", IpCategory.CN_CLOUD_RELAY, "Alibaba Cloud global / accelerator exit");
        put(map, 134963, "Alibaba Cloud (China)", "CN", IpCategory.CN_CLOUD_RELAY, "Alibaba Cloud CN BGP");
        put(map, 203513, "Alibaba Cloud (Europe/International)", "NL", IpCategory.CN_CLOUD_RELAY, "Alibaba Cloud international relay");

        put(map, 45090, "Tencent Cloud Computing (Shenzhen)", "CN", IpCategory.CN_CLOUD_RELAY, "Tencent Cloud domestic relay");
        put(map, 132203, "Tencent Building / Tencent Cloud International", "SG", IpCategory.CN_CLOUD_RELAY, "Tencent Cloud global / accelerator exit");
        put(map, 133478, "Tencent Cloud (Shanghai/Guangzhou)", "CN", IpCategory.CN_CLOUD_RELAY, "Tencent Cloud CN BGP");

        put(map, 55990, "Huawei Cloud Service", "CN", IpCategory.CN_CLOUD_RELAY, "Huawei Cloud domestic relay");
        put(map, 136907, "Huawei Cloud International", "HK", IpCategory.CN_CLOUD_RELAY, "Huawei Cloud international relay");

        put(map, 137718, "Volcano Engine / Beijing Volcano Engine Technology", "CN", IpCategory.CN_CLOUD_RELAY, "ByteDance Volcano Engine cloud relay");

        put(map, 21859, "Zenlayer Inc.", "US", IpCategory.CN_CLOUD_RELAY, "Zenlayer global edge / CN game relay");
        put(map, 29752, "Zenlayer (Asia-Pacific)", "SG", IpCategory.CN_CLOUD_RELAY, "Zenlayer APAC acceleration relay");
        put(map, 139625, "Zenlayer (Hong Kong)", "HK", IpCategory.CN_CLOUD_RELAY, "Zenlayer HK acceleration relay");
        put(map, 393502, "Zenlayer (North America)", "US", IpCategory.CN_CLOUD_RELAY, "Zenlayer US acceleration relay");

        // ---- CN High-NAT Carriers (MOBILE_CGNAT) ----
        put(map, 4134, "China Telecom (CHINANET)", "CN", IpCategory.MOBILE_CGNAT, "China Telecom nationwide high-NAT carrier");
        put(map, 4809, "China Telecom Next Generation Carrier Network (CN2)", "CN", IpCategory.MOBILE_CGNAT, "China Telecom CN2");
        put(map, 134764, "China Telecom Provincial MAN", "CN", IpCategory.MOBILE_CGNAT, "China Telecom regional CGNAT");

        put(map, 4837, "China Unicom Backbone (CHINA169)", "CN", IpCategory.MOBILE_CGNAT, "China Unicom nationwide high-NAT carrier");
        put(map, 9929, "China Unicom Industrial Internet (CUII)", "CN", IpCategory.MOBILE_CGNAT, "China Unicom A-Net / CUII");

        put(map, 9808, "China Mobile Communications Group", "CN", IpCategory.MOBILE_CGNAT, "China Mobile nationwide CGNAT");
        put(map, 56040, "China Mobile Guangdong", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56041, "China Mobile Zhejiang", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56042, "China Mobile Fujian", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56044, "China Mobile Hubei", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56046, "China Mobile Jiangsu", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56047, "China Mobile Shandong", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 56048, "China Mobile Beijing", "CN", IpCategory.MOBILE_CGNAT, "China Mobile provincial CGNAT");
        put(map, 58453, "China Mobile International (CMI)", "HK", IpCategory.MOBILE_CGNAT, "China Mobile International");

        // ---- Global Datacenters (DATACENTER) ----
        put(map, 16509, "Amazon.com / AWS", "US", IpCategory.DATACENTER, "Amazon Web Services");
        put(map, 14618, "Amazon AES / AWS US-East", "US", IpCategory.DATACENTER, "Amazon Web Services EC2");
        put(map, 15169, "Google LLC", "US", IpCategory.DATACENTER, "Google Cloud / Infrastructure");
        put(map, 396982, "Google Cloud", "US", IpCategory.DATACENTER, "Google Cloud Platform");
        put(map, 8075, "Microsoft Corporation / Azure", "US", IpCategory.DATACENTER, "Microsoft Azure");
        put(map, 14061, "DigitalOcean LLC", "US", IpCategory.DATACENTER, "DigitalOcean");
        put(map, 24940, "Hetzner Online GmbH", "DE", IpCategory.DATACENTER, "Hetzner Online");
        put(map, 16276, "OVH SAS", "FR", IpCategory.DATACENTER, "OVHcloud");
        put(map, 20473, "The Constant Company / Vultr", "US", IpCategory.DATACENTER, "Vultr / Choopa");
        put(map, 63949, "Akamai Connected Cloud / Linode", "US", IpCategory.DATACENTER, "Linode / Akamai");
        put(map, 31898, "Oracle Corporation / OCI", "US", IpCategory.DATACENTER, "Oracle Cloud Infrastructure");
        put(map, 51167, "Contabo GmbH", "DE", IpCategory.DATACENTER, "Contabo");

        // ---- Trusted CDNs (TRUSTED_CDN) ----
        put(map, 13335, "Cloudflare, Inc.", "US", IpCategory.TRUSTED_CDN, "Cloudflare CDN / Edge");
        put(map, 54113, "Fastly, Inc.", "US", IpCategory.TRUSTED_CDN, "Fastly CDN / Edge");

        PROFILES = Collections.unmodifiableMap(map);
    }

    private BuiltInAsnRegistry() {}

    private static void put(Map<Integer, AsnProfile> map, int asn, String org, String cc, IpCategory category, String notes) {
        map.put(asn, new AsnProfile(asn, org, cc, category, notes));
    }

    /**
     * Looks up a curated ASN profile by Autonomous System Number.
     */
    public static Optional<AsnProfile> lookup(int asn) {
        if (asn <= 0) {
            return Optional.empty();
        }
        return Optional.ofNullable(PROFILES.get(asn));
    }

    /**
     * Returns whether the given ASN has a curated built-in profile.
     */
    public static boolean isKnown(int asn) {
        return asn > 0 && PROFILES.containsKey(asn);
    }

    /**
     * Returns an unmodifiable view of all curated ASN profiles.
     */
    public static Map<Integer, AsnProfile> allProfiles() {
        return PROFILES;
    }

    /**
     * Returns all curated ASN profiles matching a specific {@link IpCategory}.
     */
    public static List<AsnProfile> byCategory(IpCategory category) {
        return PROFILES.values().stream()
                .filter(p -> p.category() == category)
                .toList();
    }

    /**
     * Loads the bundled offline seed prefixes ({@code ipdb/seed-ranges.txt}) into a {@link DualStackIpIndex.Builder}.
     * Enables instant, zero-network air-gapped intelligence on first boot.
     *
     * @return number of seed CIDR entries loaded
     */
    public static int loadSeedRanges(DualStackIpIndex.Builder builder) throws IOException {
        try (InputStream in = BuiltInAsnRegistry.class.getClassLoader().getResourceAsStream(SEED_RESOURCE_PATH)) {
            if (in == null) {
                throw new IOException("Bundled seed resource not found on classpath: " + SEED_RESOURCE_PATH);
            }
            return parseSeedRanges(in, builder);
        }
    }

    /**
     * Parses seed-ranges format ({@code CIDR | CATEGORY | ASN | CC | ORG}) into the builder.
     */
    public static int parseSeedRanges(InputStream in, DualStackIpIndex.Builder builder) throws IOException {
        int count = 0;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\\|");
                if (parts.length < 2) {
                    continue;
                }
                String cidr = parts[0].trim();
                String catName = parts[1].trim();
                IpCategory category = IpCategory.valueOf(catName);
                int asn = parts.length >= 3 && !parts[2].trim().isEmpty() ? Integer.parseInt(parts[2].trim()) : 0;
                String cc = parts.length >= 4 ? parts[3].trim() : "";
                String org = parts.length >= 5 ? parts[4].trim() : "";

                if (cidr.indexOf(':') >= 0) {
                    IpAddressUtil.Ipv6Cidr parsed = IpAddressUtil.parseIpv6Cidr(cidr);
                    builder.addIpv6Cidr(parsed.networkHi(), parsed.networkLo(), parsed.prefixLength(), category, SEED_FEED_ID);
                    if (asn > 0) {
                        builder.addAsnRangeV6(parsed.networkHi(), parsed.networkLo(), parsed.endHi(), parsed.endLo(), asn, cc, org);
                    }
                } else {
                    IpAddressUtil.Ipv4Cidr parsed = IpAddressUtil.parseIpv4Cidr(cidr);
                    builder.addIpv4Cidr(parsed.network(), parsed.prefixLength(), category, SEED_FEED_ID);
                    if (asn > 0) {
                        builder.addAsnRangeV4(parsed.startInt(), parsed.endInt(), asn, cc, org);
                    }
                }
                count++;
            }
        }
        return count;
    }
}
