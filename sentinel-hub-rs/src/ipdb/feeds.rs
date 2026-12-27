use crate::ipdb::index::DualStackIpIndexBuilder;
use crate::ipdb::ip_util::{
    is_ipv4_mapped_u128, parse_ipv4_cidr, parse_ipv6_cidr, strip_bogons_v4, strip_bogons_v6,
    Ipv4Cidr,
};
use crate::models::IpCategory;
use flate2::read::GzDecoder;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const GITHUB_RAW_HOST: &str = "raw.githubusercontent.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedFormat {
    SpamhausDropNdjson,
    SpamhausAsnNdjson,
    NetsetCidr,
    PlainIpList,
    AwsIpRangesJson,
    GcpIpRangesJson,
    FastlyIpRangesJson,
    IpToAsnTsvGz,
}

#[derive(Debug, Clone, Copy)]
pub struct FeedDefinition {
    pub id: &'static str,
    pub url: &'static str,
    pub format: FeedFormat,
    pub category: Option<IpCategory>,
    pub enabled_by_default: bool,
    pub strip_bogons: bool,
    pub optional_large: bool,
    pub description: &'static str,
}

pub const ALL_FEEDS: &[FeedDefinition] = &[
    FeedDefinition {
        id: "spamhaus_drop_v4",
        url: "https://www.spamhaus.org/drop/drop_v4.json",
        format: FeedFormat::SpamhausDropNdjson,
        category: Some(IpCategory::MaliciousDrop),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "Spamhaus DROP IPv4 hijacked/botnet netblocks (NDJSON)",
    },
    FeedDefinition {
        id: "spamhaus_drop_v6",
        url: "https://www.spamhaus.org/drop/drop_v6.json",
        format: FeedFormat::SpamhausDropNdjson,
        category: Some(IpCategory::MaliciousDrop),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "Spamhaus DROP IPv6 hijacked/botnet netblocks (NDJSON)",
    },
    FeedDefinition {
        id: "spamhaus_asn_drop",
        url: "https://www.spamhaus.org/drop/asndrop.json",
        format: FeedFormat::SpamhausAsnNdjson,
        category: Some(IpCategory::MaliciousDrop),
        enabled_by_default: true,
        strip_bogons: false,
        optional_large: false,
        description: "Spamhaus ASN-DROP bulletproof/malicious ASNs (NDJSON)",
    },
    FeedDefinition {
        id: "firehol_l1",
        url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::MaliciousDrop),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "FireHOL Level 1 aggregated high-confidence blocklist (bogons/RFC1918/CGNAT auto-stripped)",
    },
    FeedDefinition {
        id: "ipsum_l3",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        format: FeedFormat::PlainIpList,
        category: Some(IpCategory::MaliciousDrop),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "IPsum Level 3 (>=3 blacklist consensus malicious IPs)",
    },
    FeedDefinition {
        id: "tor_exits",
        url: "https://check.torproject.org/torbulkexitlist",
        format: FeedFormat::PlainIpList,
        category: Some(IpCategory::TorExit),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "Tor Project official bulk exit node list",
    },
    FeedDefinition {
        id: "x4bnet_vpn_v4",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::Vpn),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "X4BNet commercial VPN IPv4 ranges",
    },
    FeedDefinition {
        id: "x4bnet_vpn_v6",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::Vpn),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "X4BNet commercial VPN IPv6 ranges",
    },
    FeedDefinition {
        id: "x4bnet_dc_v4",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::Datacenter),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "X4BNet datacenter/hosting IPv4 ranges",
    },
    FeedDefinition {
        id: "x4bnet_dc_v6",
        url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::Datacenter),
        enabled_by_default: true,
        strip_bogons: true,
        optional_large: false,
        description: "X4BNet datacenter/hosting IPv6 ranges",
    },
    FeedDefinition {
        id: "cloudflare_v4",
        url: "https://www.cloudflare.com/ips-v4",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::TrustedCdn),
        enabled_by_default: true,
        strip_bogons: false,
        optional_large: false,
        description: "Cloudflare official IPv4 edge CIDRs",
    },
    FeedDefinition {
        id: "cloudflare_v6",
        url: "https://www.cloudflare.com/ips-v6",
        format: FeedFormat::NetsetCidr,
        category: Some(IpCategory::TrustedCdn),
        enabled_by_default: true,
        strip_bogons: false,
        optional_large: false,
        description: "Cloudflare official IPv6 edge CIDRs",
    },
    FeedDefinition {
        id: "iptoasn_combined",
        url: "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
        format: FeedFormat::IpToAsnTsvGz,
        category: None,
        enabled_by_default: false,
        strip_bogons: false,
        optional_large: true,
        description: "IPtoASN combined IPv4+IPv6 global BGP ASN mapping (PDDL v1.0, ~726k ranges)",
    },
    FeedDefinition {
        id: "aws_ip_ranges",
        url: "https://ip-ranges.amazonaws.com/ip-ranges.json",
        format: FeedFormat::AwsIpRangesJson,
        category: Some(IpCategory::Datacenter),
        enabled_by_default: false,
        strip_bogons: true,
        optional_large: false,
        description: "Amazon Web Services official IPv4/IPv6 ranges",
    },
    FeedDefinition {
        id: "gcp_ip_ranges",
        url: "https://www.gstatic.com/ipranges/cloud.json",
        format: FeedFormat::GcpIpRangesJson,
        category: Some(IpCategory::Datacenter),
        enabled_by_default: false,
        strip_bogons: true,
        optional_large: false,
        description: "Google Cloud Platform official IPv4/IPv6 ranges",
    },
    FeedDefinition {
        id: "fastly_ip_ranges",
        url: "https://api.fastly.com/public-ip-list",
        format: FeedFormat::FastlyIpRangesJson,
        category: Some(IpCategory::TrustedCdn),
        enabled_by_default: false,
        strip_bogons: false,
        optional_large: false,
        description: "Fastly official CDN IPv4/IPv6 ranges",
    },
];

pub fn resolve_url(feed: &FeedDefinition, github_mirror_prefix: &str) -> String {
    let url = feed.url;
    let mirror = github_mirror_prefix.trim();
    if mirror.is_empty() || !url.contains(GITHUB_RAW_HOST) {
        return url.to_string();
    }
    if mirror.contains("{url}") {
        return mirror.replace("{url}", url);
    }
    if mirror.ends_with('/') {
        format!("{mirror}{url}")
    } else {
        format!("{mirror}/{url}")
    }
}

pub fn parse_feed<R: Read>(
    feed: &FeedDefinition,
    input: R,
    builder: &mut DualStackIpIndexBuilder,
) -> io::Result<usize> {
    let cat = feed.category.unwrap_or(IpCategory::Unknown);
    match feed.format {
        FeedFormat::SpamhausDropNdjson => {
            parse_spamhaus_drop_ndjson(input, builder, cat, feed.id, feed.strip_bogons)
        }
        FeedFormat::SpamhausAsnNdjson => parse_spamhaus_asn_ndjson(input, builder),
        FeedFormat::NetsetCidr | FeedFormat::PlainIpList => {
            parse_netset_cidr(input, builder, cat, feed.id, feed.strip_bogons)
        }
        FeedFormat::AwsIpRangesJson => {
            parse_aws_json(input, builder, cat, feed.id, feed.strip_bogons)
        }
        FeedFormat::GcpIpRangesJson => {
            parse_gcp_json(input, builder, cat, feed.id, feed.strip_bogons)
        }
        FeedFormat::FastlyIpRangesJson => {
            parse_fastly_json(input, builder, cat, feed.id, feed.strip_bogons)
        }
        FeedFormat::IpToAsnTsvGz => parse_iptoasn_tsv_auto(input, builder),
    }
}

fn parse_spamhaus_drop_ndjson<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> io::Result<usize> {
    let mut count = 0;
    let reader = BufReader::new(input);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
            && let Some(cidr) = obj.get("cidr").and_then(|v| v.as_str())
        {
            count += add_cidr_entry(cidr, builder, category, feed_id, strip_bogons);
        }
    }
    Ok(count)
}

fn parse_spamhaus_asn_ndjson<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
) -> io::Result<usize> {
    let mut count = 0;
    let reader = BufReader::new(input);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
            && let Some(asn) = obj.get("asn").and_then(|v| v.as_i64())
            && asn > 0
            && asn <= i32::MAX as i64
        {
            builder.add_dropped_asn(asn as i32);
            count += 1;
        }
    }
    Ok(count)
}

fn parse_netset_cidr<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> io::Result<usize> {
    let mut count = 0;
    let reader = BufReader::new(input);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let end = trimmed
            .find(|c: char| c.is_ascii_whitespace() || c == '#' || c == ';')
            .unwrap_or(trimmed.len());
        let token = &trimmed[..end];
        if !token.is_empty() {
            count += add_cidr_entry(token, builder, category, feed_id, strip_bogons);
        }
    }
    Ok(count)
}

fn parse_aws_json<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> io::Result<usize> {
    let root: Value = serde_json::from_reader(BufReader::new(input))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut count = 0;
    if let Some(arr) = root.get("prefixes").and_then(|v| v.as_array()) {
        for el in arr {
            if let Some(p) = el.get("ip_prefix").and_then(|v| v.as_str()) {
                count += add_cidr_entry(p, builder, category, feed_id, strip_bogons);
            }
        }
    }
    if let Some(arr) = root.get("ipv6_prefixes").and_then(|v| v.as_array()) {
        for el in arr {
            if let Some(p) = el.get("ipv6_prefix").and_then(|v| v.as_str()) {
                count += add_cidr_entry(p, builder, category, feed_id, strip_bogons);
            }
        }
    }
    Ok(count)
}

fn parse_gcp_json<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> io::Result<usize> {
    let root: Value = serde_json::from_reader(BufReader::new(input))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut count = 0;
    if let Some(arr) = root.get("prefixes").and_then(|v| v.as_array()) {
        for el in arr {
            if let Some(p) = el.get("ipv4Prefix").and_then(|v| v.as_str()) {
                count += add_cidr_entry(p, builder, category, feed_id, strip_bogons);
            }
            if let Some(p) = el.get("ipv6Prefix").and_then(|v| v.as_str()) {
                count += add_cidr_entry(p, builder, category, feed_id, strip_bogons);
            }
        }
    }
    Ok(count)
}

fn parse_fastly_json<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> io::Result<usize> {
    let root: Value = serde_json::from_reader(BufReader::new(input))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut count = 0;
    for key in ["addresses", "ipv6_addresses"] {
        if let Some(arr) = root.get(key).and_then(|v| v.as_array()) {
            for el in arr {
                if let Some(p) = el.as_str() {
                    count += add_cidr_entry(p, builder, category, feed_id, strip_bogons);
                }
            }
        }
    }
    Ok(count)
}

fn parse_iptoasn_tsv_auto<R: Read>(
    mut input: R,
    builder: &mut DualStackIpIndexBuilder,
) -> io::Result<usize> {
    let mut magic = [0u8; 2];
    let n = input.read(&mut magic)?;
    let chained = io::Cursor::new(magic[..n].to_vec()).chain(input);
    if n == 2 && magic[0] == 0x1F && magic[1] == 0x8B {
        let gz = GzDecoder::new(chained);
        parse_iptoasn_tsv(gz, builder)
    } else {
        parse_iptoasn_tsv(chained, builder)
    }
}

fn parse_iptoasn_tsv<R: Read>(
    input: R,
    builder: &mut DualStackIpIndexBuilder,
) -> io::Result<usize> {
    let mut count = 0;
    let reader = BufReader::new(input);
    for line_res in reader.lines() {
        let line = line_res?;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let (Some(start_s), Some(end_s), Some(asn_s), Some(cc_raw)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(asn) = asn_s.trim().parse::<i32>() else {
            continue;
        };
        if asn <= 0 {
            continue;
        }
        let cc = if cc_raw.trim().eq_ignore_ascii_case("None") {
            ""
        } else {
            cc_raw.trim()
        };
        let org = parts.next().map(|s| s.trim()).unwrap_or("");

        if start_s.contains(':') {
            if let (Ok(s), Ok(e)) = (start_s.parse::<Ipv6Addr>(), end_s.parse::<Ipv6Addr>()) {
                builder.add_asn_range_v6(u128::from(s), u128::from(e), asn, cc, org);
                count += 1;
            }
        } else if let (Ok(s), Ok(e)) = (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>()) {
            builder.add_asn_range_v4(u32::from(s), u32::from(e), asn, cc, org);
            count += 1;
        }
    }
    Ok(count)
}

fn add_cidr_entry(
    token: &str,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> usize {
    let s = token.trim();
    if s.is_empty() {
        return 0;
    }
    if s.contains(':') {
        let Ok(cidr) = parse_ipv6_cidr(s) else {
            return 0;
        };
        if cidr.prefix_len >= 96 && is_ipv4_mapped_u128(cidr.network) {
            if cidr.prefix_len == 96 {
                return 0;
            }
            if let Ok(v4) = Ipv4Cidr::new(cidr.network as u32, cidr.prefix_len - 96) {
                return add_v4_cidr(v4, builder, category, feed_id, strip_bogons);
            }
            return 0;
        }
        if strip_bogons {
            let clean = strip_bogons_v6(cidr);
            let n = clean.len();
            for part in clean {
                builder.add_ipv6_cidr(part.network, part.prefix_len, category, feed_id);
            }
            n
        } else {
            builder.add_ipv6_cidr(cidr.network, cidr.prefix_len, category, feed_id);
            1
        }
    } else {
        let Ok(cidr) = parse_ipv4_cidr(s) else {
            return 0;
        };
        add_v4_cidr(cidr, builder, category, feed_id, strip_bogons)
    }
}

fn add_v4_cidr(
    cidr: Ipv4Cidr,
    builder: &mut DualStackIpIndexBuilder,
    category: IpCategory,
    feed_id: &str,
    strip_bogons: bool,
) -> usize {
    if strip_bogons {
        let clean = strip_bogons_v4(cidr);
        let n = clean.len();
        for part in clean {
            builder.add_ipv4_cidr(part.network, part.prefix_len, category, feed_id);
        }
        n
    } else {
        builder.add_ipv4_cidr(cidr.network, cidr.prefix_len, category, feed_id);
        1
    }
}
