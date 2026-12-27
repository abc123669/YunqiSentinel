use crate::ipdb::index::DualStackIpIndexBuilder;
use crate::ipdb::ip_util::{parse_ipv4_cidr, parse_ipv6_cidr};
use crate::models::IpCategory;

pub const SEED_FEED_ID: &str = "builtin_seed";

const BUNDLED_SEED_RANGES: &str =
    include_str!("../../../sentinel-ipdb/src/main/resources/ipdb/seed-ranges.txt");

#[derive(Debug, Clone, Copy)]
pub struct AsnProfile {
    pub asn: i32,
    pub org_name: &'static str,
    pub country_code: &'static str,
    pub category: IpCategory,
}

const PROFILES: &[AsnProfile] = &[
    // Chinese Game Accelerators
    AsnProfile { asn: 45062, org_name: "NetEase UU / NetEase Inc.", country_code: "CN", category: IpCategory::GameAccelerator },
    AsnProfile { asn: 137263, org_name: "NetEase UU Overseas / NetEase (Hong Kong)", country_code: "HK", category: IpCategory::GameAccelerator },
    AsnProfile { asn: 131659, org_name: "NetEase Interactive / UU Relay", country_code: "CN", category: IpCategory::GameAccelerator },
    AsnProfile { asn: 146834, org_name: "XunYou Network Technology", country_code: "CN", category: IpCategory::GameAccelerator },
    // CN Cloud & Accelerator Relays
    AsnProfile { asn: 37963, org_name: "Alibaba Cloud (Hangzhou)", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 45102, org_name: "Alibaba (US) Technology / AliCloud Global", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 134963, org_name: "Alibaba Cloud (China)", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 203513, org_name: "Alibaba Cloud (Europe/International)", country_code: "NL", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 45090, org_name: "Tencent Cloud Computing (Shenzhen)", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 132203, org_name: "Tencent Building / Tencent Cloud International", country_code: "SG", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 133478, org_name: "Tencent Cloud (Shanghai/Guangzhou)", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 55990, org_name: "Huawei Cloud Service", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 136907, org_name: "Huawei Cloud International", country_code: "HK", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 137718, org_name: "Volcano Engine / Beijing Volcano Engine Technology", country_code: "CN", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 21859, org_name: "Zenlayer Inc.", country_code: "US", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 29752, org_name: "Zenlayer (Asia-Pacific)", country_code: "SG", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 139625, org_name: "Zenlayer (Hong Kong)", country_code: "HK", category: IpCategory::CnCloudRelay },
    AsnProfile { asn: 393502, org_name: "Zenlayer (North America)", country_code: "US", category: IpCategory::CnCloudRelay },
    // CN High-NAT Carriers
    AsnProfile { asn: 4134, org_name: "China Telecom (CHINANET)", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 4809, org_name: "China Telecom Next Generation Carrier Network (CN2)", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 134764, org_name: "China Telecom Provincial MAN", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 4837, org_name: "China Unicom Backbone (CHINA169)", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 9929, org_name: "China Unicom Industrial Internet (CUII)", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 9808, org_name: "China Mobile Communications Group", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56040, org_name: "China Mobile Guangdong", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56041, org_name: "China Mobile Zhejiang", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56042, org_name: "China Mobile Fujian", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56044, org_name: "China Mobile Hubei", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56046, org_name: "China Mobile Jiangsu", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56047, org_name: "China Mobile Shandong", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 56048, org_name: "China Mobile Beijing", country_code: "CN", category: IpCategory::MobileCgnat },
    AsnProfile { asn: 58453, org_name: "China Mobile International (CMI)", country_code: "HK", category: IpCategory::MobileCgnat },
    // Global Datacenters
    AsnProfile { asn: 16509, org_name: "Amazon.com / AWS", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 14618, org_name: "Amazon AES / AWS US-East", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 15169, org_name: "Google LLC", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 396982, org_name: "Google Cloud", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 8075, org_name: "Microsoft Corporation / Azure", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 14061, org_name: "DigitalOcean LLC", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 24940, org_name: "Hetzner Online GmbH", country_code: "DE", category: IpCategory::Datacenter },
    AsnProfile { asn: 16276, org_name: "OVH SAS", country_code: "FR", category: IpCategory::Datacenter },
    AsnProfile { asn: 20473, org_name: "The Constant Company / Vultr", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 63949, org_name: "Akamai Connected Cloud / Linode", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 31898, org_name: "Oracle Corporation / OCI", country_code: "US", category: IpCategory::Datacenter },
    AsnProfile { asn: 51167, org_name: "Contabo GmbH", country_code: "DE", category: IpCategory::Datacenter },
    // Trusted CDNs
    AsnProfile { asn: 13335, org_name: "Cloudflare, Inc.", country_code: "US", category: IpCategory::TrustedCdn },
    AsnProfile { asn: 54113, org_name: "Fastly, Inc.", country_code: "US", category: IpCategory::TrustedCdn },
];

pub fn lookup(asn: i32) -> Option<AsnProfile> {
    if asn <= 0 {
        return None;
    }
    PROFILES.iter().copied().find(|p| p.asn == asn)
}

pub fn load_seed_ranges(builder: &mut DualStackIpIndexBuilder) -> usize {
    let mut count = 0usize;
    for raw_line in BUNDLED_SEED_RANGES.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() < 2 {
            continue;
        }
        let cidr = parts[0].trim();
        let Some(category) = IpCategory::from_str_opt(parts[1].trim()) else {
            continue;
        };
        let asn = parts
            .get(2)
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let cc = parts.get(3).map(|s| s.trim()).unwrap_or("");
        let org = parts.get(4).map(|s| s.trim()).unwrap_or("");

        if cidr.contains(':') {
            if let Ok(parsed) = parse_ipv6_cidr(cidr) {
                builder.add_ipv6_cidr(parsed.network, parsed.prefix_len, category, SEED_FEED_ID);
                if asn > 0 {
                    builder.add_asn_range_v6(parsed.start(), parsed.end(), asn, cc, org);
                }
                count += 1;
            }
        } else if let Ok(parsed) = parse_ipv4_cidr(cidr) {
            builder.add_ipv4_cidr(parsed.network, parsed.prefix_len, category, SEED_FEED_ID);
            if asn > 0 {
                builder.add_asn_range_v4(parsed.start(), parsed.end(), asn, cc, org);
            }
            count += 1;
        }
    }
    count
}
