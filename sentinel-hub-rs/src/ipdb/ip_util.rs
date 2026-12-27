use crate::models::IpCategory;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(raw: u32, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 32 {
            return Err(format!("Invalid IPv4 prefix length: {prefix_len}"));
        }
        Ok(Self {
            network: mask_ipv4(raw, prefix_len),
            prefix_len,
        })
    }

    pub fn start(self) -> u32 {
        self.network
    }

    pub fn end(self) -> u32 {
        if self.prefix_len == 0 {
            u32::MAX
        } else if self.prefix_len == 32 {
            self.network
        } else {
            let mask = u32::MAX << (32 - self.prefix_len);
            self.network | !mask
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    pub network: u128,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn new(raw: u128, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 128 {
            return Err(format!("Invalid IPv6 prefix length: {prefix_len}"));
        }
        Ok(Self {
            network: mask_ipv6(raw, prefix_len),
            prefix_len,
        })
    }

    pub fn start(self) -> u128 {
        self.network
    }

    pub fn end(self) -> u128 {
        if self.prefix_len == 0 {
            u128::MAX
        } else if self.prefix_len == 128 {
            self.network
        } else {
            let mask = u128::MAX << (128 - self.prefix_len);
            self.network | !mask
        }
    }
}

const V4_BOGONS: [(u32, u32); 13] = [
    (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
    (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8
    (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 (RFC 6598 CGNAT)
    (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8
    (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
    (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12
    (0xC000_0000, 0xC000_00FF), // 192.0.0.0/24
    (0xC000_0200, 0xC000_02FF), // 192.0.2.0/24
    (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16
    (0xC612_0000, 0xC613_FFFF), // 198.18.0.0/15
    (0xC633_6400, 0xC633_64FF), // 198.51.100.0/24
    (0xCB00_7100, 0xCB00_71FF), // 203.0.113.0/24
    (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/4 + 240.0.0.0/4
];

const V6_BOGONS: [(u128, u128); 9] = [
    (0x0000_0000_0000_0000_0000_0000_0000_0000, 0x0000_0000_0000_0000_0000_0000_0000_0001),
    (0x0000_0000_0000_0000_0000_FFFF_0000_0000, 0x0000_0000_0000_0000_0000_FFFF_FFFF_FFFF),
    (0x0064_FF9B_0000_0000_0000_0000_0000_0000, 0x0064_FF9B_0000_0000_0000_0000_FFFF_FFFF),
    (0x0064_FF9B_0001_0000_0000_0000_0000_0000, 0x0064_FF9B_0001_FFFF_FFFF_FFFF_FFFF_FFFF),
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 0x0100_0000_0000_0000_FFFF_FFFF_FFFF_FFFF),
    (0x2001_0DB8_0000_0000_0000_0000_0000_0000, 0x2001_0DB8_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
    (0xFC00_0000_0000_0000_0000_0000_0000_0000, 0xFDFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
    (0xFE80_0000_0000_0000_0000_0000_0000_0000, 0xFEBF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
    (0xFF00_0000_0000_0000_0000_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF),
];

/// Zero-DNS IPv4/IPv6 literal parser with IPv4-mapped IPv6 canonicalization (`::ffff:a.b.c.d` -> IPv4).
pub fn parse_ip_opt(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') && s.ends_with(']') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
        if s.is_empty() {
            return None;
        }
    }
    if let Some(zone_idx) = s.find('%') {
        s = &s[..zone_idx];
        if s.is_empty() {
            return None;
        }
    }
    let addr: IpAddr = s.parse().ok()?;
    Some(canonicalize_ip(addr))
}

pub fn canonicalize_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

pub fn is_ipv4_mapped_u128(v: u128) -> bool {
    (v >> 32) == 0x0000_0000_0000_0000_0000_FFFF
}

pub fn mask_ipv4(ip: u32, prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        ip
    } else {
        ip & (u32::MAX << (32 - prefix_len))
    }
}

pub fn mask_ipv6(ip: u128, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        ip
    } else {
        ip & (u128::MAX << (128 - prefix_len))
    }
}

pub fn parse_ipv4_cidr(cidr: &str) -> Result<Ipv4Cidr, String> {
    let s = cidr.trim();
    if let Some((ip_part, len_part)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IPv4 CIDR: {cidr}"))?;
        let prefix: u8 = len_part
            .parse()
            .map_err(|_| format!("Invalid IPv4 CIDR prefix: {cidr}"))?;
        Ipv4Cidr::new(u32::from(ip), prefix)
    } else {
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| format!("Invalid IPv4 literal: {cidr}"))?;
        Ipv4Cidr::new(u32::from(ip), 32)
    }
}

pub fn parse_ipv6_cidr(cidr: &str) -> Result<Ipv6Cidr, String> {
    let s = cidr.trim();
    if let Some((ip_part, len_part)) = s.split_once('/') {
        let ip: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IPv6 CIDR: {cidr}"))?;
        let prefix: u8 = len_part
            .parse()
            .map_err(|_| format!("Invalid IPv6 CIDR prefix: {cidr}"))?;
        Ipv6Cidr::new(u128::from(ip), prefix)
    } else {
        let ip: Ipv6Addr = s
            .parse()
            .map_err(|_| format!("Invalid IPv6 literal: {cidr}"))?;
        Ipv6Cidr::new(u128::from(ip), 128)
    }
}

pub fn is_cgnat_v4(ip: u32) -> bool {
    (0x6440_0000..=0x647F_FFFF).contains(&ip)
}

pub fn is_private_or_bogon_v4(ip: u32) -> bool {
    for &(s, e) in &V4_BOGONS {
        if ip < s {
            return false;
        }
        if ip <= e {
            return true;
        }
    }
    false
}

pub fn is_private_or_bogon_v6(ip: u128) -> bool {
    if is_ipv4_mapped_u128(ip) {
        return is_private_or_bogon_v4(ip as u32);
    }
    for &(s, e) in &V6_BOGONS {
        if ip < s {
            return false;
        }
        if ip <= e {
            return true;
        }
    }
    false
}

pub fn classify_special_address(addr: IpAddr) -> Option<IpCategory> {
    match canonicalize_ip(addr) {
        IpAddr::V4(v4) => {
            let u = u32::from(v4);
            if is_cgnat_v4(u) {
                Some(IpCategory::MobileCgnat)
            } else if is_private_or_bogon_v4(u) {
                Some(IpCategory::PrivateBogon)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if is_private_or_bogon_v6(u128::from(v6)) {
                Some(IpCategory::PrivateBogon)
            } else {
                None
            }
        }
    }
}

pub fn range_to_cidrs_v4(start: u32, end: u32) -> Vec<Ipv4Cidr> {
    if start > end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = start as u64;
    let end64 = end as u64;
    while cur <= end64 {
        let max_trail = if cur == 0 {
            32
        } else {
            cur.trailing_zeros()
        };
        let remaining = end64 - cur + 1;
        let max_size_bits = 63 - remaining.leading_zeros();
        let host_bits = max_trail.min(max_size_bits) as u8;
        out.push(Ipv4Cidr {
            network: cur as u32,
            prefix_len: 32 - host_bits,
        });
        cur += 1u64 << host_bits;
    }
    out
}

pub fn range_to_cidrs_v6(start: u128, end: u128) -> Vec<Ipv6Cidr> {
    if start > end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = start;
    loop {
        let max_trail = if cur == 0 {
            128
        } else {
            cur.trailing_zeros()
        };
        let diff = end - cur;
        let max_size_bits = if diff == u128::MAX {
            128
        } else {
            let rem = diff + 1;
            127 - rem.leading_zeros()
        };
        let host_bits = max_trail.min(max_size_bits) as u8;
        out.push(Ipv6Cidr {
            network: cur,
            prefix_len: 128 - host_bits,
        });
        if host_bits == 128 {
            break;
        }
        let step = 1u128 << host_bits;
        let Some(next) = cur.checked_add(step) else {
            break;
        };
        cur = next;
        if cur > end {
            break;
        }
    }
    out
}

pub fn strip_bogons_v4(cidr: Ipv4Cidr) -> Vec<Ipv4Cidr> {
    let start = cidr.start();
    let end = cidr.end();
    let mut overlaps = false;
    for &(bs, be) in &V4_BOGONS {
        if bs > end {
            break;
        }
        if be >= start {
            if bs <= start && be >= end {
                return Vec::new();
            }
            overlaps = true;
            break;
        }
    }
    if !overlaps {
        return vec![cidr];
    }
    let mut result = Vec::new();
    let mut cur = start as u64;
    let end64 = end as u64;
    for &(bs, be) in &V4_BOGONS {
        let bs64 = bs as u64;
        let be64 = be as u64;
        if be64 < cur {
            continue;
        }
        if bs64 > end64 {
            break;
        }
        if cur < bs64 {
            result.extend(range_to_cidrs_v4(cur as u32, (bs64 - 1) as u32));
        }
        cur = be64 + 1;
        if cur > end64 {
            break;
        }
    }
    if cur <= end64 {
        result.extend(range_to_cidrs_v4(cur as u32, end));
    }
    result
}

pub fn strip_bogons_v6(cidr: Ipv6Cidr) -> Vec<Ipv6Cidr> {
    let start = cidr.start();
    let end = cidr.end();
    let mut overlaps = false;
    for &(bs, be) in &V6_BOGONS {
        if bs > end {
            break;
        }
        if be >= start {
            if bs <= start && be >= end {
                return Vec::new();
            }
            overlaps = true;
            break;
        }
    }
    if !overlaps {
        return vec![cidr];
    }
    let mut result = Vec::new();
    let mut cur = start;
    let mut exhausted = false;
    for &(bs, be) in &V6_BOGONS {
        if exhausted || cur > end {
            break;
        }
        if be < cur {
            continue;
        }
        if bs > end {
            break;
        }
        if cur < bs {
            result.extend(range_to_cidrs_v6(cur, bs - 1));
        }
        if be == u128::MAX {
            exhausted = true;
        } else {
            cur = be + 1;
        }
    }
    if !exhausted && cur <= end {
        result.extend(range_to_cidrs_v6(cur, end));
    }
    result
}

/// Normalizes an IP address to a privacy-preserving tracking prefix:
/// - IPv4 (and IPv4-mapped IPv6): `/24`
/// - IPv6: `/64` in RFC 5952 canonical form
pub fn normalize_tracking_prefix(addr: IpAddr) -> String {
    match canonicalize_ip(addr) {
        IpAddr::V4(v4) => {
            let masked = Ipv4Addr::from(u32::from(v4) & 0xFFFF_FF00);
            format!("{masked}/24")
        }
        IpAddr::V6(v6) => {
            let masked = Ipv6Addr::from(u128::from(v6) & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000);
            format!("{masked}/64")
        }
    }
}
