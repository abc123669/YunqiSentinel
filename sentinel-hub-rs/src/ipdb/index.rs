use crate::ipdb::ip_util::{
    canonicalize_ip, is_ipv4_mapped_u128, mask_ipv4, mask_ipv6, parse_ipv4_cidr, parse_ipv6_cidr,
};
use crate::models::IpCategory;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct AsnMeta {
    pub asn: i32,
    pub country_code: String,
    pub org_name: String,
}

#[derive(Debug, Clone)]
pub struct MatchResult {
    pub ipv6: bool,
    pub asn: i32,
    pub asn_org: String,
    pub country_code: String,
    pub categories: Vec<IpCategory>,
    pub matched_feeds: Vec<String>,
    pub dropped_asn: bool,
}

#[derive(Default)]
struct MatchAcc {
    cat_mask: u16,
    feed_mask: u64,
    overflow_feeds: Vec<u32>,
}

struct Ipv4RadixTrie {
    prefix: Vec<u32>,
    prefix_len: Vec<u8>,
    left: Vec<i32>,
    right: Vec<i32>,
    cat_mask: Vec<u16>,
    feed_mask: Vec<u64>,
    overflow_feeds: HashMap<usize, Vec<u32>>,
}

impl Ipv4RadixTrie {
    fn new_empty() -> Self {
        Self {
            prefix: vec![0],
            prefix_len: vec![0],
            left: vec![-1],
            right: vec![-1],
            cat_mask: vec![0],
            feed_mask: vec![0],
            overflow_feeds: HashMap::new(),
        }
    }

    fn new_node(&mut self, net: u32, len: u8) -> usize {
        let idx = self.prefix.len();
        self.prefix.push(net);
        self.prefix_len.push(len);
        self.left.push(-1);
        self.right.push(-1);
        self.cat_mask.push(0);
        self.feed_mask.push(0);
        idx
    }

    fn attach(&mut self, parent: usize, dir: u32, child: usize) {
        if dir == 0 {
            self.left[parent] = child as i32;
        } else {
            self.right[parent] = child as i32;
        }
    }

    fn merge_meta(&mut self, node: usize, cat_bit: u16, feed_idx: Option<u32>) {
        self.cat_mask[node] |= cat_bit;
        if let Some(fi) = feed_idx {
            if fi < 64 {
                self.feed_mask[node] |= 1u64 << fi;
            } else {
                let entry = self.overflow_feeds.entry(node).or_default();
                if !entry.contains(&fi) {
                    entry.push(fi);
                }
            }
        }
    }

    fn insert(&mut self, raw_net: u32, len: u8, cat_bit: u16, feed_idx: Option<u32>) {
        let net = mask_ipv4(raw_net, len);
        if len == 0 {
            self.merge_meta(0, cat_bit, feed_idx);
            return;
        }
        let mut parent = 0usize;
        loop {
            let parent_len = self.prefix_len[parent];
            let dir = (net >> (31 - parent_len)) & 1;
            let child_i = if dir == 0 {
                self.left[parent]
            } else {
                self.right[parent]
            };
            if child_i == -1 {
                let n = self.new_node(net, len);
                self.merge_meta(n, cat_bit, feed_idx);
                self.attach(parent, dir, n);
                return;
            }
            let child = child_i as usize;
            let child_prefix = self.prefix[child];
            let child_len = self.prefix_len[child];
            let common = common_prefix_len_v4(net, len, child_prefix, child_len);
            if common == child_len && common == len {
                self.merge_meta(child, cat_bit, feed_idx);
                return;
            }
            if common == child_len {
                parent = child;
                continue;
            }
            if common == len {
                let n = self.new_node(net, len);
                self.merge_meta(n, cat_bit, feed_idx);
                let child_dir = (child_prefix >> (31 - len)) & 1;
                self.attach(n, child_dir, child);
                self.attach(parent, dir, n);
                return;
            }
            let split_net = mask_ipv4(net, common);
            let s = self.new_node(split_net, common);
            let n = self.new_node(net, len);
            self.merge_meta(n, cat_bit, feed_idx);
            let new_dir = (net >> (31 - common)) & 1;
            let child_dir = (child_prefix >> (31 - common)) & 1;
            self.attach(s, new_dir, n);
            self.attach(s, child_dir, child);
            self.attach(parent, dir, s);
            return;
        }
    }

    fn match_all(&self, ip: u32, acc: &mut MatchAcc) {
        let mut idx = 0i32;
        while idx != -1 {
            let u = idx as usize;
            let len = self.prefix_len[u];
            if len != 0 && ((ip ^ self.prefix[u]) >> (32 - len)) != 0 {
                break;
            }
            acc.cat_mask |= self.cat_mask[u];
            acc.feed_mask |= self.feed_mask[u];
            if let Some(ov) = self.overflow_feeds.get(&u) {
                acc.overflow_feeds.extend_from_slice(ov);
            }
            if len == 32 {
                break;
            }
            let dir = (ip >> (31 - len)) & 1;
            idx = if dir == 0 {
                self.left[u]
            } else {
                self.right[u]
            };
        }
    }

    fn shrink(&mut self) {
        self.prefix.shrink_to_fit();
        self.prefix_len.shrink_to_fit();
        self.left.shrink_to_fit();
        self.right.shrink_to_fit();
        self.cat_mask.shrink_to_fit();
        self.feed_mask.shrink_to_fit();
        self.overflow_feeds.shrink_to_fit();
    }
}

fn common_prefix_len_v4(p1: u32, len1: u8, p2: u32, len2: u8) -> u8 {
    let max_len = len1.min(len2);
    let xor = p1 ^ p2;
    max_len.min(xor.leading_zeros() as u8)
}

struct Ipv6RadixTrie {
    prefix: Vec<u128>,
    prefix_len: Vec<u8>,
    left: Vec<i32>,
    right: Vec<i32>,
    cat_mask: Vec<u16>,
    feed_mask: Vec<u64>,
    overflow_feeds: HashMap<usize, Vec<u32>>,
}

impl Ipv6RadixTrie {
    fn new_empty() -> Self {
        Self {
            prefix: vec![0],
            prefix_len: vec![0],
            left: vec![-1],
            right: vec![-1],
            cat_mask: vec![0],
            feed_mask: vec![0],
            overflow_feeds: HashMap::new(),
        }
    }

    fn new_node(&mut self, net: u128, len: u8) -> usize {
        let idx = self.prefix.len();
        self.prefix.push(net);
        self.prefix_len.push(len);
        self.left.push(-1);
        self.right.push(-1);
        self.cat_mask.push(0);
        self.feed_mask.push(0);
        idx
    }

    fn attach(&mut self, parent: usize, dir: u32, child: usize) {
        if dir == 0 {
            self.left[parent] = child as i32;
        } else {
            self.right[parent] = child as i32;
        }
    }

    fn merge_meta(&mut self, node: usize, cat_bit: u16, feed_idx: Option<u32>) {
        self.cat_mask[node] |= cat_bit;
        if let Some(fi) = feed_idx {
            if fi < 64 {
                self.feed_mask[node] |= 1u64 << fi;
            } else {
                let entry = self.overflow_feeds.entry(node).or_default();
                if !entry.contains(&fi) {
                    entry.push(fi);
                }
            }
        }
    }

    fn insert(&mut self, raw_net: u128, len: u8, cat_bit: u16, feed_idx: Option<u32>) {
        let net = mask_ipv6(raw_net, len);
        if len == 0 {
            self.merge_meta(0, cat_bit, feed_idx);
            return;
        }
        let mut parent = 0usize;
        loop {
            let parent_len = self.prefix_len[parent];
            let dir = ((net >> (127 - parent_len)) & 1) as u32;
            let child_i = if dir == 0 {
                self.left[parent]
            } else {
                self.right[parent]
            };
            if child_i == -1 {
                let n = self.new_node(net, len);
                self.merge_meta(n, cat_bit, feed_idx);
                self.attach(parent, dir, n);
                return;
            }
            let child = child_i as usize;
            let child_prefix = self.prefix[child];
            let child_len = self.prefix_len[child];
            let common = common_prefix_len_v6(net, len, child_prefix, child_len);
            if common == child_len && common == len {
                self.merge_meta(child, cat_bit, feed_idx);
                return;
            }
            if common == child_len {
                parent = child;
                continue;
            }
            if common == len {
                let n = self.new_node(net, len);
                self.merge_meta(n, cat_bit, feed_idx);
                let child_dir = ((child_prefix >> (127 - len)) & 1) as u32;
                self.attach(n, child_dir, child);
                self.attach(parent, dir, n);
                return;
            }
            let split_net = mask_ipv6(net, common);
            let s = self.new_node(split_net, common);
            let n = self.new_node(net, len);
            self.merge_meta(n, cat_bit, feed_idx);
            let new_dir = ((net >> (127 - common)) & 1) as u32;
            let child_dir = ((child_prefix >> (127 - common)) & 1) as u32;
            self.attach(s, new_dir, n);
            self.attach(s, child_dir, child);
            self.attach(parent, dir, s);
            return;
        }
    }

    fn match_all(&self, ip: u128, acc: &mut MatchAcc) {
        let mut idx = 0i32;
        while idx != -1 {
            let u = idx as usize;
            let len = self.prefix_len[u];
            if len != 0 && ((ip ^ self.prefix[u]) >> (128 - len)) != 0 {
                break;
            }
            acc.cat_mask |= self.cat_mask[u];
            acc.feed_mask |= self.feed_mask[u];
            if let Some(ov) = self.overflow_feeds.get(&u) {
                acc.overflow_feeds.extend_from_slice(ov);
            }
            if len == 128 {
                break;
            }
            let dir = ((ip >> (127 - len)) & 1) as u32;
            idx = if dir == 0 {
                self.left[u]
            } else {
                self.right[u]
            };
        }
    }

    fn shrink(&mut self) {
        self.prefix.shrink_to_fit();
        self.prefix_len.shrink_to_fit();
        self.left.shrink_to_fit();
        self.right.shrink_to_fit();
        self.cat_mask.shrink_to_fit();
        self.feed_mask.shrink_to_fit();
        self.overflow_feeds.shrink_to_fit();
    }
}

fn common_prefix_len_v6(p1: u128, len1: u8, p2: u128, len2: u8) -> u8 {
    let max_len = len1.min(len2);
    let xor = p1 ^ p2;
    max_len.min(xor.leading_zeros() as u8)
}

struct AsnTableV4 {
    starts: Vec<u32>,
    ends: Vec<u32>,
    max_ends: Vec<u32>,
    meta_idx: Vec<u32>,
}

impl AsnTableV4 {
    fn build(mut entries: Vec<(u32, u32, u32)>) -> Self {
        if entries.is_empty() {
            return Self {
                starts: Vec::new(),
                ends: Vec::new(),
                max_ends: Vec::new(),
                meta_idx: Vec::new(),
            };
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut dedup: Vec<(u32, u32, u32)> = Vec::with_capacity(entries.len());
        for e in entries {
            if let Some(last) = dedup.last_mut()
                && last.0 == e.0
                && last.1 == e.1
            {
                last.2 = e.2;
                continue;
            }
            dedup.push(e);
        }
        let n = dedup.len();
        let mut starts = Vec::with_capacity(n);
        let mut ends = Vec::with_capacity(n);
        let mut max_ends = Vec::with_capacity(n);
        let mut meta_idx = Vec::with_capacity(n);
        let mut cur_max = 0u32;
        for (s, e, m) in dedup {
            if e > cur_max {
                cur_max = e;
            }
            starts.push(s);
            ends.push(e);
            max_ends.push(cur_max);
            meta_idx.push(m);
        }
        Self {
            starts,
            ends,
            max_ends,
            meta_idx,
        }
    }

    fn lookup<'a>(&self, ip: u32, pool: &'a [AsnMeta]) -> Option<&'a AsnMeta> {
        let n = self.starts.len();
        if n == 0 {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.starts[mid] <= ip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let pos = lo - 1;
        if self.max_ends[pos] < ip {
            return None;
        }
        if self.ends[pos] >= ip {
            return Some(&pool[self.meta_idx[pos] as usize]);
        }
        let mut best: Option<usize> = None;
        let mut best_width = u32::MAX;
        let mut j = pos;
        while j > 0 {
            j -= 1;
            if self.max_ends[j] < ip {
                break;
            }
            if self.ends[j] >= ip {
                let w = self.ends[j] - self.starts[j];
                if best.is_none() || w < best_width {
                    best_width = w;
                    best = Some(j);
                }
            }
        }
        best.map(|idx| &pool[self.meta_idx[idx] as usize])
    }
}

struct AsnTableV6 {
    starts: Vec<u128>,
    ends: Vec<u128>,
    max_ends: Vec<u128>,
    meta_idx: Vec<u32>,
}

impl AsnTableV6 {
    fn build(mut entries: Vec<(u128, u128, u32)>) -> Self {
        if entries.is_empty() {
            return Self {
                starts: Vec::new(),
                ends: Vec::new(),
                max_ends: Vec::new(),
                meta_idx: Vec::new(),
            };
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut dedup: Vec<(u128, u128, u32)> = Vec::with_capacity(entries.len());
        for e in entries {
            if let Some(last) = dedup.last_mut()
                && last.0 == e.0
                && last.1 == e.1
            {
                last.2 = e.2;
                continue;
            }
            dedup.push(e);
        }
        let n = dedup.len();
        let mut starts = Vec::with_capacity(n);
        let mut ends = Vec::with_capacity(n);
        let mut max_ends = Vec::with_capacity(n);
        let mut meta_idx = Vec::with_capacity(n);
        let mut cur_max = 0u128;
        for (s, e, m) in dedup {
            if e > cur_max {
                cur_max = e;
            }
            starts.push(s);
            ends.push(e);
            max_ends.push(cur_max);
            meta_idx.push(m);
        }
        Self {
            starts,
            ends,
            max_ends,
            meta_idx,
        }
    }

    fn lookup<'a>(&self, ip: u128, pool: &'a [AsnMeta]) -> Option<&'a AsnMeta> {
        let n = self.starts.len();
        if n == 0 {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.starts[mid] <= ip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let pos = lo - 1;
        if self.max_ends[pos] < ip {
            return None;
        }
        if self.ends[pos] >= ip {
            return Some(&pool[self.meta_idx[pos] as usize]);
        }
        let mut best: Option<usize> = None;
        let mut best_width = u128::MAX;
        let mut j = pos;
        while j > 0 {
            j -= 1;
            if self.max_ends[j] < ip {
                break;
            }
            if self.ends[j] >= ip {
                let w = self.ends[j] - self.starts[j];
                if best.is_none() || w < best_width {
                    best_width = w;
                    best = Some(j);
                }
            }
        }
        best.map(|idx| &pool[self.meta_idx[idx] as usize])
    }
}

pub struct DualStackIpIndex {
    v4_trie: Ipv4RadixTrie,
    v6_trie: Ipv6RadixTrie,
    v4_asn: AsnTableV4,
    v6_asn: AsnTableV6,
    asn_meta_pool: Vec<AsnMeta>,
    feed_names: Vec<String>,
    dropped_asns: Vec<i32>,
    v4_cidr_count: usize,
    v6_cidr_count: usize,
}

impl DualStackIpIndex {
    pub fn empty() -> Self {
        DualStackIpIndexBuilder::new().build()
    }

    pub fn ipv4_cidr_count(&self) -> usize {
        self.v4_cidr_count
    }

    pub fn ipv6_cidr_count(&self) -> usize {
        self.v6_cidr_count
    }

    pub fn ipv4_asn_range_count(&self) -> usize {
        self.v4_asn.starts.len()
    }

    pub fn ipv6_asn_range_count(&self) -> usize {
        self.v6_asn.starts.len()
    }

    pub fn dropped_asn_count(&self) -> usize {
        self.dropped_asns.len()
    }

    pub fn is_dropped_asn(&self, asn: i32) -> bool {
        asn > 0 && self.dropped_asns.binary_search(&asn).is_ok()
    }

    pub fn lookup(&self, addr: IpAddr) -> MatchResult {
        match canonicalize_ip(addr) {
            IpAddr::V4(v4) => {
                let ip = u32::from(v4);
                let mut acc = MatchAcc::default();
                self.v4_trie.match_all(ip, &mut acc);
                let asn_meta = self.v4_asn.lookup(ip, &self.asn_meta_pool);
                self.build_match_result(false, acc, asn_meta)
            }
            IpAddr::V6(v6) => {
                let ip = u128::from(v6);
                let mut acc = MatchAcc::default();
                self.v6_trie.match_all(ip, &mut acc);
                let asn_meta = self.v6_asn.lookup(ip, &self.asn_meta_pool);
                self.build_match_result(true, acc, asn_meta)
            }
        }
    }

    fn build_match_result(
        &self,
        ipv6: bool,
        acc: MatchAcc,
        asn_meta: Option<&AsnMeta>,
    ) -> MatchResult {
        let (asn, asn_org, country_code) = match asn_meta {
            Some(m) => (m.asn, m.org_name.clone(), m.country_code.clone()),
            None => (0, String::new(), String::new()),
        };
        let dropped_asn = self.is_dropped_asn(asn);

        let mut categories = Vec::new();
        let mut mask = acc.cat_mask;
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            if let Some(&cat) = IpCategory::ALL.get(bit) {
                categories.push(cat);
            }
            mask &= mask - 1;
        }

        let mut matched_feeds = Vec::new();
        let mut fmask = acc.feed_mask;
        while fmask != 0 {
            let bit = fmask.trailing_zeros() as usize;
            if let Some(name) = self.feed_names.get(bit) {
                matched_feeds.push(name.clone());
            }
            fmask &= fmask - 1;
        }
        for idx in acc.overflow_feeds {
            if let Some(name) = self.feed_names.get(idx as usize)
                && !matched_feeds.contains(name)
            {
                matched_feeds.push(name.clone());
            }
        }

        MatchResult {
            ipv6,
            asn,
            asn_org,
            country_code,
            categories,
            matched_feeds,
            dropped_asn,
        }
    }
}

pub struct DualStackIpIndexBuilder {
    v4_trie: Ipv4RadixTrie,
    v6_trie: Ipv6RadixTrie,
    v4_asn_entries: Vec<(u32, u32, u32)>,
    v6_asn_entries: Vec<(u128, u128, u32)>,
    feed_id_map: HashMap<String, u32>,
    feed_id_list: Vec<String>,
    asn_meta_map: HashMap<(i32, String), u32>,
    asn_meta_list: Vec<AsnMeta>,
    dropped_asns: Vec<i32>,
    v4_cidr_count: usize,
    v6_cidr_count: usize,
}

impl Default for DualStackIpIndexBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DualStackIpIndexBuilder {
    pub fn new() -> Self {
        Self {
            v4_trie: Ipv4RadixTrie::new_empty(),
            v6_trie: Ipv6RadixTrie::new_empty(),
            v4_asn_entries: Vec::new(),
            v6_asn_entries: Vec::new(),
            feed_id_map: HashMap::new(),
            feed_id_list: Vec::new(),
            asn_meta_map: HashMap::new(),
            asn_meta_list: Vec::new(),
            dropped_asns: Vec::new(),
            v4_cidr_count: 0,
            v6_cidr_count: 0,
        }
    }

    fn register_feed(&mut self, feed_id: &str) -> Option<u32> {
        if feed_id.is_empty() {
            return None;
        }
        if let Some(&idx) = self.feed_id_map.get(feed_id) {
            return Some(idx);
        }
        let idx = self.feed_id_list.len() as u32;
        self.feed_id_list.push(feed_id.to_string());
        self.feed_id_map.insert(feed_id.to_string(), idx);
        Some(idx)
    }

    fn register_asn_meta(&mut self, asn: i32, cc: &str, org: &str) -> u32 {
        let key = (asn, cc.to_string());
        if let Some(&idx) = self.asn_meta_map.get(&key) {
            let cur = &mut self.asn_meta_list[idx as usize];
            if cur.org_name.is_empty() && !org.is_empty() {
                cur.org_name = org.to_string();
            }
            return idx;
        }
        let idx = self.asn_meta_list.len() as u32;
        self.asn_meta_list.push(AsnMeta {
            asn,
            country_code: cc.to_string(),
            org_name: org.to_string(),
        });
        self.asn_meta_map.insert(key, idx);
        idx
    }

    pub fn add_cidr(&mut self, cidr: &str, category: IpCategory, feed_id: &str) {
        let trimmed = cidr.trim();
        if trimmed.contains(':') {
            if let Ok(parsed) = parse_ipv6_cidr(trimmed) {
                if parsed.prefix_len >= 96 && is_ipv4_mapped_u128(parsed.network) {
                    if parsed.prefix_len > 96 {
                        self.add_ipv4_cidr(
                            parsed.network as u32,
                            parsed.prefix_len - 96,
                            category,
                            feed_id,
                        );
                    }
                    return;
                }
                self.add_ipv6_cidr(parsed.network, parsed.prefix_len, category, feed_id);
            }
        } else if let Ok(parsed) = parse_ipv4_cidr(trimmed) {
            self.add_ipv4_cidr(parsed.network, parsed.prefix_len, category, feed_id);
        }
    }

    pub fn add_ipv4_cidr(&mut self, network: u32, prefix_len: u8, category: IpCategory, feed_id: &str) {
        let fi = self.register_feed(feed_id);
        self.v4_trie.insert(network, prefix_len, category.bit(), fi);
        self.v4_cidr_count += 1;
    }

    pub fn add_ipv6_cidr(&mut self, network: u128, prefix_len: u8, category: IpCategory, feed_id: &str) {
        let fi = self.register_feed(feed_id);
        self.v6_trie.insert(network, prefix_len, category.bit(), fi);
        self.v6_cidr_count += 1;
    }

    pub fn add_asn_range_v4(&mut self, start: u32, end: u32, asn: i32, cc: &str, org: &str) {
        if asn <= 0 || start > end {
            return;
        }
        let meta_idx = self.register_asn_meta(asn, cc, org);
        self.v4_asn_entries.push((start, end, meta_idx));
    }

    pub fn add_asn_range_v6(&mut self, start: u128, end: u128, asn: i32, cc: &str, org: &str) {
        if asn <= 0 || start > end {
            return;
        }
        let meta_idx = self.register_asn_meta(asn, cc, org);
        self.v6_asn_entries.push((start, end, meta_idx));
    }

    pub fn add_dropped_asn(&mut self, asn: i32) {
        if asn > 0 {
            self.dropped_asns.push(asn);
        }
    }

    pub fn build(mut self) -> DualStackIpIndex {
        self.v4_trie.shrink();
        self.v6_trie.shrink();
        self.asn_meta_list.shrink_to_fit();
        self.feed_id_list.shrink_to_fit();
        self.dropped_asns.sort_unstable();
        self.dropped_asns.dedup();
        self.dropped_asns.shrink_to_fit();

        DualStackIpIndex {
            v4_trie: self.v4_trie,
            v6_trie: self.v6_trie,
            v4_asn: AsnTableV4::build(self.v4_asn_entries),
            v6_asn: AsnTableV6::build(self.v6_asn_entries),
            asn_meta_pool: self.asn_meta_list,
            feed_names: self.feed_id_list,
            dropped_asns: self.dropped_asns,
            v4_cidr_count: self.v4_cidr_count,
            v6_cidr_count: self.v6_cidr_count,
        }
    }
}
