use crate::ipdb::asn_registry::{self, load_seed_ranges};
use crate::ipdb::feeds::{parse_feed, resolve_url, FeedDefinition, ALL_FEEDS};
use crate::ipdb::index::{DualStackIpIndex, DualStackIpIndexBuilder};
use crate::ipdb::ip_util::{
    canonicalize_ip, classify_special_address, normalize_tracking_prefix, parse_ip_opt,
};
use crate::models::{IpCategory, IpRiskVerdict};
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, warn};

pub const USER_AGENT: &str = "YunqiSentinel/1.0";
const DEFAULT_MAX_FEED_BYTES: u64 = 12 * 1024 * 1024;
const LARGE_ASN_MAX_FEED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedRefreshStatus {
    Ok,
    NotModified,
    CachedFallback,
    Failed,
}

impl FeedRefreshStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::NotModified => "NOT_MODIFIED",
            Self::CachedFallback => "CACHED_FALLBACK",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FeedRefreshResult {
    pub feed_id: String,
    pub status: FeedRefreshStatus,
    pub entry_count: usize,
    pub last_updated_epoch_sec: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RefreshReport {
    pub completed_at_epoch_sec: i64,
    pub elapsed_millis: u64,
    pub seed_entries: usize,
    pub feed_results: Vec<FeedRefreshResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheMeta {
    feed_id: String,
    url: String,
    etag: String,
    last_modified: String,
    fetched_at_epoch_ms: i64,
    entry_count: usize,
}

pub struct IpIntelService {
    cache_dir: PathBuf,
    github_mirror_prefix: String,
    enable_large_asn_feed: bool,
    main_index: RwLock<Arc<DualStackIpIndex>>,
    last_report: RwLock<Option<RefreshReport>>,
    refresh_lock: AsyncMutex<()>,
}

impl IpIntelService {
    pub fn new(
        cache_dir: PathBuf,
        github_mirror_prefix: String,
        enable_large_asn_feed: bool,
    ) -> Self {
        Self {
            cache_dir,
            github_mirror_prefix,
            enable_large_asn_feed,
            main_index: RwLock::new(Arc::new(DualStackIpIndex::empty())),
            last_report: RwLock::new(None),
            refresh_lock: AsyncMutex::new(()),
        }
    }

    pub fn enabled_feeds(&self) -> Vec<&'static FeedDefinition> {
        ALL_FEEDS
            .iter()
            .filter(|f| {
                if f.optional_large {
                    self.enable_large_asn_feed
                } else {
                    f.enabled_by_default
                }
            })
            .collect()
    }

    pub fn load_from_cache_and_seed(&self) -> RefreshReport {
        let start = Instant::now();
        let mut builder = DualStackIpIndexBuilder::new();
        let seed_entries = load_seed_ranges(&mut builder);

        let mut results = Vec::new();
        for feed in self.enabled_feeds() {
            let data_file = self.cache_data_file(feed.id);
            if !data_file.is_file() {
                continue;
            }
            let meta = self.read_cache_meta(feed.id);
            let updated_sec = meta
                .as_ref()
                .filter(|m| m.fetched_at_epoch_ms > 0)
                .map(|m| m.fetched_at_epoch_ms / 1000)
                .or_else(|| file_modified_epoch_sec(&data_file));

            match File::open(&data_file).and_then(|f| parse_feed(feed, f, &mut builder)) {
                Ok(count) => results.push(FeedRefreshResult {
                    feed_id: feed.id.to_string(),
                    status: FeedRefreshStatus::CachedFallback,
                    entry_count: count,
                    last_updated_epoch_sec: updated_sec,
                    detail: "Loaded from local cache".to_string(),
                }),
                Err(e) => {
                    warn!("Failed to parse cached feed {}: {e}", feed.id);
                    results.push(FeedRefreshResult {
                        feed_id: feed.id.to_string(),
                        status: FeedRefreshStatus::Failed,
                        entry_count: 0,
                        last_updated_epoch_sec: updated_sec,
                        detail: format!("Cache parse error: {e}"),
                    });
                }
            }
        }

        let built = Arc::new(builder.build());
        *self.main_index.write() = built;
        trim_allocator();

        let report = RefreshReport {
            completed_at_epoch_sec: now_epoch_sec(),
            elapsed_millis: start.elapsed().as_millis() as u64,
            seed_entries,
            feed_results: results,
        };
        *self.last_report.write() = Some(report.clone());
        report
    }

    pub async fn refresh_feeds_now(&self) -> RefreshReport {
        let _guard = self.refresh_lock.lock().await;
        let start = Instant::now();
        if let Err(e) = fs::create_dir_all(&self.cache_dir) {
            warn!(
                "Could not create ipdb cache directory {}: {e}",
                self.cache_dir.display()
            );
        }

        // Lazily build HTTP client only during refresh so offline/idle RSS pays zero TLS memory!
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(USER_AGENT)
            .build()
            .ok();

        let mut builder = DualStackIpIndexBuilder::new();
        let seed_entries = load_seed_ranges(&mut builder);
        let mut results = Vec::new();

        for feed in self.enabled_feeds() {
            let res = self
                .refresh_single_feed(client.as_ref(), feed, &mut builder)
                .await;
            results.push(res);
        }

        let built = Arc::new(builder.build());
        *self.main_index.write() = built;
        drop(client);
        trim_allocator();

        let report = RefreshReport {
            completed_at_epoch_sec: now_epoch_sec(),
            elapsed_millis: start.elapsed().as_millis() as u64,
            seed_entries,
            feed_results: results,
        };
        *self.last_report.write() = Some(report.clone());
        report
    }

    async fn refresh_single_feed(
        &self,
        client: Option<&reqwest::Client>,
        feed: &FeedDefinition,
        builder: &mut DualStackIpIndexBuilder,
    ) -> FeedRefreshResult {
        let effective_url = resolve_url(feed, &self.github_mirror_prefix);
        let data_file = self.cache_data_file(feed.id);
        let existing_meta = self.read_cache_meta(feed.id);
        let has_cache = data_file.is_file();

        let Some(http) = client else {
            return self.fallback_to_cache_or_fail(
                feed,
                builder,
                &data_file,
                existing_meta.as_ref(),
                "HTTP client unavailable",
            );
        };

        let mut req = http
            .get(&effective_url)
            .header("Accept-Encoding", "identity");
        if has_cache && let Some(meta) = &existing_meta {
            if !meta.etag.trim().is_empty() {
                req = req.header("If-None-Match", meta.etag.trim());
            }
            if !meta.last_modified.trim().is_empty() {
                req = req.header("If-Modified-Since", meta.last_modified.trim());
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return self.fallback_to_cache_or_fail(
                    feed,
                    builder,
                    &data_file,
                    existing_meta.as_ref(),
                    &format!("Request error: {e}"),
                );
            }
        };

        let status = resp.status().as_u16();
        if status == 304 && has_cache {
            let updated_sec = existing_meta
                .as_ref()
                .filter(|m| m.fetched_at_epoch_ms > 0)
                .map(|m| m.fetched_at_epoch_ms / 1000)
                .or_else(|| file_modified_epoch_sec(&data_file));
            return match File::open(&data_file).and_then(|f| parse_feed(feed, f, builder)) {
                Ok(count) => FeedRefreshResult {
                    feed_id: feed.id.to_string(),
                    status: FeedRefreshStatus::NotModified,
                    entry_count: count,
                    last_updated_epoch_sec: updated_sec,
                    detail: "HTTP 304 Not Modified".to_string(),
                },
                Err(e) => FeedRefreshResult {
                    feed_id: feed.id.to_string(),
                    status: FeedRefreshStatus::Failed,
                    entry_count: 0,
                    last_updated_epoch_sec: updated_sec,
                    detail: format!("Cache parse error after 304: {e}"),
                },
            };
        }

        if (200..300).contains(&status) {
            let max_bytes = if feed.optional_large || feed.id == "iptoasn_combined" {
                LARGE_ASN_MAX_FEED_BYTES
            } else {
                DEFAULT_MAX_FEED_BYTES
            };
            if let Some(cl) = resp.content_length()
                && cl > max_bytes
            {
                return self.fallback_to_cache_or_fail(
                    feed,
                    builder,
                    &data_file,
                    existing_meta.as_ref(),
                    &format!(
                        "Feed Content-Length {cl} exceeded max download cap of {max_bytes} bytes"
                    ),
                );
            }

            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let last_mod = resp
                .headers()
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            let tmp_file = self.cache_dir.join(format!("{}.dat.tmp", feed.id));
            let download_res: Result<(), String> = async {
                let mut out = File::create(&tmp_file).map_err(|e| e.to_string())?;
                let mut total = 0u64;
                let mut stream = resp.bytes_stream();
                while let Some(chunk_res) = stream.next().await {
                    let chunk = chunk_res.map_err(|e| e.to_string())?;
                    total += chunk.len() as u64;
                    if total > max_bytes {
                        return Err(format!(
                            "Feed response exceeded max download cap of {max_bytes} bytes"
                        ));
                    }
                    out.write_all(&chunk).map_err(|e| e.to_string())?;
                }
                out.flush().map_err(|e| e.to_string())?;
                Ok(())
            }
            .await;

            if let Err(err) = download_res {
                let _ = fs::remove_file(&tmp_file);
                return self.fallback_to_cache_or_fail(
                    feed,
                    builder,
                    &data_file,
                    existing_meta.as_ref(),
                    &err,
                );
            }

            if let Err(e) = fs::rename(&tmp_file, &data_file) {
                let _ = fs::remove_file(&tmp_file);
                return self.fallback_to_cache_or_fail(
                    feed,
                    builder,
                    &data_file,
                    existing_meta.as_ref(),
                    &format!("Failed moving cache file: {e}"),
                );
            }

            match File::open(&data_file).and_then(|f| parse_feed(feed, f, builder)) {
                Ok(count) => {
                    let now_sec = now_epoch_sec();
                    self.write_cache_meta(&CacheMeta {
                        feed_id: feed.id.to_string(),
                        url: effective_url,
                        etag,
                        last_modified: last_mod,
                        fetched_at_epoch_ms: now_sec * 1000,
                        entry_count: count,
                    });
                    return FeedRefreshResult {
                        feed_id: feed.id.to_string(),
                        status: FeedRefreshStatus::Ok,
                        entry_count: count,
                        last_updated_epoch_sec: Some(now_sec),
                        detail: format!("HTTP {status}"),
                    };
                }
                Err(e) => {
                    return self.fallback_to_cache_or_fail(
                        feed,
                        builder,
                        &data_file,
                        existing_meta.as_ref(),
                        &format!("Parse error: {e}"),
                    );
                }
            }
        }

        self.fallback_to_cache_or_fail(
            feed,
            builder,
            &data_file,
            existing_meta.as_ref(),
            &format!("HTTP {status}"),
        )
    }

    fn fallback_to_cache_or_fail(
        &self,
        feed: &FeedDefinition,
        builder: &mut DualStackIpIndexBuilder,
        data_file: &Path,
        existing_meta: Option<&CacheMeta>,
        reason: &str,
    ) -> FeedRefreshResult {
        if data_file.is_file() {
            let updated_sec = existing_meta
                .filter(|m| m.fetched_at_epoch_ms > 0)
                .map(|m| m.fetched_at_epoch_ms / 1000)
                .or_else(|| file_modified_epoch_sec(data_file));
            return match File::open(data_file).and_then(|f| parse_feed(feed, f, builder)) {
                Ok(count) => {
                    debug!("Feed {} using stale cache fallback ({reason})", feed.id);
                    FeedRefreshResult {
                        feed_id: feed.id.to_string(),
                        status: FeedRefreshStatus::CachedFallback,
                        entry_count: count,
                        last_updated_epoch_sec: updated_sec,
                        detail: format!("Fallback to cache: {reason}"),
                    }
                }
                Err(e) => FeedRefreshResult {
                    feed_id: feed.id.to_string(),
                    status: FeedRefreshStatus::Failed,
                    entry_count: 0,
                    last_updated_epoch_sec: updated_sec,
                    detail: format!("{reason}; cache parse failed: {e}"),
                },
            };
        }
        FeedRefreshResult {
            feed_id: feed.id.to_string(),
            status: FeedRefreshStatus::Failed,
            entry_count: 0,
            last_updated_epoch_sec: None,
            detail: reason.to_string(),
        }
    }

    pub fn current_index(&self) -> Arc<DualStackIpIndex> {
        Arc::clone(&self.main_index.read())
    }

    pub fn last_report(&self) -> Option<RefreshReport> {
        self.last_report.read().clone()
    }

    pub fn try_lookup(&self, raw_ip: &str) -> Option<IpRiskVerdict> {
        let addr = parse_ip_opt(raw_ip)?;
        Some(self.lookup_addr(addr))
    }

    pub fn lookup_addr(&self, addr: IpAddr) -> IpRiskVerdict {
        let canonical = canonicalize_ip(addr);
        let ipv6 = matches!(canonical, IpAddr::V6(_));
        let normalized_prefix = normalize_tracking_prefix(canonical);

        // 1. Special-use addresses (RFC 6598 CGNAT & RFC 1918/bogon)
        if let Some(special_cat) = classify_special_address(canonical) {
            if special_cat == IpCategory::MobileCgnat {
                return IpRiskVerdict {
                    normalized_prefix,
                    ipv6: false,
                    asn: 0,
                    asn_org: "RFC 6598 Shared Address Space (CGNAT)".to_string(),
                    country_code: String::new(),
                    categories: vec![IpCategory::MobileCgnat],
                    risk_score: IpCategory::MobileCgnat.base_risk(),
                    shared_network: true,
                    evasion_weight_multiplier: IpCategory::MobileCgnat.evasion_multiplier(),
                    matched_feeds: vec!["rfc6598_cgnat".to_string()],
                };
            }
            return IpRiskVerdict {
                normalized_prefix,
                ipv6,
                asn: 0,
                asn_org: "Private / Bogon Reserved".to_string(),
                country_code: String::new(),
                categories: vec![IpCategory::PrivateBogon],
                risk_score: 0,
                shared_network: true,
                evasion_weight_multiplier: 0.0,
                matched_feeds: vec!["rfc_private_bogon".to_string()],
            };
        }

        // 2. Query lock-free immutable snapshot
        let index = self.current_index();
        let m = index.lookup(canonical);
        let asn = m.asn;
        let mut asn_org = m.asn_org;
        let mut country_code = m.country_code;
        let mut categories: BTreeSet<IpCategory> = m.categories.into_iter().collect();
        let mut matched_feeds = m.matched_feeds;

        // 3. Enrich with curated BuiltInAsnRegistry & Spamhaus ASN-DROP
        if asn > 0 {
            if let Some(profile) = asn_registry::lookup(asn) {
                categories.insert(profile.category);
                if asn_org.is_empty() {
                    asn_org = profile.org_name.to_string();
                }
                if country_code.is_empty() {
                    country_code = profile.country_code.to_string();
                }
                if !matched_feeds.iter().any(|f| f == "builtin_asn_registry") {
                    matched_feeds.push("builtin_asn_registry".to_string());
                }
            }
            if m.dropped_asn {
                categories.insert(IpCategory::MaliciousDrop);
                if !matched_feeds.iter().any(|f| f == "spamhaus_asn_drop") {
                    matched_feeds.push("spamhaus_asn_drop".to_string());
                }
            }
        }

        // 4. Trusted CDN safety invariant
        if categories.contains(&IpCategory::TrustedCdn) {
            categories.remove(&IpCategory::MaliciousDrop);
            return IpRiskVerdict {
                normalized_prefix,
                ipv6,
                asn,
                asn_org,
                country_code,
                categories: categories.into_iter().collect(),
                risk_score: 0,
                shared_network: true,
                evasion_weight_multiplier: IpCategory::TrustedCdn.evasion_multiplier(),
                matched_feeds,
            };
        }

        // 5. Fallback
        if categories.is_empty() {
            let fallback = if asn > 0 {
                IpCategory::Residential
            } else {
                IpCategory::Unknown
            };
            return IpRiskVerdict {
                normalized_prefix,
                ipv6,
                asn,
                asn_org,
                country_code,
                categories: vec![fallback],
                risk_score: fallback.base_risk(),
                shared_network: fallback.is_shared_by_default(),
                evasion_weight_multiplier: fallback.evasion_multiplier(),
                matched_feeds,
            };
        }

        // 6. Conservative risk score & evasion multiplier
        let mut shared_network = false;
        let mut evasion_multiplier = 1.0_f64;
        for &cat in &categories {
            if cat.is_shared_by_default() {
                shared_network = true;
            }
            if cat.evasion_multiplier() < evasion_multiplier {
                evasion_multiplier = cat.evasion_multiplier();
            }
        }
        let risk_score = compute_risk_score(&categories);

        IpRiskVerdict {
            normalized_prefix,
            ipv6,
            asn,
            asn_org,
            country_code,
            categories: categories.into_iter().collect(),
            risk_score,
            shared_network,
            evasion_weight_multiplier: evasion_multiplier,
            matched_feeds,
        }
    }

    fn cache_data_file(&self, feed_id: &str) -> PathBuf {
        self.cache_dir.join(format!("{feed_id}.dat"))
    }

    fn cache_meta_file(&self, feed_id: &str) -> PathBuf {
        self.cache_dir.join(format!("{feed_id}.meta.json"))
    }

    fn read_cache_meta(&self, feed_id: &str) -> Option<CacheMeta> {
        let content = fs::read_to_string(self.cache_meta_file(feed_id)).ok()?;
        serde_json::from_str(&content).ok()
    }

    fn write_cache_meta(&self, meta: &CacheMeta) {
        let tmp = self.cache_dir.join(format!("{}.meta.json.tmp", meta.feed_id));
        if let Ok(json) = serde_json::to_string(meta)
            && fs::write(&tmp, json).is_ok()
        {
            let _ = fs::rename(&tmp, self.cache_meta_file(&meta.feed_id));
        }
    }
}

fn compute_risk_score(categories: &BTreeSet<IpCategory>) -> i32 {
    let has_hard_threat = categories.contains(&IpCategory::MaliciousDrop)
        || categories.contains(&IpCategory::TorExit)
        || categories.contains(&IpCategory::Proxy)
        || categories.contains(&IpCategory::Vpn);

    if !has_hard_threat {
        if categories.contains(&IpCategory::GameAccelerator) {
            return IpCategory::GameAccelerator.base_risk();
        }
        if categories.contains(&IpCategory::CnCloudRelay) {
            return IpCategory::CnCloudRelay.base_risk();
        }
        if categories.contains(&IpCategory::MobileCgnat)
            && !categories.contains(&IpCategory::Datacenter)
        {
            return IpCategory::MobileCgnat.base_risk();
        }
    }

    let mut max_base = 0;
    let mut high_risk_signals = 0;
    for &cat in categories {
        if cat.base_risk() > max_base {
            max_base = cat.base_risk();
        }
        if matches!(
            cat,
            IpCategory::Datacenter
                | IpCategory::Vpn
                | IpCategory::Proxy
                | IpCategory::TorExit
                | IpCategory::MaliciousDrop
        ) {
            high_risk_signals += 1;
        }
    }
    let synergy = if high_risk_signals > 1 {
        (high_risk_signals - 1) * 5
    } else {
        0
    };
    (max_base + synergy).clamp(0, 100)
}

fn file_modified_epoch_sec(path: &Path) -> Option<i64> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some(
        modified
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    )
}

fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Hint glibc on Linux to return freed heap arenas to the OS immediately after transient bursts
/// (e.g., IPDB feed rebuilds) to keep resident memory tiny on 1GB servers.
pub fn trim_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}
