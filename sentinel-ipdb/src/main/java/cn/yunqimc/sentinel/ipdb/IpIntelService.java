package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Offline-first, zero-API-key IPv4/IPv6 network intelligence service.
 *
 * <p>Features:
 * <ul>
 *   <li>Instant startup via {@link #loadFromCacheAndSeed()} (&lt;100 ms, zero network blocking).</li>
 *   <li>HTTP conditional fetching ({@code ETag} / {@code If-Modified-Since}) via JDK {@link HttpClient}
 *       with {@code User-Agent: YunqiSentinel/1.0}, atomic disk caching, and stale-while-revalidate
 *       offline fallback.</li>
 *   <li>Lock-free atomic snapshot swap ({@link AtomicReference}) for sub-microsecond concurrent lookups.</li>
 *   <li>Chinese game accelerator, CN cloud relay, high-NAT carrier, RFC 6598 CGNAT, and Cloudflare
 *       false-positive protection.</li>
 *   <li>Instant local server whitelists/blacklists via {@link #addCustomOverride(String, IpCategory, String)}.</li>
 * </ul>
 */
public final class IpIntelService implements AutoCloseable {

    public static final String USER_AGENT = "YunqiSentinel/1.0";
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(30);
    public static final long DEFAULT_MAX_FEED_BYTES = 12L * 1024L * 1024L;       // 12 MiB for standard feeds
    public static final long LARGE_ASN_MAX_FEED_BYTES = 64L * 1024L * 1024L;     // 64 MiB for iptoasn_combined
    private static final int DOWNLOAD_BUFFER_BYTES = 16 * 1024;

    private static final Logger LOG = LoggerFactory.getLogger(IpIntelService.class);

    public enum FeedRefreshStatus {
        OK,
        NOT_MODIFIED,
        CACHED_FALLBACK,
        FAILED
    }

    public record FeedRefreshResult(
            String feedId,
            FeedRefreshStatus status,
            int entryCount,
            Instant lastUpdatedAt,
            String detail
    ) {}

    public record RefreshReport(
            Instant completedAt,
            long elapsedMillis,
            int seedEntries,
            List<FeedRefreshResult> feedResults
    ) {
        public Optional<FeedRefreshResult> resultFor(String feedId) {
            return feedResults.stream().filter(r -> r.feedId().equals(feedId)).findFirst();
        }
    }

    public record CustomOverride(String cidr, IpCategory category, String label) {}

    private record CacheMeta(
            String feedId,
            String url,
            String etag,
            String lastModified,
            long fetchedAtEpochMs,
            int entryCount
    ) {}

    private final Path cacheDir;
    private final List<OpenFeedCatalog.FeedDefinition> feeds;
    private final OpenFeedCatalog.CatalogConfig catalogConfig;
    private final HttpClient httpClient;
    private final Duration requestTimeout;
    private final ExecutorService refreshExecutor;
    private final Object refreshLock = new Object();

    private final AtomicReference<DualStackIpIndex> mainIndexRef = new AtomicReference<>(DualStackIpIndex.empty());
    private final AtomicReference<DualStackIpIndex> overrideIndexRef = new AtomicReference<>(DualStackIpIndex.empty());
    private final Map<String, CustomOverride> customOverrides = Collections.synchronizedMap(new LinkedHashMap<>());

    public IpIntelService(Path cacheDir) {
        this(cacheDir, OpenFeedCatalog.allFeeds(), OpenFeedCatalog.CatalogConfig.defaults(),
                DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT);
    }

    public IpIntelService(Path cacheDir, OpenFeedCatalog.CatalogConfig catalogConfig) {
        this(cacheDir, OpenFeedCatalog.allFeeds(), catalogConfig,
                DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT);
    }

    public IpIntelService(
            Path cacheDir,
            List<OpenFeedCatalog.FeedDefinition> feeds,
            OpenFeedCatalog.CatalogConfig catalogConfig,
            Duration connectTimeout,
            Duration requestTimeout
    ) {
        this.cacheDir = Objects.requireNonNull(cacheDir, "cacheDir");
        this.feeds = List.copyOf(Objects.requireNonNull(feeds, "feeds"));
        this.catalogConfig = Objects.requireNonNull(catalogConfig, "catalogConfig");
        this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Objects.requireNonNull(connectTimeout, "connectTimeout"))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.refreshExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "yunqisentinel-ipdb-refresh");
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Loads the bundled offline seed ranges and any previously cached feed files from {@code cacheDir}
     * without making any network requests. Guaranteed fast startup (&lt;100 ms on seed + standard feeds).
     */
    public RefreshReport loadFromCacheAndSeed() {
        long startNanos = System.nanoTime();
        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        int seedCount = loadSeedSafely(builder);

        List<OpenFeedCatalog.FeedDefinition> enabled = OpenFeedCatalog.enabledFeeds(feeds, catalogConfig);
        List<FeedRefreshResult> results = new ArrayList<>(enabled.size());

        for (OpenFeedCatalog.FeedDefinition feed : enabled) {
            Path dataFile = cacheDataFile(feed.id());
            if (!Files.isRegularFile(dataFile)) {
                continue;
            }
            CacheMeta meta = readCacheMeta(feed.id());
            Instant updatedAt = meta != null && meta.fetchedAtEpochMs() > 0
                    ? Instant.ofEpochMilli(meta.fetchedAtEpochMs())
                    : fileLastModified(dataFile);
            try (InputStream in = Files.newInputStream(dataFile)) {
                int count = FeedParsers.parse(feed, in, builder);
                results.add(new FeedRefreshResult(feed.id(), FeedRefreshStatus.CACHED_FALLBACK, count, updatedAt, "Loaded from local cache"));
            } catch (IOException e) {
                LOG.warn("Failed to parse cached feed {}: {}", feed.id(), e.getMessage());
                results.add(new FeedRefreshResult(feed.id(), FeedRefreshStatus.FAILED, 0, updatedAt, "Cache parse error: " + e.getMessage()));
            }
        }

        mainIndexRef.set(builder.build());
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return new RefreshReport(Instant.now(), elapsedMs, seedCount, List.copyOf(results));
    }

    /**
     * Triggers an asynchronous background refresh of all enabled feeds.
     */
    public CompletableFuture<RefreshReport> refreshFeedsAsync() {
        return CompletableFuture.supplyAsync(this::refreshFeedsNow, refreshExecutor);
    }

    /**
     * Downloads enabled feeds with {@code ETag} / {@code If-Modified-Since} conditional caching,
     * falls back to stale cache on network/HTTP errors, rebuilds the immutable {@link DualStackIpIndex},
     * and atomically swaps it live.
     */
    public RefreshReport refreshFeedsNow() {
        synchronized (refreshLock) {
            long startNanos = System.nanoTime();
            try {
                Files.createDirectories(cacheDir);
            } catch (IOException e) {
                LOG.warn("Could not create ipdb cache directory {}: {}", cacheDir, e.getMessage());
            }

            DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
            int seedCount = loadSeedSafely(builder);

            List<OpenFeedCatalog.FeedDefinition> enabled = OpenFeedCatalog.enabledFeeds(feeds, catalogConfig);
            List<FeedRefreshResult> results = new ArrayList<>(enabled.size());

            for (OpenFeedCatalog.FeedDefinition feed : enabled) {
                results.add(refreshSingleFeed(feed, builder));
            }

            mainIndexRef.set(builder.build());
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
            return new RefreshReport(Instant.now(), elapsedMs, seedCount, List.copyOf(results));
        }
    }

    /**
     * Adds or updates a local server whitelist/blacklist CIDR override and applies it immediately.
     */
    public void addCustomOverride(String cidr, IpCategory category, String label) {
        Objects.requireNonNull(cidr, "cidr");
        Objects.requireNonNull(category, "category");
        String normalizedCidr = cidr.trim();
        String safeLabel = (label == null || label.isBlank()) ? "custom" : label.trim();
        // Validate CIDR syntax eagerly
        if (normalizedCidr.indexOf(':') >= 0) {
            IpAddressUtil.parseIpv6Cidr(normalizedCidr);
        } else {
            IpAddressUtil.parseIpv4Cidr(normalizedCidr);
        }
        customOverrides.put(normalizedCidr, new CustomOverride(normalizedCidr, category, safeLabel));
        rebuildOverrideIndex();
    }

    /**
     * Removes a previously registered custom CIDR override.
     */
    public boolean removeCustomOverride(String cidr) {
        if (cidr == null) {
            return false;
        }
        boolean removed = customOverrides.remove(cidr.trim()) != null;
        if (removed) {
            rebuildOverrideIndex();
        }
        return removed;
    }

    /**
     * Returns a snapshot of currently registered custom overrides.
     */
    public List<CustomOverride> customOverrides() {
        synchronized (customOverrides) {
            return List.copyOf(customOverrides.values());
        }
    }

    /**
     * Returns the current immutable main {@link DualStackIpIndex} snapshot.
     */
    public DualStackIpIndex currentIndex() {
        return mainIndexRef.get();
    }

    /**
     * Atomically installs a pre-built immutable {@link DualStackIpIndex} snapshot.
     */
    public void installIndex(DualStackIpIndex index) {
        mainIndexRef.set(Objects.requireNonNull(index, "index"));
    }

    /**
     * Evaluates an IPv4 or IPv6 literal string and returns a complete {@link IpRiskVerdict}.
     *
     * @throws IllegalArgumentException if {@code ip} is not a valid IPv4 or IPv6 literal
     */
    public IpRiskVerdict lookup(String ip) {
        return lookup(IpAddressUtil.parse(ip));
    }

    /**
     * Evaluates an IP literal string safely, returning {@link Optional#empty()} for invalid input.
     */
    public Optional<IpRiskVerdict> tryLookup(String ip) {
        return IpAddressUtil.tryParse(ip).map(this::lookup);
    }

    /**
     * Evaluates an {@link InetAddress} (automatically canonicalizing IPv4-mapped IPv6)
     * and computes a conservative, false-positive-safe {@link IpRiskVerdict}.
     */
    public IpRiskVerdict lookup(InetAddress address) {
        InetAddress canonical = IpAddressUtil.canonicalize(Objects.requireNonNull(address, "address"));
        boolean ipv6 = canonical instanceof Inet6Address;
        String normalizedPrefix = IpAddressUtil.normalizeTrackingPrefix(canonical);

        // 1. Check special-use addresses (RFC 6598 CGNAT & RFC 1918/private/bogon)
        //    Invariant: private/bogon and CGNAT are NEVER flagged as malicious.
        Optional<IpCategory> special = IpAddressUtil.classifySpecialAddress(canonical);
        if (special.isPresent()) {
            IpCategory specialCat = special.get();
            if (specialCat == IpCategory.MOBILE_CGNAT) {
                return new IpRiskVerdict(
                        normalizedPrefix,
                        false,
                        0,
                        "RFC 6598 Shared Address Space (CGNAT)",
                        "",
                        Set.of(IpCategory.MOBILE_CGNAT),
                        IpCategory.MOBILE_CGNAT.baseRisk(),
                        true,
                        IpCategory.MOBILE_CGNAT.evasionMultiplier(),
                        List.of("rfc6598_cgnat")
                );
            }
            return new IpRiskVerdict(
                    normalizedPrefix,
                    ipv6,
                    0,
                    "Private / Bogon Reserved",
                    "",
                    Set.of(IpCategory.PRIVATE_BOGON),
                    0,
                    true,
                    0.0,
                    List.of("rfc_private_bogon")
            );
        }

        // 2. Query immutable lock-free main index and custom override index
        DualStackIpIndex index = mainIndexRef.get();
        DualStackIpIndex.MatchResult match = index.lookup(canonical);
        DualStackIpIndex.MatchResult overrideMatch = overrideIndexRef.get().lookup(canonical);

        int asn = match.asn();
        String asnOrg = match.asnOrg();
        String countryCode = match.countryCode();

        EnumSet<IpCategory> categories = EnumSet.noneOf(IpCategory.class);
        categories.addAll(match.categories());

        List<String> matchedFeeds = new ArrayList<>(match.matchedFeeds());

        // 3. Enrich with curated BuiltInAsnRegistry & Spamhaus ASN-DROP
        if (asn > 0) {
            Optional<BuiltInAsnRegistry.AsnProfile> profileOpt = BuiltInAsnRegistry.lookup(asn);
            if (profileOpt.isPresent()) {
                BuiltInAsnRegistry.AsnProfile profile = profileOpt.get();
                categories.add(profile.category());
                if (asnOrg == null || asnOrg.isEmpty()) {
                    asnOrg = profile.orgName();
                }
                if (countryCode == null || countryCode.isEmpty()) {
                    countryCode = profile.countryCode();
                }
                if (!matchedFeeds.contains("builtin_asn_registry")) {
                    matchedFeeds.add("builtin_asn_registry");
                }
            }
            if (match.droppedAsn()) {
                categories.add(IpCategory.MALICIOUS_DROP);
                if (!matchedFeeds.contains(OpenFeedCatalog.SPAMHAUS_ASN_DROP.id())) {
                    matchedFeeds.add(OpenFeedCatalog.SPAMHAUS_ASN_DROP.id());
                }
            }
        }

        // 4. Apply local server custom overrides (whitelists & blacklists)
        boolean customWhitelisted = false;
        if (!overrideMatch.categories().isEmpty()) {
            for (String ovFeed : overrideMatch.matchedFeeds()) {
                if (!matchedFeeds.contains(ovFeed)) {
                    matchedFeeds.add(ovFeed);
                }
            }
            if (overrideMatch.categories().contains(IpCategory.TRUSTED_CDN)
                    || overrideMatch.categories().contains(IpCategory.RESIDENTIAL)) {
                customWhitelisted = true;
                categories.clear();
                categories.addAll(overrideMatch.categories());
            } else {
                categories.addAll(overrideMatch.categories());
            }
        }

        // 5. Trusted CDN (Cloudflare / Fastly) safety invariant: NEVER flag as malicious!
        if (categories.contains(IpCategory.TRUSTED_CDN)) {
            categories.remove(IpCategory.MALICIOUS_DROP);
            return new IpRiskVerdict(
                    normalizedPrefix,
                    ipv6,
                    asn,
                    asnOrg == null ? "" : asnOrg,
                    countryCode == null ? "" : countryCode,
                    Collections.unmodifiableSet(categories),
                    0,
                    true,
                    IpCategory.TRUSTED_CDN.evasionMultiplier(),
                    List.copyOf(matchedFeeds)
            );
        }

        // 6. Custom local whitelist (e.g., RESIDENTIAL override)
        if (customWhitelisted) {
            return new IpRiskVerdict(
                    normalizedPrefix,
                    ipv6,
                    asn,
                    asnOrg == null ? "" : asnOrg,
                    countryCode == null ? "" : countryCode,
                    Collections.unmodifiableSet(categories),
                    0,
                    false,
                    IpCategory.RESIDENTIAL.evasionMultiplier(),
                    List.copyOf(matchedFeeds)
            );
        }

        // 7. Fallback when no threat/relay/carrier feed matched
        if (categories.isEmpty()) {
            IpCategory fallback = asn > 0 ? IpCategory.RESIDENTIAL : IpCategory.UNKNOWN;
            return new IpRiskVerdict(
                    normalizedPrefix,
                    ipv6,
                    asn,
                    asnOrg == null ? "" : asnOrg,
                    countryCode == null ? "" : countryCode,
                    Set.of(fallback),
                    fallback.baseRisk(),
                    fallback.isSharedByDefault(),
                    fallback.evasionMultiplier(),
                    List.copyOf(matchedFeeds)
            );
        }

        // 8. Compute conservative risk score, shared-network flag, and dampened evasion multiplier
        boolean sharedNetwork = false;
        double evasionMultiplier = 1.0;
        for (IpCategory cat : categories) {
            if (cat.isSharedByDefault()) {
                sharedNetwork = true;
            }
            if (cat.evasionMultiplier() < evasionMultiplier) {
                evasionMultiplier = cat.evasionMultiplier();
            }
        }

        int riskScore = computeRiskScore(categories);

        return new IpRiskVerdict(
                normalizedPrefix,
                ipv6,
                asn,
                asnOrg == null ? "" : asnOrg,
                countryCode == null ? "" : countryCode,
                Collections.unmodifiableSet(categories),
                riskScore,
                sharedNetwork,
                evasionMultiplier,
                List.copyOf(matchedFeeds)
        );
    }

    private static int computeRiskScore(Set<IpCategory> categories) {
        boolean hasHardThreat = categories.contains(IpCategory.MALICIOUS_DROP)
                || categories.contains(IpCategory.TOR_EXIT)
                || categories.contains(IpCategory.PROXY)
                || categories.contains(IpCategory.VPN);

        // Protect Chinese game accelerators and CN cloud relays from being penalized by
        // overlapping generic datacenter lists when no VPN/Proxy/Tor/DROP threat is present.
        if (!hasHardThreat) {
            if (categories.contains(IpCategory.GAME_ACCELERATOR)) {
                return IpCategory.GAME_ACCELERATOR.baseRisk();
            }
            if (categories.contains(IpCategory.CN_CLOUD_RELAY)) {
                return IpCategory.CN_CLOUD_RELAY.baseRisk();
            }
            if (categories.contains(IpCategory.MOBILE_CGNAT) && !categories.contains(IpCategory.DATACENTER)) {
                return IpCategory.MOBILE_CGNAT.baseRisk();
            }
        }

        int maxBase = 0;
        int highRiskSignals = 0;
        for (IpCategory cat : categories) {
            if (cat.baseRisk() > maxBase) {
                maxBase = cat.baseRisk();
            }
            if (cat == IpCategory.DATACENTER
                    || cat == IpCategory.VPN
                    || cat == IpCategory.PROXY
                    || cat == IpCategory.TOR_EXIT
                    || cat == IpCategory.MALICIOUS_DROP) {
                highRiskSignals++;
            }
        }
        int synergyBonus = highRiskSignals > 1 ? (highRiskSignals - 1) * 5 : 0;
        return Math.min(100, Math.max(0, maxBase + synergyBonus));
    }

    // ---- Feed Fetching & Atomic Caching ----

    private FeedRefreshResult refreshSingleFeed(
            OpenFeedCatalog.FeedDefinition feed,
            DualStackIpIndex.Builder builder
    ) {
        String effectiveUrl = OpenFeedCatalog.resolveUrl(feed, catalogConfig.githubMirrorPrefix());
        Path dataFile = cacheDataFile(feed.id());
        CacheMeta existingMeta = readCacheMeta(feed.id());
        boolean hasCache = Files.isRegularFile(dataFile);

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(URI.create(effectiveUrl))
                .GET()
                .timeout(requestTimeout)
                .header("User-Agent", USER_AGENT)
                .header("Accept-Encoding", "identity");

        if (hasCache && existingMeta != null) {
            if (existingMeta.etag() != null && !existingMeta.etag().isBlank()) {
                reqBuilder.header("If-None-Match", existingMeta.etag());
            }
            if (existingMeta.lastModified() != null && !existingMeta.lastModified().isBlank()) {
                reqBuilder.header("If-Modified-Since", existingMeta.lastModified());
            }
        }

        try {
            HttpResponse<InputStream> response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
            int status = response.statusCode();

            if (status == 304 && hasCache) {
                // Drain/close empty body
                try (InputStream ignored = response.body()) {
                    // no-op
                }
                Instant updatedAt = existingMeta != null && existingMeta.fetchedAtEpochMs() > 0
                        ? Instant.ofEpochMilli(existingMeta.fetchedAtEpochMs())
                        : fileLastModified(dataFile);
                try (InputStream cachedIn = Files.newInputStream(dataFile)) {
                    int count = FeedParsers.parse(feed, cachedIn, builder);
                    return new FeedRefreshResult(feed.id(), FeedRefreshStatus.NOT_MODIFIED, count, updatedAt, "HTTP 304 Not Modified");
                }
            }

            if (status >= 200 && status < 300) {
                long maxBytes = maxDownloadBytesFor(feed);
                OptionalLong contentLength = response.headers().firstValueAsLong("Content-Length");
                if (contentLength.isPresent() && contentLength.getAsLong() > maxBytes) {
                    try (InputStream ignored = response.body()) {
                        // Close stream immediately without downloading oversized response
                    }
                    return fallbackToCacheOrFail(feed, builder, dataFile, existingMeta,
                            "Feed Content-Length " + contentLength.getAsLong()
                                    + " exceeded max download cap of " + maxBytes + " bytes");
                }

                Path tmpFile = cacheDir.resolve(feed.id() + ".dat.tmp");
                try (InputStream body = response.body()) {
                    copyBounded(body, tmpFile, maxBytes);
                } catch (IOException | RuntimeException e) {
                    deleteQuietly(tmpFile);
                    throw e;
                }
                atomicMove(tmpFile, dataFile);

                int count;
                try (InputStream savedIn = Files.newInputStream(dataFile)) {
                    count = FeedParsers.parse(feed, savedIn, builder);
                }

                String etag = response.headers().firstValue("ETag").orElse("");
                String lastMod = response.headers().firstValue("Last-Modified").orElse("");
                Instant now = Instant.now();
                writeCacheMeta(new CacheMeta(feed.id(), effectiveUrl, etag, lastMod, now.toEpochMilli(), count));
                return new FeedRefreshResult(feed.id(), FeedRefreshStatus.OK, count, now, "HTTP " + status);
            }

            // Non-2xx / non-304 status -> close body and fall back to stale cache if available
            try (InputStream ignored = response.body()) {
                // no-op
            }
            return fallbackToCacheOrFail(feed, builder, dataFile, existingMeta, "HTTP " + status);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return fallbackToCacheOrFail(feed, builder, dataFile, existingMeta, "Interrupted: " + e.getMessage());
        } catch (IOException | RuntimeException e) {
            return fallbackToCacheOrFail(feed, builder, dataFile, existingMeta, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private FeedRefreshResult fallbackToCacheOrFail(
            OpenFeedCatalog.FeedDefinition feed,
            DualStackIpIndex.Builder builder,
            Path dataFile,
            CacheMeta existingMeta,
            String reason
    ) {
        if (Files.isRegularFile(dataFile)) {
            Instant updatedAt = existingMeta != null && existingMeta.fetchedAtEpochMs() > 0
                    ? Instant.ofEpochMilli(existingMeta.fetchedAtEpochMs())
                    : fileLastModified(dataFile);
            try (InputStream in = Files.newInputStream(dataFile)) {
                int count = FeedParsers.parse(feed, in, builder);
                LOG.debug("Feed {} using stale cache fallback ({})", feed.id(), reason);
                return new FeedRefreshResult(feed.id(), FeedRefreshStatus.CACHED_FALLBACK, count, updatedAt, "Fallback to cache: " + reason);
            } catch (IOException parseErr) {
                return new FeedRefreshResult(feed.id(), FeedRefreshStatus.FAILED, 0, updatedAt,
                        reason + "; cache parse failed: " + parseErr.getMessage());
            }
        }
        LOG.debug("Feed {} refresh failed with no cache available: {}", feed.id(), reason);
        return new FeedRefreshResult(feed.id(), FeedRefreshStatus.FAILED, 0, null, reason);
    }

    private int loadSeedSafely(DualStackIpIndex.Builder builder) {
        try {
            return BuiltInAsnRegistry.loadSeedRanges(builder);
        } catch (IOException e) {
            LOG.warn("Failed to load bundled seed-ranges.txt: {}", e.getMessage());
            return 0;
        }
    }

    private void rebuildOverrideIndex() {
        DualStackIpIndex.Builder b = DualStackIpIndex.builder();
        synchronized (customOverrides) {
            for (CustomOverride ov : customOverrides.values()) {
                b.addCidr(ov.cidr(), ov.category(), "override:" + ov.label());
            }
        }
        overrideIndexRef.set(b.build());
    }

    private Path cacheDataFile(String feedId) {
        return cacheDir.resolve(feedId + ".dat");
    }

    private Path cacheMetaFile(String feedId) {
        return cacheDir.resolve(feedId + ".meta.json");
    }

    private CacheMeta readCacheMeta(String feedId) {
        Path metaFile = cacheMetaFile(feedId);
        if (!Files.isRegularFile(metaFile)) {
            return null;
        }
        try {
            String json = Files.readString(metaFile, StandardCharsets.UTF_8);
            return SentinelGson.compact().fromJson(json, CacheMeta.class);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private void writeCacheMeta(CacheMeta meta) {
        Path metaFile = cacheMetaFile(meta.feedId());
        Path tmpFile = cacheDir.resolve(meta.feedId() + ".meta.json.tmp");
        try {
            Files.writeString(tmpFile, SentinelGson.compact().toJson(meta), StandardCharsets.UTF_8);
            atomicMove(tmpFile, metaFile);
        } catch (IOException e) {
            LOG.debug("Failed to write cache metadata for {}: {}", meta.feedId(), e.getMessage());
        }
    }

    static long maxDownloadBytesFor(OpenFeedCatalog.FeedDefinition feed) {
        if (OpenFeedCatalog.IPTOASN_COMBINED.id().equals(feed.id()) || feed.optionalLarge()) {
            return LARGE_ASN_MAX_FEED_BYTES;
        }
        return DEFAULT_MAX_FEED_BYTES;
    }

    private static long copyBounded(InputStream in, Path target, long maxBytes) throws IOException {
        byte[] buffer = new byte[DOWNLOAD_BUFFER_BYTES];
        long total = 0L;
        try (OutputStream out = Files.newOutputStream(target,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new IOException("Feed response exceeded max download cap of " + maxBytes + " bytes");
                }
                out.write(buffer, 0, read);
            }
        } catch (IOException | RuntimeException e) {
            deleteQuietly(target);
            throw e;
        }
        return total;
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
        }
    }

    private static void atomicMove(Path src, Path dst) throws IOException {
        try {
            Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static Instant fileLastModified(Path file) {
        try {
            return Files.getLastModifiedTime(file).toInstant();
        } catch (IOException e) {
            return null;
        }
    }

    @Override
    public void close() {
        refreshExecutor.shutdownNow();
    }
}
