package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class IpIntelServiceTest {

    @Test
    void airGappedSeedBootIsFastAndResolvesCoreProfiles(@TempDir Path tempDir) {
        try (IpIntelService service = new IpIntelService(tempDir)) {
            IpIntelService.RefreshReport report = service.loadFromCacheAndSeed();
            assertTrue(report.seedEntries() >= 50, "Expected bundled seed ranges loaded");
            assertTrue(report.elapsedMillis() < 500, "Air-gapped boot should be near-instant");

            // Cloudflare IPv4 & IPv6 + IPv4-mapped IPv6
            IpRiskVerdict cfV4 = service.lookup("1.1.1.1");
            assertTrue(cfV4.categories().contains(IpCategory.TRUSTED_CDN));
            assertTrue(cfV4.isPrivateOrTrusted());
            assertFalse(cfV4.isHardMalicious());
            assertEquals(0, cfV4.riskScore());
            assertEquals(13335, cfV4.asn());
            assertEquals("1.1.1.0/24", cfV4.normalizedPrefix());

            IpRiskVerdict cfMapped = service.lookup("::ffff:1.1.1.1");
            assertFalse(cfMapped.ipv6());
            assertEquals("1.1.1.0/24", cfMapped.normalizedPrefix());
            assertTrue(cfMapped.categories().contains(IpCategory.TRUSTED_CDN));
            assertFalse(cfMapped.isHardMalicious());

            IpRiskVerdict cfV6 = service.lookup("2606:4700:4700::1111");
            assertTrue(cfV6.ipv6());
            assertEquals("2606:4700:4700::/64", cfV6.normalizedPrefix());
            assertTrue(cfV6.categories().contains(IpCategory.TRUSTED_CDN));
            assertFalse(cfV6.isHardMalicious());
            assertEquals(0, cfV6.riskScore());
        }
    }

    @Test
    void chineseGameAcceleratorsCloudRelaysAndHighNatCarriersHaveLowEvasionMultiplierAndAreNonMalicious(@TempDir Path tempDir) {
        // Verify BuiltInAsnRegistry covers all required ASNs
        int[] expectedAccelerators = {45062, 137263, 131659, 146834};
        for (int asn : expectedAccelerators) {
            assertEquals(IpCategory.GAME_ACCELERATOR, BuiltInAsnRegistry.lookup(asn).orElseThrow().category());
        }
        int[] expectedCnCloud = {37963, 45102, 134963, 203513, 45090, 132203, 133478, 55990, 136907, 137718, 21859, 29752, 139625, 393502};
        for (int asn : expectedCnCloud) {
            assertEquals(IpCategory.CN_CLOUD_RELAY, BuiltInAsnRegistry.lookup(asn).orElseThrow().category());
        }
        int[] expectedCnCarriers = {4134, 4809, 134764, 4837, 9929, 9808, 56040, 56041, 56046, 56048, 58453};
        for (int asn : expectedCnCarriers) {
            assertEquals(IpCategory.MOBILE_CGNAT, BuiltInAsnRegistry.lookup(asn).orElseThrow().category());
        }
        int[] expectedGlobalDc = {16509, 14618, 15169, 396982, 8075, 14061, 24940, 16276, 20473, 63949, 31898, 51167};
        for (int asn : expectedGlobalDc) {
            assertEquals(IpCategory.DATACENTER, BuiltInAsnRegistry.lookup(asn).orElseThrow().category());
        }
        assertEquals(IpCategory.TRUSTED_CDN, BuiltInAsnRegistry.lookup(13335).orElseThrow().category());
        assertEquals(IpCategory.TRUSTED_CDN, BuiltInAsnRegistry.lookup(54113).orElseThrow().category());

        try (IpIntelService service = new IpIntelService(tempDir)) {
            // Simulate an IPtoASN + X4BNet Datacenter snapshot where CN accelerator/cloud ranges ALSO overlap datacenter feed
            DualStackIpIndex index = DualStackIpIndex.builder()
                    .addAsnRangeV4(v4("59.111.0.0"), v4("59.111.255.255"), 45062, "CN", "NETEASE-CN")
                    .addCidr("59.111.0.0/16", IpCategory.DATACENTER, "x4bnet_dc_v4")
                    .addAsnRangeV4(v4("47.52.0.0"), v4("47.55.255.255"), 45102, "CN", "ALIBABA-CN-NET")
                    .addCidr("47.52.0.0/14", IpCategory.DATACENTER, "x4bnet_dc_v4")
                    .addAsnRangeV4(v4("114.80.0.0"), v4("114.95.255.255"), 4134, "CN", "CHINANET")
                    .addAsnRangeV4(v4("111.0.0.0"), v4("111.63.255.255"), 9808, "CN", "CMNET")
                    .build();
            service.installIndex(index);

            // NetEase UU (AS45062)
            IpRiskVerdict uu = service.lookup("59.111.160.12");
            assertEquals(45062, uu.asn());
            assertTrue(uu.categories().contains(IpCategory.GAME_ACCELERATOR));
            assertTrue(uu.sharedNetwork());
            assertFalse(uu.isHardMalicious());
            assertEquals(0.10, uu.evasionWeightMultiplier(), 1e-9);
            assertEquals(10, uu.riskScore()); // Protected from Datacenter penalty!

            // Alibaba Cloud Relay (AS45102)
            IpRiskVerdict ali = service.lookup("47.52.88.9");
            assertEquals(45102, ali.asn());
            assertTrue(ali.categories().contains(IpCategory.CN_CLOUD_RELAY));
            assertTrue(ali.sharedNetwork());
            assertFalse(ali.isHardMalicious());
            assertEquals(0.12, ali.evasionWeightMultiplier(), 1e-9);
            assertEquals(15, ali.riskScore());

            // China Telecom (AS4134)
            IpRiskVerdict ct = service.lookup("114.80.10.20");
            assertEquals(4134, ct.asn());
            assertTrue(ct.categories().contains(IpCategory.MOBILE_CGNAT));
            assertTrue(ct.sharedNetwork());
            assertFalse(ct.isHardMalicious());
            assertEquals(0.25, ct.evasionWeightMultiplier(), 1e-9);
            assertEquals(5, ct.riskScore());

            // China Mobile (AS9808)
            IpRiskVerdict cmcc = service.lookup("111.13.100.5");
            assertEquals(9808, cmcc.asn());
            assertTrue(cmcc.categories().contains(IpCategory.MOBILE_CGNAT));
            assertTrue(cmcc.sharedNetwork());
            assertFalse(cmcc.isHardMalicious());
            assertEquals(0.25, cmcc.evasionWeightMultiplier(), 1e-9);
            assertEquals(5, cmcc.riskScore());
        }
    }

    @Test
    void privateCgnatAndCloudflareAreNeverFlaggedMalicious(@TempDir Path tempDir) {
        try (IpIntelService service = new IpIntelService(tempDir)) {
            // Even if a malicious feed erroneously contains Cloudflare or bogon entries
            DualStackIpIndex poisoned = DualStackIpIndex.builder()
                    .addCidr("104.16.0.0/13", IpCategory.TRUSTED_CDN, "cloudflare_v4")
                    .addCidr("104.16.1.1/32", IpCategory.MALICIOUS_DROP, "noisy_feed")
                    .addCidr("100.64.0.0/10", IpCategory.MALICIOUS_DROP, "unstripped_feed")
                    .addCidr("192.168.0.0/16", IpCategory.MALICIOUS_DROP, "unstripped_feed")
                    .build();
            service.installIndex(poisoned);

            // RFC 6598 CGNAT (100.64.1.5) -> MOBILE_CGNAT, NEVER malicious!
            IpRiskVerdict cgnat = service.lookup("100.64.1.5");
            assertEquals(java.util.Set.of(IpCategory.MOBILE_CGNAT), cgnat.categories());
            assertFalse(cgnat.isHardMalicious());
            assertTrue(cgnat.sharedNetwork());
            assertEquals(0.25, cgnat.evasionWeightMultiplier(), 1e-9);
            assertEquals(5, cgnat.riskScore());

            // RFC 1918 Private -> PRIVATE_BOGON, NEVER malicious!
            IpRiskVerdict priv = service.lookup("192.168.1.55");
            assertEquals(java.util.Set.of(IpCategory.PRIVATE_BOGON), priv.categories());
            assertFalse(priv.isHardMalicious());
            assertTrue(priv.isPrivateOrTrusted());
            assertEquals(0, priv.riskScore());
            assertEquals(0.0, priv.evasionWeightMultiplier(), 1e-9);

            // Cloudflare -> TRUSTED_CDN, NEVER malicious!
            IpRiskVerdict cf = service.lookup("104.16.1.1");
            assertTrue(cf.categories().contains(IpCategory.TRUSTED_CDN));
            assertFalse(cf.isHardMalicious());
            assertTrue(cf.isPrivateOrTrusted());
            assertEquals(0, cf.riskScore());
        }
    }

    @Test
    void customOverridesSupportLocalWhitelistAndBlacklist(@TempDir Path tempDir) {
        try (IpIntelService service = new IpIntelService(tempDir)) {
            service.loadFromCacheAndSeed();

            // Local blacklist
            service.addCustomOverride("45.90.10.0/24", IpCategory.MALICIOUS_DROP, "local_ban");
            IpRiskVerdict blacklisted = service.lookup("45.90.10.77");
            assertTrue(blacklisted.isHardMalicious());
            assertTrue(blacklisted.matchedFeeds().contains("override:local_ban"));

            // Local whitelist overrides a datacenter seed range (e.g. Hetzner 95.216.1.5)
            IpRiskVerdict beforeWhitelist = service.lookup("95.216.1.5");
            assertTrue(beforeWhitelist.categories().contains(IpCategory.DATACENTER));

            service.addCustomOverride("95.216.1.5/32", IpCategory.RESIDENTIAL, "admin_vps");
            IpRiskVerdict afterWhitelist = service.lookup("95.216.1.5");
            assertEquals(java.util.Set.of(IpCategory.RESIDENTIAL), afterWhitelist.categories());
            assertEquals(0, afterWhitelist.riskScore());
            assertTrue(afterWhitelist.matchedFeeds().contains("override:admin_vps"));

            assertTrue(service.removeCustomOverride("95.216.1.5/32"));
            assertTrue(service.lookup("95.216.1.5").categories().contains(IpCategory.DATACENTER));
        }
    }

    @Test
    void githubMirrorPrefixOnlyRewritesRawGithubUrls() {
        String prefix = "https://ghfast.top/";
        assertEquals(
                "https://ghfast.top/https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
                OpenFeedCatalog.resolveUrl(OpenFeedCatalog.FIREHOL_L1, prefix)
        );
        assertEquals(
                "https://www.spamhaus.org/drop/drop_v4.json",
                OpenFeedCatalog.resolveUrl(OpenFeedCatalog.SPAMHAUS_DROP_V4, prefix)
        );
        assertEquals(
                "https://proxy.example.com/?target=https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
                OpenFeedCatalog.resolveUrl(OpenFeedCatalog.IPSUM_L3, "https://proxy.example.com/?target={url}")
        );
    }

    @Test
    void httpRefreshSupportsEtag304UserAgentAndOfflineCachedFallback(@TempDir Path tempDir) throws Exception {
        AtomicInteger hits = new AtomicInteger();
        AtomicReference<String> observedUserAgent = new AtomicReference<>();
        AtomicReference<String> observedIfNoneMatch = new AtomicReference<>();
        String etagValue = "\"yq-etag-v1\"";
        String bodyContent = """
                # FireHOL mock with bogons + real threat
                100.64.0.0/10
                10.0.0.0/8
                198.51.100.0/24
                45.142.212.0/24
                """;

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/firehol.netset", exchange -> {
            hits.incrementAndGet();
            observedUserAgent.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            String inm = exchange.getRequestHeaders().getFirst("If-None-Match");
            observedIfNoneMatch.set(inm);

            if (etagValue.equals(inm)) {
                exchange.sendResponseHeaders(304, -1);
                exchange.close();
                return;
            }
            byte[] bytes = bodyContent.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("ETag", etagValue);
            exchange.getResponseHeaders().add("Last-Modified", "Sun, 27 Dec 2026 12:00:00 GMT");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        OpenFeedCatalog.FeedDefinition localFeed = new OpenFeedCatalog.FeedDefinition(
                "firehol_l1",
                "http://127.0.0.1:" + port + "/firehol.netset",
                OpenFeedCatalog.FeedFormat.NETSET_CIDR,
                IpCategory.MALICIOUS_DROP,
                true,
                true,
                false,
                "Local mock FireHOL feed"
        );

        try (IpIntelService service = new IpIntelService(
                tempDir,
                List.of(localFeed),
                new OpenFeedCatalog.CatalogConfig("", Map.of("firehol_l1", true), false),
                Duration.ofSeconds(3),
                Duration.ofSeconds(5)
        )) {
            // 1. First refresh -> HTTP 200 OK
            IpIntelService.RefreshReport r1 = service.refreshFeedsNow();
            assertEquals(IpIntelService.FeedRefreshStatus.OK, r1.resultFor("firehol_l1").orElseThrow().status());
            assertEquals(1, r1.resultFor("firehol_l1").orElseThrow().entryCount()); // bogons stripped!
            assertEquals(IpIntelService.USER_AGENT, observedUserAgent.get());
            assertTrue(service.lookup("45.142.212.55").isHardMalicious());
            assertFalse(service.lookup("100.64.1.5").isHardMalicious());
            assertTrue(service.lookup("100.64.1.5").categories().contains(IpCategory.MOBILE_CGNAT));

            // 2. Second refresh -> sends If-None-Match, receives 304 NOT_MODIFIED
            IpIntelService.RefreshReport r2 = service.refreshFeedsNow();
            assertEquals(etagValue, observedIfNoneMatch.get());
            assertEquals(IpIntelService.FeedRefreshStatus.NOT_MODIFIED, r2.resultFor("firehol_l1").orElseThrow().status());
            assertTrue(service.lookup("45.142.212.55").isHardMalicious());
            assertEquals(2, hits.get());

            // 3. Shut down HTTP server -> offline stale-while-revalidate CACHED_FALLBACK
            server.stop(0);
            IpIntelService.RefreshReport r3 = service.refreshFeedsAsync().get();
            assertEquals(IpIntelService.FeedRefreshStatus.CACHED_FALLBACK, r3.resultFor("firehol_l1").orElseThrow().status());
            assertTrue(service.lookup("45.142.212.55").isHardMalicious());

            // Cold restart with loadFromCacheAndSeed() -> works 100% offline from disk cache!
            try (IpIntelService restarted = new IpIntelService(
                    tempDir,
                    List.of(localFeed),
                    new OpenFeedCatalog.CatalogConfig("", Map.of("firehol_l1", true), false),
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(5)
            )) {
                IpIntelService.RefreshReport boot = restarted.loadFromCacheAndSeed();
                assertEquals(IpIntelService.FeedRefreshStatus.CACHED_FALLBACK, boot.resultFor("firehol_l1").orElseThrow().status());
                assertTrue(restarted.lookup("45.142.212.55").isHardMalicious());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void serviceEnforcesSpamhausAsnDropOverlappingThreatsAndSubFiveMicrosecondLookup(@TempDir Path tempDir) {
        try (IpIntelService service = new IpIntelService(tempDir)) {
            DualStackIpIndex index = DualStackIpIndex.builder()
                    // Overlapping /16 DC + /24 VPN + /32 Tor
                    .addCidr("185.220.0.0/16", IpCategory.DATACENTER, "x4bnet_dc_v4")
                    .addCidr("185.220.101.0/24", IpCategory.VPN, "x4bnet_vpn_v4")
                    .addCidr("185.220.101.10/32", IpCategory.TOR_EXIT, "tor_exits")
                    // Spamhaus ASN-DROP
                    .addDroppedAsn(64500)
                    .addAsnRangeV4(v4("194.26.135.0"), v4("194.26.135.255"), 64500, "ZZ", "Bulletproof ASN")
                    .build();
            service.installIndex(index);

            IpRiskVerdict multi = service.lookup("185.220.101.10");
            assertEquals(java.util.Set.of(IpCategory.DATACENTER, IpCategory.VPN, IpCategory.TOR_EXIT), multi.categories());
            assertTrue(multi.matchedFeeds().containsAll(List.of("x4bnet_dc_v4", "x4bnet_vpn_v4", "tor_exits")));
            assertTrue(multi.sharedNetwork());
            assertEquals(0.05, multi.evasionWeightMultiplier(), 1e-9);
            assertEquals(80, multi.riskScore());

            IpRiskVerdict asnDrop = service.lookup("194.26.135.77");
            assertTrue(asnDrop.isHardMalicious());
            assertEquals(64500, asnDrop.asn());
            assertTrue(asnDrop.matchedFeeds().contains(OpenFeedCatalog.SPAMHAUS_ASN_DROP.id()));
            assertTrue(asnDrop.riskScore() >= 95);

            // End-to-end IpIntelService.lookup(InetAddress) 100k microbenchmark (<5 us avg)
            java.net.InetAddress[] addrs = {
                    IpAddressUtil.parse("185.220.101.10"),
                    IpAddressUtil.parse("194.26.135.77"),
                    IpAddressUtil.parse("100.64.1.5"),
                    IpAddressUtil.parse("1.1.1.1"),
                    IpAddressUtil.parse("::ffff:185.220.101.10"),
                    IpAddressUtil.parse("2606:4700:4700::1111")
            };
            int sum = 0;
            for (int i = 0; i < 20_000; i++) {
                sum += service.lookup(addrs[i % addrs.length]).riskScore();
            }
            int iterations = 100_000;
            long startNs = System.nanoTime();
            for (int i = 0; i < iterations; i++) {
                sum += service.lookup(addrs[i % addrs.length]).riskScore();
            }
            long elapsedNs = System.nanoTime() - startNs;
            double avgMicros = (elapsedNs / (double) iterations) / 1000.0;
            assertTrue(sum > 0);
            assertTrue(avgMicros < 5.0,
                    String.format("Expected IpIntelService.lookup < 5.0 us avg, actual: %.3f us", avgMicros));
        }
    }

    @Test
    void oversizedHttpFeedResponsesAreRejectedCleanlyWithoutFillingDisk(@TempDir Path tempDir) throws Exception {
        // Verify download byte caps: 64 MiB for iptoasn_combined, 12 MiB for standard feeds
        assertEquals(64L * 1024L * 1024L, IpIntelService.maxDownloadBytesFor(OpenFeedCatalog.IPTOASN_COMBINED));
        assertEquals(12L * 1024L * 1024L, IpIntelService.maxDownloadBytesFor(OpenFeedCatalog.FIREHOL_L1));
        assertEquals(12L * 1024L * 1024L, IpIntelService.maxDownloadBytesFor(OpenFeedCatalog.SPAMHAUS_DROP_V4));

        AtomicBoolean serveOversized = new AtomicBoolean(false);
        byte[] chunk64k = new byte[64 * 1024];
        Arrays.fill(chunk64k, (byte) '#');
        chunk64k[chunk64k.length - 1] = '\n';

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();

        // Endpoint 1: explicit Content-Length exceeding 12 MiB cap
        server.createContext("/oversized-cl.netset", exchange -> {
            long declaredLen = IpIntelService.DEFAULT_MAX_FEED_BYTES + 65_536L;
            exchange.sendResponseHeaders(200, declaredLen);
            try (OutputStream os = exchange.getResponseBody()) {
                long remaining = declaredLen;
                while (remaining > 0) {
                    int n = (int) Math.min(chunk64k.length, remaining);
                    os.write(chunk64k, 0, n);
                    remaining -= n;
                }
            } catch (IOException ignored) {
                // Expected when client closes stream immediately upon rejecting oversized Content-Length
            }
        });

        // Endpoint 2: chunked transfer encoding (no Content-Length) streaming > 12 MiB
        server.createContext("/oversized-chunked.netset", exchange -> {
            if (!serveOversized.get()) {
                byte[] valid = "45.142.212.0/24\n".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, valid.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(valid);
                }
                return;
            }
            // Chunked streaming response (responseLength = 0) of 20 MiB (> 12 MiB cap)
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                for (int i = 0; i < 320; i++) { // 320 * 64 KiB = 20 MiB
                    os.write(chunk64k);
                }
            } catch (IOException ignored) {
                // Expected when client aborts bounded download stream upon crossing cap
            }
        });
        server.start();

        try {
            // Case A: Explicit Content-Length > 12 MiB rejected cleanly with no files left on disk
            Path dirA = tempDir.resolve("case-cl");
            OpenFeedCatalog.FeedDefinition clFeed = new OpenFeedCatalog.FeedDefinition(
                    "oversized_cl",
                    "http://127.0.0.1:" + port + "/oversized-cl.netset",
                    OpenFeedCatalog.FeedFormat.NETSET_CIDR,
                    IpCategory.MALICIOUS_DROP,
                    true, true, false, "Oversized Content-Length test feed"
            );
            try (IpIntelService svc = new IpIntelService(
                    dirA,
                    List.of(clFeed),
                    new OpenFeedCatalog.CatalogConfig("", Map.of("oversized_cl", true), false),
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(10)
            )) {
                IpIntelService.RefreshReport report = svc.refreshFeedsNow();
                IpIntelService.FeedRefreshResult res = report.resultFor("oversized_cl").orElseThrow();
                assertEquals(IpIntelService.FeedRefreshStatus.FAILED, res.status());
                assertTrue(res.detail().contains("max download cap"), "Unexpected detail: " + res.detail());
                assertFalse(Files.exists(dirA.resolve("oversized_cl.dat")));
                assertFalse(Files.exists(dirA.resolve("oversized_cl.dat.tmp")));
            }

            // Case B: Chunked streaming > 12 MiB (no Content-Length) rejected cleanly with no files left on disk
            Path dirB = tempDir.resolve("case-chunked");
            serveOversized.set(true);
            OpenFeedCatalog.FeedDefinition chunkedFeed = new OpenFeedCatalog.FeedDefinition(
                    "oversized_chunked",
                    "http://127.0.0.1:" + port + "/oversized-chunked.netset",
                    OpenFeedCatalog.FeedFormat.NETSET_CIDR,
                    IpCategory.MALICIOUS_DROP,
                    true, true, false, "Oversized chunked test feed"
            );
            try (IpIntelService svc = new IpIntelService(
                    dirB,
                    List.of(chunkedFeed),
                    new OpenFeedCatalog.CatalogConfig("", Map.of("oversized_chunked", true), false),
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(10)
            )) {
                IpIntelService.RefreshReport report = svc.refreshFeedsNow();
                IpIntelService.FeedRefreshResult res = report.resultFor("oversized_chunked").orElseThrow();
                assertEquals(IpIntelService.FeedRefreshStatus.FAILED, res.status());
                assertTrue(res.detail().contains("max download cap"), "Unexpected detail: " + res.detail());
                assertFalse(Files.exists(dirB.resolve("oversized_chunked.dat")));
                assertFalse(Files.exists(dirB.resolve("oversized_chunked.dat.tmp")));
            }

            // Case C: When a valid cache already exists, an oversized response falls back to CACHED_FALLBACK
            //         without corrupting the cached file or leaving a .dat.tmp behind!
            Path dirC = tempDir.resolve("case-fallback");
            serveOversized.set(false);
            try (IpIntelService svc = new IpIntelService(
                    dirC,
                    List.of(chunkedFeed),
                    new OpenFeedCatalog.CatalogConfig("", Map.of("oversized_chunked", true), false),
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(10)
            )) {
                IpIntelService.RefreshReport okReport = svc.refreshFeedsNow();
                assertEquals(IpIntelService.FeedRefreshStatus.OK,
                        okReport.resultFor("oversized_chunked").orElseThrow().status());
                assertTrue(svc.lookup("45.142.212.55").isHardMalicious());
                long validCacheSize = Files.size(dirC.resolve("oversized_chunked.dat"));
                assertTrue(validCacheSize < 1024L);

                serveOversized.set(true);
                IpIntelService.RefreshReport fallbackReport = svc.refreshFeedsNow();
                IpIntelService.FeedRefreshResult res = fallbackReport.resultFor("oversized_chunked").orElseThrow();
                assertEquals(IpIntelService.FeedRefreshStatus.CACHED_FALLBACK, res.status());
                assertTrue(res.detail().contains("max download cap"), "Unexpected detail: " + res.detail());
                assertFalse(Files.exists(dirC.resolve("oversized_chunked.dat.tmp")));
                assertEquals(validCacheSize, Files.size(dirC.resolve("oversized_chunked.dat")));
                assertTrue(svc.lookup("45.142.212.55").isHardMalicious());
            }
        } finally {
            server.stop(0);
        }
    }

    private static int v4(String ip) {
        return IpAddressUtil.ipv4ToInt(IpAddressUtil.parse(ip));
    }
}
