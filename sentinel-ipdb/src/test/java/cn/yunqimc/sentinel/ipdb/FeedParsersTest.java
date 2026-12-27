package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class FeedParsersTest {

    @Test
    void parsesSpamhausDropV4V6AndAsnDropNdjson() throws IOException {
        String dropV4 = """
                {"cidr":"1.10.16.0/20","sblid":"SBL256894"}
                {"cidr":"192.168.0.0/16","sblid":"SBL_BOGON_TEST"}
                {"type":"metadata","timestamp":1712345678,"size":2,"records":2}
                """;
        String dropV6 = """
                {"cidr":"2001:470:1::/48","sblid":"SBL999999"}
                {"type":"metadata","timestamp":1712345678,"size":1,"records":1}
                """;
        String asnDrop = """
                {"asn":64496,"rir":"ripencc","domain":"bad.example","cc":"ZZ","asname":"BAD-AS"}
                {"asn":44477,"rir":"ripencc","domain":"evil.example","cc":"RU","asname":"EVIL-AS"}
                {"type":"metadata","timestamp":1712345678,"size":2,"records":2}
                """;

        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        int v4Count = FeedParsers.parse(OpenFeedCatalog.SPAMHAUS_DROP_V4, utf8(dropV4), builder);
        int v6Count = FeedParsers.parse(OpenFeedCatalog.SPAMHAUS_DROP_V6, utf8(dropV6), builder);
        int asnCount = FeedParsers.parse(OpenFeedCatalog.SPAMHAUS_ASN_DROP, utf8(asnDrop), builder);

        assertEquals(1, v4Count); // 192.168.0.0/16 stripped!
        assertEquals(1, v6Count);
        assertEquals(2, asnCount);

        DualStackIpIndex index = builder.build();
        assertEquals(Set.of(IpCategory.MALICIOUS_DROP), index.lookup("1.10.17.5").categories());
        assertTrue(index.lookup("192.168.1.1").categories().isEmpty());
        assertEquals(Set.of(IpCategory.MALICIOUS_DROP), index.lookup("2001:470:1::beef").categories());
        assertTrue(index.isDroppedAsn(64496));
        assertTrue(index.isDroppedAsn(44477));
        assertFalse(index.isDroppedAsn(13335));
    }

    @Test
    void parsesFireholLevel1AndAutomaticallyStripsBogonsRfc1918AndCgnat() throws IOException {
        String fireholSample = """
                # FireHOL Level 1 sample containing fullbogons + real threats
                0.0.0.0/8
                10.0.0.0/8
                100.64.0.0/10
                127.0.0.0/8
                169.254.0.0/16
                172.16.0.0/12
                192.0.2.0/24
                192.168.0.0/16
                224.0.0.0/3
                240.0.0.0/4
                # Real malicious netblock and host
                5.188.206.0/24 # inline comment
                185.220.101.99
                """;

        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        int accepted = FeedParsers.parse(OpenFeedCatalog.FIREHOL_L1, utf8(fireholSample), builder);
        assertEquals(2, accepted);

        DualStackIpIndex index = builder.build();
        // All bogons, RFC 1918, and RFC 6598 CGNAT MUST be absent from the threat index!
        assertTrue(index.lookup("10.0.0.1").categories().isEmpty());
        assertTrue(index.lookup("100.64.1.5").categories().isEmpty());
        assertTrue(index.lookup("172.16.5.5").categories().isEmpty());
        assertTrue(index.lookup("192.168.1.10").categories().isEmpty());
        assertTrue(index.lookup("127.0.0.1").categories().isEmpty());
        assertTrue(index.lookup("224.0.0.1").categories().isEmpty());
        assertTrue(index.lookup("250.1.1.1").categories().isEmpty());

        // Real threats survive!
        assertEquals(Set.of(IpCategory.MALICIOUS_DROP), index.lookup("5.188.206.42").categories());
        assertEquals(Set.of(IpCategory.MALICIOUS_DROP), index.lookup("185.220.101.99").categories());
    }

    @Test
    void parsesIpsumTorX4bnetAndCloudflareFeeds() throws IOException {
        String ipsum = """
                # IPsum level 3
                91.199.212.52\t6
                193.142.146.35\t4
                10.1.2.3\t9
                """;
        String tor = """
                # Tor bulk exit list
                185.220.101.1
                185.220.101.2
                """;
        String vpnV4 = "45.83.220.0/22\n";
        String vpnV6 = "2a07:e00::/32\n";
        String dcV4 = "45.83.0.0/16\n";
        String dcV6 = "2a07:e00::/29\n";
        String cfV4 = "104.16.0.0/13\n";
        String cfV6 = "2606:4700::/32\n";

        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        assertEquals(2, FeedParsers.parse(OpenFeedCatalog.IPSUM_L3, utf8(ipsum), builder));
        assertEquals(2, FeedParsers.parse(OpenFeedCatalog.TOR_EXITS, utf8(tor), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.X4BNET_VPN_V4, utf8(vpnV4), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.X4BNET_VPN_V6, utf8(vpnV6), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.X4BNET_DC_V4, utf8(dcV4), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.X4BNET_DC_V6, utf8(dcV6), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.CLOUDFLARE_V4, utf8(cfV4), builder));
        assertEquals(1, FeedParsers.parse(OpenFeedCatalog.CLOUDFLARE_V6, utf8(cfV6), builder));

        DualStackIpIndex index = builder.build();
        assertEquals(Set.of(IpCategory.MALICIOUS_DROP), index.lookup("91.199.212.52").categories());
        assertEquals(Set.of(IpCategory.TOR_EXIT), index.lookup("185.220.101.1").categories());
        assertEquals(Set.of(IpCategory.VPN, IpCategory.DATACENTER), index.lookup("45.83.221.10").categories());
        assertEquals(Set.of(IpCategory.VPN, IpCategory.DATACENTER), index.lookup("2a07:e00::1").categories());
        assertEquals(Set.of(IpCategory.TRUSTED_CDN), index.lookup("104.16.132.229").categories());
        assertEquals(Set.of(IpCategory.TRUSTED_CDN), index.lookup("2606:4700::1").categories());
    }

    @Test
    void parsesAwsGcpAndFastlyJsonFeeds() throws IOException {
        String aws = """
                {
                  "prefixes": [{"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"}],
                  "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/24", "region": "us-east-1", "service": "AMAZON"}]
                }
                """;
        String gcp = """
                {
                  "prefixes": [
                    {"ipv4Prefix": "34.80.0.0/15", "service": "Google Cloud"},
                    {"ipv6Prefix": "2600:1900::/28", "service": "Google Cloud"}
                  ]
                }
                """;
        String fastly = """
                {
                  "addresses": ["23.235.32.0/20"],
                  "ipv6_addresses": ["2a04:4e40::/32"]
                }
                """;

        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        assertEquals(2, FeedParsers.parse(OpenFeedCatalog.AWS_IP_RANGES, utf8(aws), builder));
        assertEquals(2, FeedParsers.parse(OpenFeedCatalog.GCP_IP_RANGES, utf8(gcp), builder));
        assertEquals(2, FeedParsers.parse(OpenFeedCatalog.FASTLY_IP_RANGES, utf8(fastly), builder));

        DualStackIpIndex index = builder.build();
        assertEquals(Set.of(IpCategory.DATACENTER), index.lookup("3.5.141.1").categories());
        assertEquals(Set.of(IpCategory.DATACENTER), index.lookup("2600:1f00::1").categories());
        assertEquals(Set.of(IpCategory.DATACENTER), index.lookup("34.80.10.1").categories());
        assertEquals(Set.of(IpCategory.DATACENTER), index.lookup("2600:1900::1").categories());
        assertEquals(Set.of(IpCategory.TRUSTED_CDN), index.lookup("23.235.33.5").categories());
        assertEquals(Set.of(IpCategory.TRUSTED_CDN), index.lookup("2a04:4e40::1").categories());
    }

    @Test
    void parsesGzippedIpToAsnCombinedTsvFastAndAccurately() throws IOException {
        String tsv = """
                1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET
                1.0.1.0\t1.0.3.255\t0\tNone\tNot routed
                59.111.0.0\t59.111.255.255\t45062\tCN\tNETEASE-CN NetEase Inc.
                47.52.0.0\t47.55.255.255\t45102\tCN\tALIBABA-CN-NET
                114.80.0.0\t114.95.255.255\t4134\tCN\tCHINANET-BACKBONE
                2409:8000::\t2409:80ff:ffff:ffff:ffff:ffff:ffff:ffff\t9808\tCN\tCMNET-V6 China Mobile
                2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET
                """;

        byte[] gz = gzip(tsv);
        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        int count = FeedParsers.parse(OpenFeedCatalog.IPTOASN_COMBINED, new ByteArrayInputStream(gz), builder);
        assertEquals(6, count); // unrouted asn=0 skipped!

        DualStackIpIndex index = builder.build();
        assertEquals(4, index.ipv4AsnRangeCount());
        assertEquals(2, index.ipv6AsnRangeCount());

        DualStackIpIndex.MatchResult cf = index.lookup("1.0.0.1");
        assertEquals(13335, cf.asn());
        assertEquals("US", cf.countryCode());
        assertEquals("CLOUDFLARENET", cf.asnOrg());

        DualStackIpIndex.MatchResult unrouted = index.lookup("1.0.2.5");
        assertEquals(0, unrouted.asn());

        DualStackIpIndex.MatchResult uu = index.lookup("59.111.128.10");
        assertEquals(45062, uu.asn());
        assertEquals("CN", uu.countryCode());

        DualStackIpIndex.MatchResult cmccV6 = index.lookup("2409:8055:1234::1");
        assertEquals(9808, cmccV6.asn());
        assertEquals("CN", cmccV6.countryCode());
    }

    @Test
    void streamsLargeGzippedIpToAsn100kRangesWellWithinBudget() throws IOException {
        StringBuilder sb = new StringBuilder(6_000_000);
        // 80,000 IPv4 ranges + 20,000 IPv6 ranges + 10,000 unrouted asn=0 lines
        for (int i = 0; i < 80_000; i++) {
            int a = 1 + (i / 1000);
            int b = (i % 1000) / 4;
            int c = (i % 4) * 64;
            sb.append(a).append('.').append(b).append('.').append(c).append(".0\t")
              .append(a).append('.').append(b).append('.').append(c + 63).append(".255\t")
              .append(10000 + (i % 4000)).append("\tUS\tTEST-AS-").append(i % 4000).append('\n');
            if ((i & 7) == 0) {
                sb.append("0.0.0.0\t0.0.0.255\t0\tNone\tNot routed\n");
            }
        }
        for (int i = 0; i < 20_000; i++) {
            String p = Integer.toHexString(0x2001 + (i / 4096)) + ":" + Integer.toHexString(i % 4096);
            sb.append(p).append("::\t").append(p).append(":ffff:ffff:ffff:ffff:ffff:ffff\t")
              .append(20000 + (i % 2000)).append("\tDE\tTEST-V6-").append(i % 2000).append('\n');
        }
        byte[] gz = gzip(sb.toString());

        long startMs = System.currentTimeMillis();
        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        int parsed = FeedParsers.parse(OpenFeedCatalog.IPTOASN_COMBINED, new ByteArrayInputStream(gz), builder);
        DualStackIpIndex index = builder.build();
        long elapsedMs = System.currentTimeMillis() - startMs;

        assertEquals(100_000, parsed);
        assertEquals(80_000, index.ipv4AsnRangeCount());
        assertEquals(20_000, index.ipv6AsnRangeCount());
        assertTrue(elapsedMs < 2_000, "Expected 100k gzipped IPtoASN parse + build < 2000ms, took " + elapsedMs + "ms");

        assertEquals(10000, index.lookup("1.0.0.42").asn());
        assertEquals(10000 + (79_999 % 4000), index.lookup("80.249.200.1").asn());
        assertEquals(20000, index.lookup("2001:0::1234").asn());
    }

    private static ByteArrayInputStream utf8(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] gzip(String text) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(baos)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return baos.toByteArray();
    }
}
