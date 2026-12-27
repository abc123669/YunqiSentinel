package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class DualStackIpIndexTest {

    @Test
    void matchesAllOverlappingIpv4AndIpv6CidrsSimultaneously() {
        DualStackIpIndex index = DualStackIpIndex.builder()
                // Overlapping IPv4: /16 Datacenter + /24 VPN + /32 Tor exit
                .addCidr("45.33.0.0/16", IpCategory.DATACENTER, "x4bnet_dc_v4")
                .addCidr("45.33.32.0/24", IpCategory.VPN, "x4bnet_vpn_v4")
                .addCidr("45.33.32.156/32", IpCategory.TOR_EXIT, "tor_exits")
                // Reverse insertion order test: /32 first, then /24, then /16!
                .addCidr("185.220.101.42/32", IpCategory.TOR_EXIT, "tor_exits")
                .addCidr("185.220.101.0/24", IpCategory.PROXY, "proxy_feed")
                .addCidr("185.220.0.0/16", IpCategory.DATACENTER, "x4bnet_dc_v4")
                // Overlapping IPv6: /32 Datacenter + /48 VPN + /64 Proxy + /128 Tor exit
                .addCidr("2a01:4f8::/32", IpCategory.DATACENTER, "x4bnet_dc_v6")
                .addCidr("2a01:4f8:1c17::/48", IpCategory.VPN, "x4bnet_vpn_v6")
                .addCidr("2a01:4f8:1c17:4a2b::/64", IpCategory.PROXY, "proxy_v6")
                .addCidr("2a01:4f8:1c17:4a2b::dead:beef/128", IpCategory.TOR_EXIT, "tor_exits")
                .build();

        // All 3 IPv4 layers match on 45.33.32.156
        DualStackIpIndex.MatchResult m1 = index.lookup("45.33.32.156");
        assertFalse(m1.ipv6());
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.VPN, IpCategory.TOR_EXIT), m1.categories());
        assertTrue(m1.matchedFeeds().containsAll(List.of("x4bnet_dc_v4", "x4bnet_vpn_v4", "tor_exits")));

        // IPv4-mapped IPv6 hits the exact same IPv4 trie layers!
        DualStackIpIndex.MatchResult m1Mapped = index.lookup("::ffff:45.33.32.156");
        assertFalse(m1Mapped.ipv6());
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.VPN, IpCategory.TOR_EXIT), m1Mapped.categories());

        // Sibling inside /24 gets Datacenter + VPN, NOT Tor
        DualStackIpIndex.MatchResult m2 = index.lookup("45.33.32.157");
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.VPN), m2.categories());
        assertFalse(m2.categories().contains(IpCategory.TOR_EXIT));

        // Sibling inside /16 gets Datacenter only
        DualStackIpIndex.MatchResult m3 = index.lookup("45.33.99.1");
        assertEquals(Set.of(IpCategory.DATACENTER), m3.categories());

        // Reverse-order insertion hits all 3 layers
        DualStackIpIndex.MatchResult rev = index.lookup("185.220.101.42");
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.PROXY, IpCategory.TOR_EXIT), rev.categories());

        // All 4 IPv6 layers match
        DualStackIpIndex.MatchResult v6Full = index.lookup("2a01:4f8:1c17:4a2b::dead:beef");
        assertTrue(v6Full.ipv6());
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.VPN, IpCategory.PROXY, IpCategory.TOR_EXIT), v6Full.categories());
        assertTrue(v6Full.matchedFeeds().containsAll(List.of("x4bnet_dc_v6", "x4bnet_vpn_v6", "proxy_v6", "tor_exits")));

        // IPv6 sibling inside /64 gets Datacenter + VPN + Proxy, NOT Tor
        DualStackIpIndex.MatchResult v6Sub = index.lookup("2a01:4f8:1c17:4a2b::1");
        assertEquals(Set.of(IpCategory.DATACENTER, IpCategory.VPN, IpCategory.PROXY), v6Sub.categories());

        // Unmatched IPv4 & IPv6
        assertTrue(index.lookup("8.8.8.8").categories().isEmpty());
        assertTrue(index.lookup("2001:4860:4860::8888").categories().isEmpty());
    }

    @Test
    void handlesOverlappingAndDisjointAsnIntervalsAndDroppedAsns() {
        IpAddressUtil.Ipv4Cidr wide = IpAddressUtil.parseIpv4Cidr("47.52.0.0/14");
        IpAddressUtil.Ipv4Cidr narrow = IpAddressUtil.parseIpv4Cidr("47.52.10.0/24");
        IpAddressUtil.Ipv6Cidr wideV6 = IpAddressUtil.parseIpv6Cidr("2400:3200::/32");
        IpAddressUtil.Ipv6Cidr narrowV6 = IpAddressUtil.parseIpv6Cidr("2400:3200:baba::/48");

        DualStackIpIndex index = DualStackIpIndex.builder()
                .addAsnRangeV4(wide.startInt(), wide.endInt(), 45102, "CN", "Alibaba Wide")
                .addAsnRangeV4(narrow.startInt(), narrow.endInt(), 37963, "HK", "Alibaba Specific")
                .addAsnRangeV6(wideV6.networkHi(), wideV6.networkLo(), wideV6.endHi(), wideV6.endLo(), 37963, "CN", "Alibaba v6 Wide")
                .addAsnRangeV6(narrowV6.networkHi(), narrowV6.networkLo(), narrowV6.endHi(), narrowV6.endLo(), 134963, "SG", "Alibaba v6 Specific")
                .addDroppedAsn(99999)
                .addAsnRangeV4(
                        IpAddressUtil.ipv4ToInt(IpAddressUtil.parse("91.100.0.0")),
                        IpAddressUtil.ipv4ToInt(IpAddressUtil.parse("91.100.255.255")),
                        99999, "ZZ", "Bulletproof BadNet"
                )
                .build();

        // Narrower sub-allocation wins inside 47.52.10.0/24
        DualStackIpIndex.MatchResult inner = index.lookup("47.52.10.55");
        assertEquals(37963, inner.asn());
        assertEquals("HK", inner.countryCode());
        assertEquals("Alibaba Specific", inner.asnOrg());

        // Outer range still resolves after the inner sub-allocation ends!
        DualStackIpIndex.MatchResult outerAfter = index.lookup("47.54.1.1");
        assertEquals(45102, outerAfter.asn());
        assertEquals("CN", outerAfter.countryCode());

        // IPv6 nested ASN lookup
        DualStackIpIndex.MatchResult innerV6 = index.lookup("2400:3200:baba::1");
        assertEquals(134963, innerV6.asn());
        assertEquals("SG", innerV6.countryCode());

        DualStackIpIndex.MatchResult outerV6 = index.lookup("2400:3200:cccc::1");
        assertEquals(37963, outerV6.asn());
        assertEquals("CN", outerV6.countryCode());

        // Dropped ASN detection
        DualStackIpIndex.MatchResult dropped = index.lookup("91.100.42.1");
        assertEquals(99999, dropped.asn());
        assertTrue(dropped.droppedAsn());
        assertTrue(index.isDroppedAsn(99999));
        assertFalse(index.isDroppedAsn(45102));
    }

    @Test
    void lookupMicrobenchmarkExceedsFiveMicrosecondTargetFor100kLookups() {
        // Build realistic index with 20,000 IPv4 CIDRs, 5,000 IPv6 CIDRs, and 50,000 ASN ranges
        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        Random rng = new Random(20261227L);

        for (int i = 0; i < 20_000; i++) {
            int ip = ((11 + (i % 200)) << 24) | (rng.nextInt(256) << 16) | (rng.nextInt(256) << 8) | rng.nextInt(256);
            int prefix = 16 + rng.nextInt(17); // /16 .. /32
            IpCategory cat = (i % 3 == 0) ? IpCategory.DATACENTER : (i % 3 == 1 ? IpCategory.VPN : IpCategory.MALICIOUS_DROP);
            builder.addIpv4Cidr(ip, prefix, cat, "bench_v4_" + (i % 4));
        }
        for (int i = 0; i < 5_000; i++) {
            long hi = 0x2600_0000_0000_0000L | ((long) (i & 0xFFFF) << 32) | (rng.nextLong() & 0xFFFFFFFFL);
            long lo = rng.nextLong();
            int prefix = 32 + rng.nextInt(97); // /32 .. /128
            builder.addIpv6Cidr(hi, lo, prefix, IpCategory.DATACENTER, "bench_v6");
        }
        for (int i = 0; i < 50_000; i++) {
            int start = (1 + (i / 256)) << 24 | ((i % 256) << 16);
            int end = start | 0x0000FFFF;
            builder.addAsnRangeV4(start, end, 10000 + (i % 5000), "US", "AS-BENCH-" + (i % 5000));
        }

        DualStackIpIndex index = builder.build();

        // Prepare 1,000 pre-generated query IPs (mix of IPv4 and IPv6)
        int[] v4Queries = new int[500];
        long[] v6HiQueries = new long[500];
        long[] v6LoQueries = new long[500];
        for (int i = 0; i < 500; i++) {
            v4Queries[i] = ((11 + (i % 200)) << 24) | (rng.nextInt(256) << 16) | (rng.nextInt(256) << 8) | rng.nextInt(256);
            v6HiQueries[i] = 0x2600_0000_0000_0000L | ((long) (i * 7) << 32) | (rng.nextLong() & 0xFFFFFFFFL);
            v6LoQueries[i] = rng.nextLong();
        }

        // Warmup JIT
        int blackhole = 0;
        for (int i = 0; i < 20_000; i++) {
            blackhole += index.lookupIpv4(v4Queries[i % 500]).categories().size();
            blackhole += index.lookupIpv6(v6HiQueries[i % 500], v6LoQueries[i % 500]).categories().size();
        }

        // Measure 100,000 lookups (50k IPv4 + 50k IPv6)
        int iterations = 100_000;
        long startNs = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            if ((i & 1) == 0) {
                blackhole += index.lookupIpv4(v4Queries[i % 500]).asn();
            } else {
                blackhole += index.lookupIpv6(v6HiQueries[i % 500], v6LoQueries[i % 500]).categories().size();
            }
        }
        long elapsedNs = System.nanoTime() - startNs;
        double avgMicros = (elapsedNs / (double) iterations) / 1000.0;

        assertTrue(blackhole >= 0); // Prevent DCE
        assertTrue(avgMicros < 5.0,
                String.format("Expected < 5.0 us average lookup, actual: %.3f us (total %d ms for %d lookups)",
                        avgMicros, elapsedNs / 1_000_000L, iterations));
    }

    @Test
    void randomizedPropertyOracleMatchesBruteForceExactlyForIpv4AndIpv6() {
        record V4Rule(long start, long end, IpCategory cat, String feed) {}
        record V6Rule(long startHi, long startLo, long endHi, long endLo, IpCategory cat, String feed) {}

        Random rng = new Random(42L);
        IpCategory[] cats = {
                IpCategory.DATACENTER, IpCategory.VPN, IpCategory.PROXY,
                IpCategory.TOR_EXIT, IpCategory.MALICIOUS_DROP, IpCategory.GAME_ACCELERATOR
        };

        DualStackIpIndex.Builder builder = DualStackIpIndex.builder();
        java.util.List<V4Rule> v4Rules = new java.util.ArrayList<>();
        java.util.List<V6Rule> v6Rules = new java.util.ArrayList<>();

        // Include boundary prefix lengths /0, /1, /31, /32 for IPv4 + 300 random prefixes
        int[] v4SpecialLens = {0, 1, 1, 8, 16, 24, 31, 32};
        for (int i = 0; i < 308; i++) {
            int ip = rng.nextInt();
            int len = i < v4SpecialLens.length ? v4SpecialLens[i] : rng.nextInt(33);
            IpCategory cat = cats[i % cats.length];
            String feed = "f" + (i % 72); // Exercises BOTH 64-bit bitmask AND >64 overflow feed path!
            IpAddressUtil.Ipv4Cidr cidr = new IpAddressUtil.Ipv4Cidr(ip, len);
            builder.addIpv4Cidr(cidr.network(), cidr.prefixLength(), cat, feed);
            v4Rules.add(new V4Rule(cidr.startUnsigned(), cidr.endUnsigned(), cat, feed));
        }

        // Include boundary prefix lengths /0, /1, /63, /64, /65, /127, /128 for IPv6 + 300 random prefixes
        int[] v6SpecialLens = {0, 1, 1, 32, 63, 64, 65, 96, 127, 128};
        for (int i = 0; i < 310; i++) {
            long hi = rng.nextLong();
            long lo = rng.nextLong();
            // Avoid ::ffff:0:0/96 IPv4-mapped space in pure IPv6 oracle
            if (hi == 0L && (lo >>> 32) == 0x0000FFFFL) {
                hi = 0x2001_0000_0000_0000L;
            }
            int len = i < v6SpecialLens.length ? v6SpecialLens[i] : rng.nextInt(129);
            IpCategory cat = cats[i % cats.length];
            String feed = "v6f" + (i % 72);
            IpAddressUtil.Ipv6Cidr cidr = new IpAddressUtil.Ipv6Cidr(hi, lo, len);
            builder.addIpv6Cidr(cidr.networkHi(), cidr.networkLo(), cidr.prefixLength(), cat, feed);
            v6Rules.add(new V6Rule(cidr.networkHi(), cidr.networkLo(), cidr.endHi(), cidr.endLo(), cat, feed));
        }

        DualStackIpIndex index = builder.build();

        // Verify 1,000 IPv4 queries against brute-force oracle
        for (int q = 0; q < 1000; q++) {
            int ip = (q < 308) ? (int) v4Rules.get(q).start() : rng.nextInt();
            long u = Integer.toUnsignedLong(ip);
            java.util.EnumSet<IpCategory> expectedCats = java.util.EnumSet.noneOf(IpCategory.class);
            java.util.Set<String> expectedFeeds = new java.util.HashSet<>();
            for (V4Rule r : v4Rules) {
                if (u >= r.start() && u <= r.end()) {
                    expectedCats.add(r.cat());
                    expectedFeeds.add(r.feed());
                }
            }
            DualStackIpIndex.MatchResult actual = index.lookupIpv4(ip);
            assertEquals(expectedCats, actual.categories(), "IPv4 category mismatch for " + IpAddressUtil.formatIpv4(ip));
            assertEquals(expectedFeeds, new java.util.HashSet<>(actual.matchedFeeds()), "IPv4 feeds mismatch for " + IpAddressUtil.formatIpv4(ip));
        }

        // Verify 1,000 IPv6 queries against brute-force oracle
        for (int q = 0; q < 1000; q++) {
            long hi = (q < 310) ? v6Rules.get(q).startHi() : rng.nextLong();
            long lo = (q < 310) ? v6Rules.get(q).startLo() : rng.nextLong();
            if (IpAddressUtil.isIpv4Mapped(hi, lo)) {
                hi = 0x2606_4700_0000_0000L;
            }
            java.util.EnumSet<IpCategory> expectedCats = java.util.EnumSet.noneOf(IpCategory.class);
            java.util.Set<String> expectedFeeds = new java.util.HashSet<>();
            for (V6Rule r : v6Rules) {
                if (IpAddressUtil.compareIpv6(hi, lo, r.startHi(), r.startLo()) >= 0
                        && IpAddressUtil.compareIpv6(hi, lo, r.endHi(), r.endLo()) <= 0) {
                    expectedCats.add(r.cat());
                    expectedFeeds.add(r.feed());
                }
            }
            DualStackIpIndex.MatchResult actual = index.lookupIpv6(hi, lo);
            assertEquals(expectedCats, actual.categories(), "IPv6 category mismatch");
            assertEquals(expectedFeeds, new java.util.HashSet<>(actual.matchedFeeds()), "IPv6 feeds mismatch");
        }
    }
}
