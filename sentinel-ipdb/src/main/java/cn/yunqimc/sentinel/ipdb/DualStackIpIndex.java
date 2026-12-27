package cn.yunqimc.sentinel.ipdb;

import cn.yunqimc.sentinel.api.model.IpCategory;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable, lock-free dual-stack IPv4/IPv6 network intelligence snapshot.
 *
 * <p>Combines:
 * <ul>
 *   <li>Flat-array compressed binary radix tries (IPv4 32-bit &amp; IPv6 128-bit) returning
 *       <b>all overlapping matching prefixes</b> (e.g., /16 Datacenter + /24 VPN + /32 Tor exit)
 *       in sub-microsecond time with zero allocation on the trie walk.</li>
 *   <li>Primitive sorted ASN interval tables with running {@code maxEnd} arrays supporting 726k+
 *       IPtoASN ranges in &lt;25 MB RAM and ~150 ns binary search.</li>
 *   <li>Sorted primitive table of Spamhaus ASN-DROP malicious ASNs.</li>
 * </ul>
 */
public final class DualStackIpIndex {

    private static final IpCategory[] ALL_CATEGORIES = IpCategory.values();
    private static final DualStackIpIndex EMPTY = new Builder().build();

    /**
     * Raw match result returned by {@link DualStackIpIndex#lookup(InetAddress)}.
     */
    public record MatchResult(
            boolean ipv6,
            int asn,
            String asnOrg,
            String countryCode,
            Set<IpCategory> categories,
            List<String> matchedFeeds,
            boolean droppedAsn
    ) {}

    /**
     * Deduplicated ASN metadata record.
     */
    public record AsnMeta(int asn, String countryCode, String orgName) {}

    private final Ipv4RadixTrie v4Trie;
    private final Ipv6RadixTrie v6Trie;
    private final AsnTableV4 v4AsnTable;
    private final AsnTableV6 v6AsnTable;
    private final String[] feedNames;
    private final int[] droppedAsns;
    private final int v4CidrCount;
    private final int v6CidrCount;

    private DualStackIpIndex(
            Ipv4RadixTrie v4Trie,
            Ipv6RadixTrie v6Trie,
            AsnTableV4 v4AsnTable,
            AsnTableV6 v6AsnTable,
            String[] feedNames,
            int[] droppedAsns,
            int v4CidrCount,
            int v6CidrCount
    ) {
        this.v4Trie = v4Trie;
        this.v6Trie = v6Trie;
        this.v4AsnTable = v4AsnTable;
        this.v6AsnTable = v6AsnTable;
        this.feedNames = feedNames;
        this.droppedAsns = droppedAsns;
        this.v4CidrCount = v4CidrCount;
        this.v6CidrCount = v6CidrCount;
    }

    public static DualStackIpIndex empty() {
        return EMPTY;
    }

    public static Builder builder() {
        return new Builder();
    }

    public int ipv4CidrCount() {
        return v4CidrCount;
    }

    public int ipv6CidrCount() {
        return v6CidrCount;
    }

    public int ipv4AsnRangeCount() {
        return v4AsnTable.size();
    }

    public int ipv6AsnRangeCount() {
        return v6AsnTable.size();
    }

    public int droppedAsnCount() {
        return droppedAsns.length;
    }

    public boolean isDroppedAsn(int asn) {
        return asn > 0 && droppedAsns.length > 0 && Arrays.binarySearch(droppedAsns, asn) >= 0;
    }

    /**
     * Looks up an IP literal string (canonicalizing IPv4-mapped IPv6 to IPv4).
     */
    public MatchResult lookup(String ip) {
        return lookup(IpAddressUtil.parse(ip));
    }

    /**
     * Looks up an {@link InetAddress} (canonicalizing IPv4-mapped IPv6 to IPv4) against both
     * the overlapping CIDR radix trie and the ASN interval table.
     */
    public MatchResult lookup(InetAddress address) {
        InetAddress canonical = IpAddressUtil.canonicalize(address);
        if (canonical instanceof Inet4Address) {
            return lookupIpv4(IpAddressUtil.ipv4ToInt(canonical));
        }
        long[] hiLo = new long[2];
        IpAddressUtil.ipv6ToLongs(canonical, hiLo);
        return lookupIpv6(hiLo[0], hiLo[1]);
    }

    /**
     * Ultra-fast direct IPv4 lookup accepting a 32-bit unsigned IPv4 bit pattern.
     */
    public MatchResult lookupIpv4(int ipv4) {
        MatchAcc acc = new MatchAcc();
        v4Trie.matchAll(ipv4, acc);
        AsnMeta asnMeta = v4AsnTable.lookup(ipv4);
        return buildMatchResult(false, acc, asnMeta);
    }

    /**
     * Ultra-fast direct IPv6 lookup accepting two unsigned 64-bit halves {@code (hi, lo)}.
     */
    public MatchResult lookupIpv6(long hi, long lo) {
        if (IpAddressUtil.isIpv4Mapped(hi, lo)) {
            return lookupIpv4((int) lo);
        }
        MatchAcc acc = new MatchAcc();
        v6Trie.matchAll(hi, lo, acc);
        AsnMeta asnMeta = v6AsnTable.lookup(hi, lo);
        return buildMatchResult(true, acc, asnMeta);
    }

    private MatchResult buildMatchResult(boolean ipv6, MatchAcc acc, AsnMeta asnMeta) {
        int asn = asnMeta != null ? asnMeta.asn() : 0;
        String org = asnMeta != null ? asnMeta.orgName() : "";
        String cc = asnMeta != null ? asnMeta.countryCode() : "";
        boolean dropped = isDroppedAsn(asn);

        Set<IpCategory> cats;
        if (acc.catMask == 0) {
            cats = Set.of();
        } else {
            EnumSet<IpCategory> set = EnumSet.noneOf(IpCategory.class);
            int mask = acc.catMask;
            while (mask != 0) {
                int bit = Integer.numberOfTrailingZeros(mask);
                set.add(ALL_CATEGORIES[bit]);
                mask &= mask - 1;
            }
            cats = Collections.unmodifiableSet(set);
        }

        List<String> feeds;
        if (acc.feedMask == 0L && acc.overflowFeedIndices == null) {
            feeds = List.of();
        } else {
            List<String> list = new ArrayList<>(Long.bitCount(acc.feedMask) + 2);
            long fmask = acc.feedMask;
            while (fmask != 0L) {
                int bit = Long.numberOfTrailingZeros(fmask);
                list.add(feedNames[bit]);
                fmask &= fmask - 1L;
            }
            if (acc.overflowFeedIndices != null) {
                for (int idx : acc.overflowFeedIndices) {
                    String name = feedNames[idx];
                    if (!list.contains(name)) {
                        list.add(name);
                    }
                }
            }
            feeds = Collections.unmodifiableList(list);
        }

        return new MatchResult(ipv6, asn, org, cc, cats, feeds, dropped);
    }

    // ---- Builder ----

    public static final class Builder {
        private final Ipv4RadixTrieBuilder v4Trie = new Ipv4RadixTrieBuilder();
        private final Ipv6RadixTrieBuilder v6Trie = new Ipv6RadixTrieBuilder();
        private final AsnTableV4Builder v4Asn = new AsnTableV4Builder();
        private final AsnTableV6Builder v6Asn = new AsnTableV6Builder();
        private final Map<String, Integer> feedIdMap = new LinkedHashMap<>();
        private final List<String> feedIdList = new ArrayList<>();
        private final Map<Long, Integer> asnMetaMap = new HashMap<>();
        private final List<AsnMeta> asnMetaList = new ArrayList<>();
        private final Map<String, String> ccIntern = new HashMap<>();
        private final IntGrowableList droppedAsnList = new IntGrowableList(64);
        private int v4CidrCount = 0;
        private int v6CidrCount = 0;

        public Builder() {}

        private int registerFeed(String feedId) {
            if (feedId == null || feedId.isEmpty()) {
                return -1;
            }
            Integer existing = feedIdMap.get(feedId);
            if (existing != null) {
                return existing;
            }
            int idx = feedIdList.size();
            feedIdList.add(feedId);
            feedIdMap.put(feedId, idx);
            return idx;
        }

        private int registerAsnMeta(int asn, String countryCode, String orgName) {
            String cc = countryCode == null ? "" : ccIntern.computeIfAbsent(countryCode, k -> k);
            String org = orgName == null ? "" : orgName;
            // Key by (asn, ccHash) fast path; verify exact match or store per asn
            long key = (((long) asn) << 32) ^ (cc.hashCode() & 0xFFFFFFFFL);
            Integer existing = asnMetaMap.get(key);
            if (existing != null) {
                AsnMeta cur = asnMetaList.get(existing);
                if (cur.asn() == asn && cur.countryCode().equals(cc)) {
                    // Upgrade empty org name if a richer description arrives
                    if (cur.orgName().isEmpty() && !org.isEmpty()) {
                        asnMetaList.set(existing, new AsnMeta(asn, cc, org));
                    }
                    return existing;
                }
            }
            int idx = asnMetaList.size();
            asnMetaList.add(new AsnMeta(asn, cc, org));
            asnMetaMap.putIfAbsent(key, idx);
            return idx;
        }

        public Builder addCidr(String cidr, IpCategory category, String feedId) {
            Objects.requireNonNull(cidr, "cidr");
            Objects.requireNonNull(category, "category");
            String trimmed = cidr.trim();
            if (trimmed.indexOf(':') >= 0) {
                IpAddressUtil.Ipv6Cidr parsed = IpAddressUtil.parseIpv6Cidr(trimmed);
                // Canonicalize IPv4-mapped IPv6 CIDRs strictly inside ::ffff:0:0/96
                if (parsed.prefixLength() >= 96 && IpAddressUtil.isIpv4Mapped(parsed.networkHi(), parsed.networkLo())) {
                    if (parsed.prefixLength() > 96) {
                        return addIpv4Cidr((int) parsed.networkLo(), parsed.prefixLength() - 96, category, feedId);
                    }
                    return this;
                }
                return addIpv6Cidr(parsed.networkHi(), parsed.networkLo(), parsed.prefixLength(), category, feedId);
            } else {
                IpAddressUtil.Ipv4Cidr parsed = IpAddressUtil.parseIpv4Cidr(trimmed);
                return addIpv4Cidr(parsed.network(), parsed.prefixLength(), category, feedId);
            }
        }

        public Builder addIpv4Cidr(int network, int prefixLength, IpCategory category, String feedId) {
            Objects.requireNonNull(category, "category");
            int feedIdx = registerFeed(feedId);
            v4Trie.insert(network, prefixLength, 1 << category.ordinal(), feedIdx);
            v4CidrCount++;
            return this;
        }

        public Builder addIpv6Cidr(long networkHi, long networkLo, int prefixLength, IpCategory category, String feedId) {
            Objects.requireNonNull(category, "category");
            int feedIdx = registerFeed(feedId);
            v6Trie.insert(networkHi, networkLo, prefixLength, 1 << category.ordinal(), feedIdx);
            v6CidrCount++;
            return this;
        }

        public Builder addAsnRangeV4(int startInt, int endInt, int asn, String countryCode, String orgName) {
            if (asn <= 0 || Integer.compareUnsigned(startInt, endInt) > 0) {
                return this;
            }
            int metaIdx = registerAsnMeta(asn, countryCode, orgName);
            v4Asn.add(startInt, endInt, metaIdx);
            return this;
        }

        public Builder addAsnRangeV6(
                long startHi, long startLo, long endHi, long endLo,
                int asn, String countryCode, String orgName
        ) {
            if (asn <= 0 || IpAddressUtil.compareIpv6(startHi, startLo, endHi, endLo) > 0) {
                return this;
            }
            int metaIdx = registerAsnMeta(asn, countryCode, orgName);
            v6Asn.add(startHi, startLo, endHi, endLo, metaIdx);
            return this;
        }

        public Builder addDroppedAsn(int asn) {
            if (asn > 0) {
                droppedAsnList.add(asn);
            }
            return this;
        }

        public DualStackIpIndex build() {
            AsnMeta[] metaPool = asnMetaList.toArray(new AsnMeta[0]);
            String[] feeds = feedIdList.toArray(new String[0]);
            int[] dropped = droppedAsnList.toSortedUniqueArray();

            return new DualStackIpIndex(
                    v4Trie.build(),
                    v6Trie.build(),
                    v4Asn.build(metaPool),
                    v6Asn.build(metaPool),
                    feeds,
                    dropped,
                    v4CidrCount,
                    v6CidrCount
            );
        }
    }

    // ---- Internal Match Accumulator ----

    private static final class MatchAcc {
        int catMask;
        long feedMask;
        List<Integer> overflowFeedIndices;

        void addOverflow(int[] indices) {
            if (indices == null) {
                return;
            }
            if (overflowFeedIndices == null) {
                overflowFeedIndices = new ArrayList<>(indices.length);
            }
            for (int idx : indices) {
                overflowFeedIndices.add(idx);
            }
        }
    }

    // ---- Compact Flat-Array Compressed Binary Radix Trie (IPv4) ----

    private static final class Ipv4RadixTrie {
        private final int[] prefix;
        private final byte[] prefixLen;
        private final int[] left;
        private final int[] right;
        private final int[] catMask;
        private final long[] feedMask;
        private final Map<Integer, int[]> overflowFeeds;

        Ipv4RadixTrie(
                int[] prefix, byte[] prefixLen, int[] left, int[] right,
                int[] catMask, long[] feedMask, Map<Integer, int[]> overflowFeeds
        ) {
            this.prefix = prefix;
            this.prefixLen = prefixLen;
            this.left = left;
            this.right = right;
            this.catMask = catMask;
            this.feedMask = feedMask;
            this.overflowFeeds = overflowFeeds;
        }

        void matchAll(int ip, MatchAcc acc) {
            int idx = 0;
            while (idx != -1) {
                int len = prefixLen[idx];
                if (len != 0 && ((ip ^ prefix[idx]) >>> (32 - len)) != 0) {
                    break;
                }
                acc.catMask |= catMask[idx];
                acc.feedMask |= feedMask[idx];
                if (overflowFeeds != null) {
                    acc.addOverflow(overflowFeeds.get(idx));
                }
                if (len == 32) {
                    break;
                }
                int dir = (ip >>> (31 - len)) & 1;
                idx = (dir == 0) ? left[idx] : right[idx];
            }
        }
    }

    private static final class Ipv4RadixTrieBuilder {
        private int[] prefix = new int[256];
        private byte[] prefixLen = new byte[256];
        private int[] left = new int[256];
        private int[] right = new int[256];
        private int[] catMask = new int[256];
        private long[] feedMask = new long[256];
        private Map<Integer, int[]> overflowFeeds;
        private int size = 1; // node 0 = root (0.0.0.0/0)

        Ipv4RadixTrieBuilder() {
            left[0] = -1;
            right[0] = -1;
        }

        private int newNode(int net, int len) {
            if (size >= prefix.length) {
                int nextCap = prefix.length + (prefix.length >>> 1) + 64;
                prefix = Arrays.copyOf(prefix, nextCap);
                prefixLen = Arrays.copyOf(prefixLen, nextCap);
                left = Arrays.copyOf(left, nextCap);
                right = Arrays.copyOf(right, nextCap);
                catMask = Arrays.copyOf(catMask, nextCap);
                feedMask = Arrays.copyOf(feedMask, nextCap);
            }
            int idx = size++;
            prefix[idx] = net;
            prefixLen[idx] = (byte) len;
            left[idx] = -1;
            right[idx] = -1;
            catMask[idx] = 0;
            feedMask[idx] = 0L;
            return idx;
        }

        private void attach(int parent, int dir, int child) {
            if (dir == 0) {
                left[parent] = child;
            } else {
                right[parent] = child;
            }
        }

        private void mergeMeta(int node, int catBit, int feedIdx) {
            catMask[node] |= catBit;
            if (feedIdx >= 0) {
                if (feedIdx < 64) {
                    feedMask[node] |= (1L << feedIdx);
                } else {
                    if (overflowFeeds == null) {
                        overflowFeeds = new HashMap<>();
                    }
                    int[] existing = overflowFeeds.get(node);
                    if (existing == null) {
                        overflowFeeds.put(node, new int[]{feedIdx});
                    } else {
                        for (int v : existing) {
                            if (v == feedIdx) {
                                return;
                            }
                        }
                        int[] grown = Arrays.copyOf(existing, existing.length + 1);
                        grown[existing.length] = feedIdx;
                        overflowFeeds.put(node, grown);
                    }
                }
            }
        }

        void insert(int rawNet, int len, int catBit, int feedIdx) {
            int net = IpAddressUtil.maskIpv4(rawNet, len);
            if (len == 0) {
                mergeMeta(0, catBit, feedIdx);
                return;
            }
            int parent = 0;
            while (true) {
                int parentLen = prefixLen[parent];
                int dir = (net >>> (31 - parentLen)) & 1;
                int child = (dir == 0) ? left[parent] : right[parent];
                if (child == -1) {
                    int n = newNode(net, len);
                    mergeMeta(n, catBit, feedIdx);
                    attach(parent, dir, n);
                    return;
                }
                int childPrefix = prefix[child];
                int childLen = prefixLen[child];
                int common = commonPrefixLenV4(net, len, childPrefix, childLen);
                if (common == childLen && common == len) {
                    mergeMeta(child, catBit, feedIdx);
                    return;
                }
                if (common == childLen) {
                    parent = child;
                    continue;
                }
                if (common == len) {
                    int n = newNode(net, len);
                    mergeMeta(n, catBit, feedIdx);
                    int childDir = (childPrefix >>> (31 - len)) & 1;
                    attach(n, childDir, child);
                    attach(parent, dir, n);
                    return;
                }
                // Diverge at bit `common`
                int splitNet = IpAddressUtil.maskIpv4(net, common);
                int s = newNode(splitNet, common);
                int n = newNode(net, len);
                mergeMeta(n, catBit, feedIdx);
                int newDir = (net >>> (31 - common)) & 1;
                int childDir = (childPrefix >>> (31 - common)) & 1;
                attach(s, newDir, n);
                attach(s, childDir, child);
                attach(parent, dir, s);
                return;
            }
        }

        private static int commonPrefixLenV4(int p1, int len1, int p2, int len2) {
            int maxLen = Math.min(len1, len2);
            int xor = p1 ^ p2;
            return Math.min(maxLen, Integer.numberOfLeadingZeros(xor));
        }

        Ipv4RadixTrie build() {
            return new Ipv4RadixTrie(
                    Arrays.copyOf(prefix, size),
                    Arrays.copyOf(prefixLen, size),
                    Arrays.copyOf(left, size),
                    Arrays.copyOf(right, size),
                    Arrays.copyOf(catMask, size),
                    Arrays.copyOf(feedMask, size),
                    overflowFeeds == null ? null : Map.copyOf(overflowFeeds)
            );
        }
    }

    // ---- Compact Flat-Array Compressed Binary Radix Trie (IPv6) ----

    private static final class Ipv6RadixTrie {
        private final long[] prefixHi;
        private final long[] prefixLo;
        private final short[] prefixLen;
        private final int[] left;
        private final int[] right;
        private final int[] catMask;
        private final long[] feedMask;
        private final Map<Integer, int[]> overflowFeeds;

        Ipv6RadixTrie(
                long[] prefixHi, long[] prefixLo, short[] prefixLen,
                int[] left, int[] right, int[] catMask, long[] feedMask,
                Map<Integer, int[]> overflowFeeds
        ) {
            this.prefixHi = prefixHi;
            this.prefixLo = prefixLo;
            this.prefixLen = prefixLen;
            this.left = left;
            this.right = right;
            this.catMask = catMask;
            this.feedMask = feedMask;
            this.overflowFeeds = overflowFeeds;
        }

        void matchAll(long hi, long lo, MatchAcc acc) {
            int idx = 0;
            while (idx != -1) {
                int len = prefixLen[idx];
                if (!matchesPrefixV6(hi, lo, prefixHi[idx], prefixLo[idx], len)) {
                    break;
                }
                acc.catMask |= catMask[idx];
                acc.feedMask |= feedMask[idx];
                if (overflowFeeds != null) {
                    acc.addOverflow(overflowFeeds.get(idx));
                }
                if (len == 128) {
                    break;
                }
                int dir = bitAtV6(hi, lo, len);
                idx = (dir == 0) ? left[idx] : right[idx];
            }
        }

        private static boolean matchesPrefixV6(long hi, long lo, long pHi, long pLo, int len) {
            if (len == 0) {
                return true;
            }
            if (len <= 64) {
                return ((hi ^ pHi) >>> (64 - len)) == 0L;
            }
            return hi == pHi && ((lo ^ pLo) >>> (128 - len)) == 0L;
        }
    }

    private static final class Ipv6RadixTrieBuilder {
        private long[] prefixHi = new long[128];
        private long[] prefixLo = new long[128];
        private short[] prefixLen = new short[128];
        private int[] left = new int[128];
        private int[] right = new int[128];
        private int[] catMask = new int[128];
        private long[] feedMask = new long[128];
        private Map<Integer, int[]> overflowFeeds;
        private int size = 1; // node 0 = root (::/0)

        Ipv6RadixTrieBuilder() {
            left[0] = -1;
            right[0] = -1;
        }

        private int newNode(long hi, long lo, int len) {
            if (size >= prefixHi.length) {
                int nextCap = prefixHi.length + (prefixHi.length >>> 1) + 64;
                prefixHi = Arrays.copyOf(prefixHi, nextCap);
                prefixLo = Arrays.copyOf(prefixLo, nextCap);
                prefixLen = Arrays.copyOf(prefixLen, nextCap);
                left = Arrays.copyOf(left, nextCap);
                right = Arrays.copyOf(right, nextCap);
                catMask = Arrays.copyOf(catMask, nextCap);
                feedMask = Arrays.copyOf(feedMask, nextCap);
            }
            int idx = size++;
            prefixHi[idx] = hi;
            prefixLo[idx] = lo;
            prefixLen[idx] = (short) len;
            left[idx] = -1;
            right[idx] = -1;
            catMask[idx] = 0;
            feedMask[idx] = 0L;
            return idx;
        }

        private void attach(int parent, int dir, int child) {
            if (dir == 0) {
                left[parent] = child;
            } else {
                right[parent] = child;
            }
        }

        private void mergeMeta(int node, int catBit, int feedIdx) {
            catMask[node] |= catBit;
            if (feedIdx >= 0) {
                if (feedIdx < 64) {
                    feedMask[node] |= (1L << feedIdx);
                } else {
                    if (overflowFeeds == null) {
                        overflowFeeds = new HashMap<>();
                    }
                    int[] existing = overflowFeeds.get(node);
                    if (existing == null) {
                        overflowFeeds.put(node, new int[]{feedIdx});
                    } else {
                        for (int v : existing) {
                            if (v == feedIdx) {
                                return;
                            }
                        }
                        int[] grown = Arrays.copyOf(existing, existing.length + 1);
                        grown[existing.length] = feedIdx;
                        overflowFeeds.put(node, grown);
                    }
                }
            }
        }

        void insert(long rawHi, long rawLo, int len, int catBit, int feedIdx) {
            if (len < 0 || len > 128) {
                throw new IllegalArgumentException("Invalid IPv6 prefix length: " + len);
            }
            long netHi = maskHi(rawHi, len);
            long netLo = maskLo(rawLo, len);
            if (len == 0) {
                mergeMeta(0, catBit, feedIdx);
                return;
            }
            int parent = 0;
            while (true) {
                int parentLen = prefixLen[parent];
                int dir = bitAtV6(netHi, netLo, parentLen);
                int child = (dir == 0) ? left[parent] : right[parent];
                if (child == -1) {
                    int n = newNode(netHi, netLo, len);
                    mergeMeta(n, catBit, feedIdx);
                    attach(parent, dir, n);
                    return;
                }
                long childHi = prefixHi[child];
                long childLo = prefixLo[child];
                int childLen = prefixLen[child];
                int common = commonPrefixLenV6(netHi, netLo, len, childHi, childLo, childLen);
                if (common == childLen && common == len) {
                    mergeMeta(child, catBit, feedIdx);
                    return;
                }
                if (common == childLen) {
                    parent = child;
                    continue;
                }
                if (common == len) {
                    int n = newNode(netHi, netLo, len);
                    mergeMeta(n, catBit, feedIdx);
                    int childDir = bitAtV6(childHi, childLo, len);
                    attach(n, childDir, child);
                    attach(parent, dir, n);
                    return;
                }
                long splitHi = maskHi(netHi, common);
                long splitLo = maskLo(netLo, common);
                int s = newNode(splitHi, splitLo, common);
                int n = newNode(netHi, netLo, len);
                mergeMeta(n, catBit, feedIdx);
                int newDir = bitAtV6(netHi, netLo, common);
                int childDir = bitAtV6(childHi, childLo, common);
                attach(s, newDir, n);
                attach(s, childDir, child);
                attach(parent, dir, s);
                return;
            }
        }

        private static long maskHi(long hi, int len) {
            if (len == 0) {
                return 0L;
            }
            if (len < 64) {
                return hi & (-1L << (64 - len));
            }
            return hi;
        }

        private static long maskLo(long lo, int len) {
            if (len <= 64) {
                return 0L;
            }
            if (len < 128) {
                return lo & (-1L << (128 - len));
            }
            return lo;
        }

        private static int commonPrefixLenV6(long hi1, long lo1, int len1, long hi2, long lo2, int len2) {
            int maxLen = Math.min(len1, len2);
            long xorHi = hi1 ^ hi2;
            if (xorHi != 0L) {
                return Math.min(maxLen, Long.numberOfLeadingZeros(xorHi));
            }
            if (maxLen <= 64) {
                return maxLen;
            }
            long xorLo = lo1 ^ lo2;
            return Math.min(maxLen, 64 + Long.numberOfLeadingZeros(xorLo));
        }

        Ipv6RadixTrie build() {
            return new Ipv6RadixTrie(
                    Arrays.copyOf(prefixHi, size),
                    Arrays.copyOf(prefixLo, size),
                    Arrays.copyOf(prefixLen, size),
                    Arrays.copyOf(left, size),
                    Arrays.copyOf(right, size),
                    Arrays.copyOf(catMask, size),
                    Arrays.copyOf(feedMask, size),
                    overflowFeeds == null ? null : Map.copyOf(overflowFeeds)
            );
        }
    }

    private static int bitAtV6(long hi, long lo, int pos) {
        return pos < 64
                ? (int) ((hi >>> (63 - pos)) & 1L)
                : (int) ((lo >>> (127 - pos)) & 1L);
    }

    // ---- Primitive Sorted ASN Interval Table (IPv4) ----

    private static final class AsnTableV4 {
        private final int[] starts;
        private final int[] ends;
        private final int[] maxEnds;
        private final int[] metaIdx;
        private final AsnMeta[] metaPool;

        AsnTableV4(int[] starts, int[] ends, int[] maxEnds, int[] metaIdx, AsnMeta[] metaPool) {
            this.starts = starts;
            this.ends = ends;
            this.maxEnds = maxEnds;
            this.metaIdx = metaIdx;
            this.metaPool = metaPool;
        }

        int size() {
            return starts.length;
        }

        AsnMeta lookup(int ipv4) {
            int n = starts.length;
            if (n == 0) {
                return null;
            }
            int lo = 0;
            int hi = n - 1;
            int pos = -1;
            while (lo <= hi) {
                int mid = (lo + hi) >>> 1;
                if (Integer.compareUnsigned(starts[mid], ipv4) <= 0) {
                    pos = mid;
                    lo = mid + 1;
                } else {
                    hi = mid - 1;
                }
            }
            if (pos < 0 || Integer.compareUnsigned(maxEnds[pos], ipv4) < 0) {
                return null;
            }
            if (Integer.compareUnsigned(ends[pos], ipv4) >= 0) {
                return metaPool[metaIdx[pos]];
            }
            int best = -1;
            long bestWidth = Long.MAX_VALUE;
            for (int j = pos - 1; j >= 0 && Integer.compareUnsigned(maxEnds[j], ipv4) >= 0; j--) {
                if (Integer.compareUnsigned(ends[j], ipv4) >= 0) {
                    long width = Integer.toUnsignedLong(ends[j]) - Integer.toUnsignedLong(starts[j]);
                    if (width < bestWidth) {
                        bestWidth = width;
                        best = j;
                    }
                }
            }
            return best >= 0 ? metaPool[metaIdx[best]] : null;
        }
    }

    private static final class AsnTableV4Builder {
        private int[] starts = new int[256];
        private int[] ends = new int[256];
        private int[] metaIdx = new int[256];
        private int size = 0;

        void add(int start, int end, int meta) {
            if (size >= starts.length) {
                int nextCap = starts.length + (starts.length >>> 1) + 256;
                starts = Arrays.copyOf(starts, nextCap);
                ends = Arrays.copyOf(ends, nextCap);
                metaIdx = Arrays.copyOf(metaIdx, nextCap);
            }
            starts[size] = start;
            ends[size] = end;
            metaIdx[size] = meta;
            size++;
        }

        AsnTableV4 build(AsnMeta[] metaPool) {
            if (size == 0) {
                return new AsnTableV4(new int[0], new int[0], new int[0], new int[0], metaPool);
            }
            boolean sorted = true;
            for (int i = 1; i < size; i++) {
                if (compareEntries(i - 1, i) > 0) {
                    sorted = false;
                    break;
                }
            }

            int[] finalStarts;
            int[] finalEnds;
            int[] finalMeta;
            if (sorted) {
                finalStarts = Arrays.copyOf(starts, size);
                finalEnds = Arrays.copyOf(ends, size);
                finalMeta = Arrays.copyOf(metaIdx, size);
            } else {
                int[] perm = new int[size];
                for (int i = 0; i < size; i++) {
                    perm[i] = i;
                }
                int[] tmp = new int[size];
                mergeSortPermV4(perm, tmp);

                finalStarts = new int[size];
                finalEnds = new int[size];
                finalMeta = new int[size];
                for (int i = 0; i < size; i++) {
                    int p = perm[i];
                    finalStarts[i] = starts[p];
                    finalEnds[i] = ends[p];
                    finalMeta[i] = metaIdx[p];
                }
            }

            // Deduplicate identical [start, end] keeping the later (higher-priority live feed) entry
            int outLen = 0;
            for (int i = 0; i < size; i++) {
                if (outLen > 0 && finalStarts[outLen - 1] == finalStarts[i] && finalEnds[outLen - 1] == finalEnds[i]) {
                    finalMeta[outLen - 1] = finalMeta[i];
                } else {
                    finalStarts[outLen] = finalStarts[i];
                    finalEnds[outLen] = finalEnds[i];
                    finalMeta[outLen] = finalMeta[i];
                    outLen++;
                }
            }
            if (outLen < size) {
                finalStarts = Arrays.copyOf(finalStarts, outLen);
                finalEnds = Arrays.copyOf(finalEnds, outLen);
                finalMeta = Arrays.copyOf(finalMeta, outLen);
            }

            int[] maxEnds = new int[outLen];
            int curMax = finalEnds[0];
            maxEnds[0] = curMax;
            for (int i = 1; i < outLen; i++) {
                if (Integer.compareUnsigned(finalEnds[i], curMax) > 0) {
                    curMax = finalEnds[i];
                }
                maxEnds[i] = curMax;
            }
            return new AsnTableV4(finalStarts, finalEnds, maxEnds, finalMeta, metaPool);
        }

        private int compareEntries(int a, int b) {
            int cmp = Integer.compareUnsigned(starts[a], starts[b]);
            if (cmp != 0) {
                return cmp;
            }
            // Wider interval first (end DESC) so rightmost match hits narrower interval directly
            return Integer.compareUnsigned(ends[b], ends[a]);
        }

        private void mergeSortPermV4(int[] perm, int[] tmp) {
            int n = perm.length;
            for (int width = 1; width < n; width <<= 1) {
                for (int left = 0; left < n; left += (width << 1)) {
                    int mid = Math.min(left + width, n);
                    int right = Math.min(left + (width << 1), n);
                    int i = left;
                    int j = mid;
                    int k = left;
                    while (i < mid && j < right) {
                        if (compareEntries(perm[i], perm[j]) <= 0) {
                            tmp[k++] = perm[i++];
                        } else {
                            tmp[k++] = perm[j++];
                        }
                    }
                    while (i < mid) {
                        tmp[k++] = perm[i++];
                    }
                    while (j < right) {
                        tmp[k++] = perm[j++];
                    }
                }
                System.arraycopy(tmp, 0, perm, 0, n);
            }
        }
    }

    // ---- Primitive Sorted ASN Interval Table (IPv6) ----

    private static final class AsnTableV6 {
        private final long[] startHi;
        private final long[] startLo;
        private final long[] endHi;
        private final long[] endLo;
        private final long[] maxEndHi;
        private final long[] maxEndLo;
        private final int[] metaIdx;
        private final AsnMeta[] metaPool;

        AsnTableV6(
                long[] startHi, long[] startLo, long[] endHi, long[] endLo,
                long[] maxEndHi, long[] maxEndLo, int[] metaIdx, AsnMeta[] metaPool
        ) {
            this.startHi = startHi;
            this.startLo = startLo;
            this.endHi = endHi;
            this.endLo = endLo;
            this.maxEndHi = maxEndHi;
            this.maxEndLo = maxEndLo;
            this.metaIdx = metaIdx;
            this.metaPool = metaPool;
        }

        int size() {
            return startHi.length;
        }

        AsnMeta lookup(long hi, long lo) {
            int n = startHi.length;
            if (n == 0) {
                return null;
            }
            int l = 0;
            int r = n - 1;
            int pos = -1;
            while (l <= r) {
                int mid = (l + r) >>> 1;
                if (IpAddressUtil.compareIpv6(startHi[mid], startLo[mid], hi, lo) <= 0) {
                    pos = mid;
                    l = mid + 1;
                } else {
                    r = mid - 1;
                }
            }
            if (pos < 0 || IpAddressUtil.compareIpv6(maxEndHi[pos], maxEndLo[pos], hi, lo) < 0) {
                return null;
            }
            if (IpAddressUtil.compareIpv6(endHi[pos], endLo[pos], hi, lo) >= 0) {
                return metaPool[metaIdx[pos]];
            }
            int best = -1;
            long bestWidthHi = -1L;
            long bestWidthLo = -1L;
            for (int j = pos - 1; j >= 0 && IpAddressUtil.compareIpv6(maxEndHi[j], maxEndLo[j], hi, lo) >= 0; j--) {
                if (IpAddressUtil.compareIpv6(endHi[j], endLo[j], hi, lo) >= 0) {
                    long wLo = endLo[j] - startLo[j];
                    long borrow = Long.compareUnsigned(endLo[j], startLo[j]) < 0 ? 1L : 0L;
                    long wHi = endHi[j] - startHi[j] - borrow;
                    if (best < 0 || IpAddressUtil.compareIpv6(wHi, wLo, bestWidthHi, bestWidthLo) < 0) {
                        bestWidthHi = wHi;
                        bestWidthLo = wLo;
                        best = j;
                    }
                }
            }
            return best >= 0 ? metaPool[metaIdx[best]] : null;
        }
    }

    private static final class AsnTableV6Builder {
        private long[] startHi = new long[128];
        private long[] startLo = new long[128];
        private long[] endHi = new long[128];
        private long[] endLo = new long[128];
        private int[] metaIdx = new int[128];
        private int size = 0;

        void add(long sHi, long sLo, long eHi, long eLo, int meta) {
            if (size >= startHi.length) {
                int nextCap = startHi.length + (startHi.length >>> 1) + 128;
                startHi = Arrays.copyOf(startHi, nextCap);
                startLo = Arrays.copyOf(startLo, nextCap);
                endHi = Arrays.copyOf(endHi, nextCap);
                endLo = Arrays.copyOf(endLo, nextCap);
                metaIdx = Arrays.copyOf(metaIdx, nextCap);
            }
            startHi[size] = sHi;
            startLo[size] = sLo;
            endHi[size] = eHi;
            endLo[size] = eLo;
            metaIdx[size] = meta;
            size++;
        }

        AsnTableV6 build(AsnMeta[] metaPool) {
            if (size == 0) {
                return new AsnTableV6(
                        new long[0], new long[0], new long[0], new long[0],
                        new long[0], new long[0], new int[0], metaPool
                );
            }
            boolean sorted = true;
            for (int i = 1; i < size; i++) {
                if (compareEntries(i - 1, i) > 0) {
                    sorted = false;
                    break;
                }
            }

            long[] fSHi;
            long[] fSLo;
            long[] fEHi;
            long[] fELo;
            int[] fMeta;
            if (sorted) {
                fSHi = Arrays.copyOf(startHi, size);
                fSLo = Arrays.copyOf(startLo, size);
                fEHi = Arrays.copyOf(endHi, size);
                fELo = Arrays.copyOf(endLo, size);
                fMeta = Arrays.copyOf(metaIdx, size);
            } else {
                int[] perm = new int[size];
                for (int i = 0; i < size; i++) {
                    perm[i] = i;
                }
                int[] tmp = new int[size];
                mergeSortPermV6(perm, tmp);

                fSHi = new long[size];
                fSLo = new long[size];
                fEHi = new long[size];
                fELo = new long[size];
                fMeta = new int[size];
                for (int i = 0; i < size; i++) {
                    int p = perm[i];
                    fSHi[i] = startHi[p];
                    fSLo[i] = startLo[p];
                    fEHi[i] = endHi[p];
                    fELo[i] = endLo[p];
                    fMeta[i] = metaIdx[p];
                }
            }

            int outLen = 0;
            for (int i = 0; i < size; i++) {
                if (outLen > 0
                        && fSHi[outLen - 1] == fSHi[i] && fSLo[outLen - 1] == fSLo[i]
                        && fEHi[outLen - 1] == fEHi[i] && fELo[outLen - 1] == fELo[i]) {
                    fMeta[outLen - 1] = fMeta[i];
                } else {
                    fSHi[outLen] = fSHi[i];
                    fSLo[outLen] = fSLo[i];
                    fEHi[outLen] = fEHi[i];
                    fELo[outLen] = fELo[i];
                    fMeta[outLen] = fMeta[i];
                    outLen++;
                }
            }
            if (outLen < size) {
                fSHi = Arrays.copyOf(fSHi, outLen);
                fSLo = Arrays.copyOf(fSLo, outLen);
                fEHi = Arrays.copyOf(fEHi, outLen);
                fELo = Arrays.copyOf(fELo, outLen);
                fMeta = Arrays.copyOf(fMeta, outLen);
            }

            long[] maxHi = new long[outLen];
            long[] maxLo = new long[outLen];
            long curHi = fEHi[0];
            long curLo = fELo[0];
            maxHi[0] = curHi;
            maxLo[0] = curLo;
            for (int i = 1; i < outLen; i++) {
                if (IpAddressUtil.compareIpv6(fEHi[i], fELo[i], curHi, curLo) > 0) {
                    curHi = fEHi[i];
                    curLo = fELo[i];
                }
                maxHi[i] = curHi;
                maxLo[i] = curLo;
            }
            return new AsnTableV6(fSHi, fSLo, fEHi, fELo, maxHi, maxLo, fMeta, metaPool);
        }

        private int compareEntries(int a, int b) {
            int cmp = IpAddressUtil.compareIpv6(startHi[a], startLo[a], startHi[b], startLo[b]);
            if (cmp != 0) {
                return cmp;
            }
            return IpAddressUtil.compareIpv6(endHi[b], endLo[b], endHi[a], endLo[a]);
        }

        private void mergeSortPermV6(int[] perm, int[] tmp) {
            int n = perm.length;
            for (int width = 1; width < n; width <<= 1) {
                for (int left = 0; left < n; left += (width << 1)) {
                    int mid = Math.min(left + width, n);
                    int right = Math.min(left + (width << 1), n);
                    int i = left;
                    int j = mid;
                    int k = left;
                    while (i < mid && j < right) {
                        if (compareEntries(perm[i], perm[j]) <= 0) {
                            tmp[k++] = perm[i++];
                        } else {
                            tmp[k++] = perm[j++];
                        }
                    }
                    while (i < mid) {
                        tmp[k++] = perm[i++];
                    }
                    while (j < right) {
                        tmp[k++] = perm[j++];
                    }
                }
                System.arraycopy(tmp, 0, perm, 0, n);
            }
        }
    }

    private static final class IntGrowableList {
        private int[] data;
        private int size;

        IntGrowableList(int initialCap) {
            this.data = new int[initialCap];
        }

        void add(int v) {
            if (size >= data.length) {
                data = Arrays.copyOf(data, data.length + (data.length >>> 1) + 16);
            }
            data[size++] = v;
        }

        int[] toSortedUniqueArray() {
            if (size == 0) {
                return new int[0];
            }
            int[] arr = Arrays.copyOf(data, size);
            Arrays.sort(arr);
            int u = 1;
            for (int i = 1; i < arr.length; i++) {
                if (arr[i] != arr[u - 1]) {
                    arr[u++] = arr[i];
                }
            }
            return u == arr.length ? arr : Arrays.copyOf(arr, u);
        }
    }
}
