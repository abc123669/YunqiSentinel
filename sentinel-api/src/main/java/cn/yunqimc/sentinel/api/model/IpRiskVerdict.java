package cn.yunqimc.sentinel.api.model;

import java.util.List;
import java.util.Set;

/**
 * Offline IPv4/IPv6 network intelligence verdict.
 */
public record IpRiskVerdict(
        String normalizedPrefix,
        boolean ipv6,
        int asn,
        String asnOrg,
        String countryCode,
        Set<IpCategory> categories,
        int riskScore,
        boolean sharedNetwork,
        double evasionWeightMultiplier,
        List<String> matchedFeeds
) {
    public boolean isHardMalicious() {
        return categories != null && categories.contains(IpCategory.MALICIOUS_DROP);
    }

    public boolean isPrivateOrTrusted() {
        return categories != null && (categories.contains(IpCategory.PRIVATE_BOGON) || categories.contains(IpCategory.TRUSTED_CDN));
    }
}
