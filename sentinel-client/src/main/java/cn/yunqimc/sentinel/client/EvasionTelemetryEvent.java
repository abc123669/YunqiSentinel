package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.crypto.IpPseudonymizer;

import java.net.InetAddress;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Privacy-preserving Tier-3 ban-evasion telemetry payload containing ONLY rotating keyed
 * HMAC-SHA256 IP tokens and coarse ASN metadata — NEVER a raw IPv4/IPv6 address.
 */
public record EvasionTelemetryEvent(
        String eventId,
        String serverKeyId,
        PlayerIdentity identity,
        long epochId,
        String ipTokenHex,
        String prefixTokenHex,
        int asn,
        IpCategory asnCategory,
        boolean sharedNetwork,
        long observedAtEpochSec,
        String clientSig
) {
    public EvasionTelemetryEvent(
            String eventId,
            String serverKeyId,
            PlayerIdentity identity,
            long epochId,
            String ipTokenHex,
            String prefixTokenHex,
            int asn,
            IpCategory asnCategory,
            boolean sharedNetwork,
            long observedAtEpochSec
    ) {
        this(
                eventId,
                serverKeyId,
                identity,
                epochId,
                ipTokenHex,
                prefixTokenHex,
                asn,
                asnCategory,
                sharedNetwork,
                observedAtEpochSec,
                ""
        );
    }

    public EvasionTelemetryEvent(
            String eventId,
            String serverKeyId,
            PlayerIdentity identity,
            long epochId,
            String ipTokenHex,
            String prefixTokenHex,
            int asn,
            boolean sharedNetwork,
            long observedAtEpochSec
    ) {
        this(
                eventId,
                serverKeyId,
                identity,
                epochId,
                ipTokenHex,
                prefixTokenHex,
                asn,
                sharedNetwork ? IpCategory.MOBILE_CGNAT : IpCategory.UNKNOWN,
                sharedNetwork,
                observedAtEpochSec,
                ""
        );
    }

    public EvasionTelemetryEvent {
        if (eventId == null || eventId.isBlank()) {
            eventId = UUID.randomUUID().toString();
        } else {
            eventId = eventId.trim();
        }
        serverKeyId = (serverKeyId == null) ? "" : serverKeyId.trim();
        Objects.requireNonNull(identity, "identity");
        if (!identity.isFederatable()) {
            throw new IllegalArgumentException("Offline/local PlayerIdentity cannot be used in evasion telemetry");
        }
        ipTokenHex = validateHexToken(ipTokenHex, "ipTokenHex", false);
        prefixTokenHex = validateHexToken(prefixTokenHex, "prefixTokenHex", true);
        if (asn < 0) {
            throw new IllegalArgumentException("asn must be >= 0: " + asn);
        }
        asnCategory = (asnCategory == null) ? IpCategory.UNKNOWN : asnCategory;
        clientSig = (clientSig == null) ? "" : clientSig.trim();
    }

    /**
     * Constructs an {@link EvasionTelemetryEvent} directly from an {@link IpPseudonymizer} so no
     * raw IP address ever enters the serialized payload.
     */
    public static EvasionTelemetryEvent fromPseudonymizer(
            String serverKeyId,
            PlayerIdentity identity,
            InetAddress address,
            IpPseudonymizer pseudonymizer,
            int asn,
            boolean sharedNetwork
    ) {
        return fromPseudonymizer(
                serverKeyId,
                identity,
                address,
                pseudonymizer,
                asn,
                sharedNetwork ? IpCategory.MOBILE_CGNAT : IpCategory.RESIDENTIAL,
                sharedNetwork,
                ""
        );
    }

    public static EvasionTelemetryEvent fromPseudonymizer(
            String serverKeyId,
            PlayerIdentity identity,
            InetAddress address,
            IpPseudonymizer pseudonymizer,
            int asn,
            IpCategory asnCategory,
            boolean sharedNetwork
    ) {
        return fromPseudonymizer(
                serverKeyId,
                identity,
                address,
                pseudonymizer,
                asn,
                asnCategory,
                sharedNetwork,
                ""
        );
    }

    public static EvasionTelemetryEvent fromPseudonymizer(
            String serverKeyId,
            PlayerIdentity identity,
            InetAddress address,
            IpPseudonymizer pseudonymizer,
            int asn,
            IpCategory asnCategory,
            boolean sharedNetwork,
            String clientSig
    ) {
        Objects.requireNonNull(address, "address");
        Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        IpPseudonymizer.PseudonymResult res = pseudonymizer.pseudonymizeWithEpoch(address);
        String prefixToken = pseudonymizer.pseudonymizePrefix(address);
        return new EvasionTelemetryEvent(
                UUID.randomUUID().toString(),
                serverKeyId,
                identity,
                res.epochId(),
                res.ipTokenHex(),
                prefixToken,
                asn,
                asnCategory,
                sharedNetwork,
                Instant.now().getEpochSecond(),
                clientSig
        );
    }

    private static String validateHexToken(String value, String fieldName, boolean allowEmpty) {
        if (value == null || value.isBlank()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException(fieldName + " must be a 64-character HMAC-SHA256 hex token");
        }
        String trimmed = value.trim().toLowerCase(Locale.ROOT);
        if (trimmed.indexOf('.') >= 0 || trimmed.indexOf(':') >= 0) {
            throw new IllegalArgumentException(fieldName + " must NEVER contain a raw IPv4/IPv6 address");
        }
        if (trimmed.length() != 64) {
            throw new IllegalArgumentException(fieldName + " must be a 64-character hex digest, got length " + trimmed.length());
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                throw new IllegalArgumentException(fieldName + " contains non-hex character at index " + i);
            }
        }
        return trimmed;
    }
}
