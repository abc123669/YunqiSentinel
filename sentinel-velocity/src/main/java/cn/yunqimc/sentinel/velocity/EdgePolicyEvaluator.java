package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.WantedLevel;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Pure, lock-free edge policy decision engine for Velocity {@code PreLoginEvent} (offline IP intel)
 * and {@code LoginEvent} (federated Wanted Level checks).
 *
 * <p>Core safety invariants:
 * <ul>
 *   <li>Private/bogon and Trusted CDN (Cloudflare/Fastly) addresses are NEVER blocked or flagged.</li>
 *   <li>Hard Spamhaus DROP ({@link IpCategory#MALICIOUS_DROP}) blocks at edge when {@code blockSpamhausDrop=true},
 *       or alerts staff when disabled.</li>
 *   <li>Chinese Game Accelerators ({@link IpCategory#GAME_ACCELERATOR}), CN Cloud Relays
 *       ({@link IpCategory#CN_CLOUD_RELAY}), and CGNAT/Mobile shared networks ({@link IpCategory#MOBILE_CGNAT})
 *       are protected from generic {@link IpCategory#DATACENTER} false positives.</li>
 *   <li>Tor/VPN/Proxy/Datacenter never trigger blind auto-bans — they raise actionable staff alerts only.</li>
 *   <li>Offline-mode ({@code !identity.isFederatable()}) players and {@code TIER_0_LOCAL_ONLY} configs
 *       NEVER trigger federated Wanted Level denials.</li>
 * </ul>
 */
public final class EdgePolicyEvaluator {

    public enum IpAction {
        ALLOW,
        STAFF_WARN,
        DENY_HARD
    }

    public enum WantedAction {
        ALLOW,
        STAFF_WARN,
        DENY_JOIN
    }

    public record IpPolicyDecision(
            IpAction action,
            String reasonCode,
            Set<IpCategory> flaggedCategories,
            boolean protectedSharedNetwork
    ) {
        public IpPolicyDecision {
            Objects.requireNonNull(action, "action");
            reasonCode = (reasonCode == null) ? "" : reasonCode;
            flaggedCategories = (flaggedCategories == null || flaggedCategories.isEmpty())
                    ? Set.of()
                    : Collections.unmodifiableSet(EnumSet.copyOf(flaggedCategories));
        }

        public static IpPolicyDecision allow(String reasonCode, boolean protectedSharedNetwork) {
            return new IpPolicyDecision(IpAction.ALLOW, reasonCode, Set.of(), protectedSharedNetwork);
        }
    }

    public record WantedPolicyDecision(
            WantedAction action,
            WantedLevel wantedLevel,
            double dynamicRisk,
            double trustScore,
            int activeStrikeCount,
            int corroboratingClusters,
            String summaryReason
    ) {
        public WantedPolicyDecision {
            Objects.requireNonNull(action, "action");
            wantedLevel = (wantedLevel == null) ? WantedLevel.L0_CLEAN : wantedLevel;
            summaryReason = (summaryReason == null) ? "" : summaryReason;
        }

        public static WantedPolicyDecision allow(String reason) {
            return new WantedPolicyDecision(WantedAction.ALLOW, WantedLevel.L0_CLEAN, 0.0, 100.0, 0, 0, reason);
        }
    }

    private EdgePolicyEvaluator() {}

    /**
     * Evaluates an offline {@link IpRiskVerdict} during {@code PreLoginEvent}.
     */
    public static IpPolicyDecision evaluatePreLoginIp(IpRiskVerdict verdict, VelocityConfig config) {
        Objects.requireNonNull(config, "config");
        if (verdict == null) {
            return IpPolicyDecision.allow("NO_VERDICT", false);
        }
        Set<IpCategory> categories = verdict.categories();
        if (categories == null || categories.isEmpty()) {
            return IpPolicyDecision.allow("CLEAN", false);
        }

        // Invariant 1: Private/bogon and Trusted CDN are always allowed cleanly.
        if (verdict.isPrivateOrTrusted()) {
            return IpPolicyDecision.allow("PRIVATE_OR_TRUSTED_CDN", true);
        }

        // Invariant 2: Spamhaus DROP / hard malicious netblocks.
        if (verdict.isHardMalicious()) {
            if (config.blockSpamhausDrop()) {
                return new IpPolicyDecision(
                        IpAction.DENY_HARD,
                        "SPAMHAUS_DROP",
                        Set.of(IpCategory.MALICIOUS_DROP),
                        false
                );
            }
            return new IpPolicyDecision(
                    IpAction.STAFF_WARN,
                    "SPAMHAUS_DROP_MONITOR",
                    Set.of(IpCategory.MALICIOUS_DROP),
                    false
            );
        }

        boolean isProtectedShared = categories.contains(IpCategory.GAME_ACCELERATOR)
                || categories.contains(IpCategory.CN_CLOUD_RELAY)
                || categories.contains(IpCategory.MOBILE_CGNAT);

        EnumSet<IpCategory> anonymizerSignals = EnumSet.noneOf(IpCategory.class);
        if (categories.contains(IpCategory.TOR_EXIT)) {
            anonymizerSignals.add(IpCategory.TOR_EXIT);
        }
        if (categories.contains(IpCategory.PROXY)) {
            anonymizerSignals.add(IpCategory.PROXY);
        }
        if (categories.contains(IpCategory.VPN)) {
            anonymizerSignals.add(IpCategory.VPN);
        }

        // Explicit Tor/Proxy/VPN signals always warrant a non-blocking staff warning.
        if (!anonymizerSignals.isEmpty()) {
            if (categories.contains(IpCategory.DATACENTER) && !isProtectedShared) {
                anonymizerSignals.add(IpCategory.DATACENTER);
            }
            return new IpPolicyDecision(
                    IpAction.STAFF_WARN,
                    "ANONYMIZER_NETWORK",
                    anonymizerSignals,
                    isProtectedShared
            );
        }

        // Invariant 3: Respect CN Game Accelerators, CN Cloud Relays, and CGNAT/Mobile shared networks
        // even when an overlapping generic datacenter list also matched their exit IP.
        if (isProtectedShared) {
            return IpPolicyDecision.allow("PROTECTED_SHARED_NETWORK", true);
        }

        // Pure datacenter/hosting IP (not a recognized CN accelerator/cloud relay/CGNAT) -> staff alert only.
        if (categories.contains(IpCategory.DATACENTER)) {
            return new IpPolicyDecision(
                    IpAction.STAFF_WARN,
                    "DATACENTER_HOSTING",
                    Set.of(IpCategory.DATACENTER),
                    false
            );
        }

        return IpPolicyDecision.allow("CLEAN", verdict.sharedNetwork());
    }

    /**
     * Evaluates a player's federated {@link RiskProfile} during {@code LoginEvent}.
     *
     * <p>Strictly enforces:
     * <ol>
     *   <li>Online-mode identity requirement ({@link PlayerIdentity#isFederatable()}).</li>
     *   <li>Active federation + {@code ConsentTier >= TIER_1_READ_ONLY}.</li>
     *   <li>Fail-open resilience when {@code profile == null}.</li>
     * </ol>
     */
    public static WantedPolicyDecision evaluateLoginRisk(
            PlayerIdentity identity,
            RiskProfile profile,
            VelocityConfig config
    ) {
        Objects.requireNonNull(config, "config");
        if (identity == null || !identity.isFederatable()) {
            return WantedPolicyDecision.allow("NON_FEDERATABLE_IDENTITY");
        }
        if (!config.isRiskScreeningActive()) {
            return WantedPolicyDecision.allow("FEDERATION_INACTIVE");
        }
        if (profile == null) {
            return WantedPolicyDecision.allow("NO_FEDERATED_PROFILE");
        }

        if (!matchesIdentity(identity, profile)) {
            return WantedPolicyDecision.allow("PROFILE_IDENTITY_MISMATCH");
        }

        WantedLevel wl = (profile.wantedLevel() == null) ? WantedLevel.L0_CLEAN : profile.wantedLevel();
        String summary = firstExplanation(profile.explanations(), wl);

        if (wl.level() >= config.denyWantedLevelAtOrAbove()) {
            return new WantedPolicyDecision(
                    WantedAction.DENY_JOIN,
                    wl,
                    profile.dynamicRisk(),
                    profile.trustScore(),
                    profile.activeStrikeCount(),
                    profile.corroboratingClusters(),
                    summary
            );
        }

        if (wl.level() >= WantedLevel.L1_ADVISORY.level()) {
            return new WantedPolicyDecision(
                    WantedAction.STAFF_WARN,
                    wl,
                    profile.dynamicRisk(),
                    profile.trustScore(),
                    profile.activeStrikeCount(),
                    profile.corroboratingClusters(),
                    summary
            );
        }

        return new WantedPolicyDecision(
                WantedAction.ALLOW,
                wl,
                profile.dynamicRisk(),
                profile.trustScore(),
                profile.activeStrikeCount(),
                profile.corroboratingClusters(),
                summary
        );
    }

    static boolean matchesIdentity(PlayerIdentity identity, RiskProfile profile) {
        return identity != null && identity.isFederatable() && !identity.uuid().isBlank()
                && profile != null && profile.identity() != null
                && identity.canonicalKey().equals(profile.identity().canonicalKey());
    }

    private static String firstExplanation(List<String> explanations, WantedLevel wl) {
        if (explanations != null) {
            for (String line : explanations) {
                if (line != null && !line.isBlank()) {
                    return line.trim();
                }
            }
        }
        return wl.name();
    }
}
