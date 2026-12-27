package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.WantedLevel;

import java.util.Objects;

/**
 * Multi-channel signal bundle comparing a newly joining account against a banned account.
 */
public record EvasionCandidate(
        PlayerIdentity newPlayer,
        PlayerIdentity bannedPlayer,
        boolean exactHardLink,
        boolean sameKeyedIpToken,
        boolean sameSubnetAndAsn,
        int distinctUuidsOnIp30d,
        IpRiskVerdict ipRiskVerdict,
        long secondsSinceBan,
        boolean matchingClientBrand,
        boolean matchingProtocolVersion,
        boolean matchingLocaleSettings,
        double clientSignatureRarityScore,
        boolean accountFirstSeenOnServer,
        boolean approachedBannedTerritoryOrVictim,
        boolean repeatedExploitSignature,
        WantedLevel bannedWantedLevel
) {
    public EvasionCandidate {
        Objects.requireNonNull(newPlayer, "newPlayer");
        Objects.requireNonNull(bannedPlayer, "bannedPlayer");
        distinctUuidsOnIp30d = Math.max(0, distinctUuidsOnIp30d);
        secondsSinceBan = Math.max(0L, secondsSinceBan);
        if (!Double.isFinite(clientSignatureRarityScore)) {
            clientSignatureRarityScore = 0.0;
        } else {
            clientSignatureRarityScore = Math.max(0.0, Math.min(1.0, clientSignatureRarityScore));
        }
        bannedWantedLevel = bannedWantedLevel == null ? WantedLevel.L0_CLEAN : bannedWantedLevel;
    }
}
