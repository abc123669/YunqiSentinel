package cn.yunqimc.sentinel.risk;

import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class BanEvasionCorrelatorTest {
    private final BanEvasionCorrelator correlator = new BanEvasionCorrelator();

    private static final PlayerIdentity NEW_ACC = PlayerIdentity.online("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "NewAcc");
    private static final PlayerIdentity BANNED_ACC = PlayerIdentity.online("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "BannedAcc");

    @Test
    void chineseGameAcceleratorSharedExitProducesNoActionAndZeroAutoBan() {
        IpRiskVerdict neteaseUu = verdict(IpCategory.GAME_ACCELERATOR, 45062, "NetEase UU Accelerator");
        EvasionCandidate innocentOnUu = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                200, // 200 distinct players sharing UU exit IP
                neteaseUu,
                45L, // joined 45s after someone else on UU was banned
                true,
                true,
                true,
                0.05, // common vanilla 1.21.11 zh_cn client
                true,
                false,
                false,
                WantedLevel.L5_CRITICAL_THREAT
        );

        EvasionVerdict res = correlator.evaluate(innocentOnUu);
        assertFalse(res.autoBanAllowed(), "Game accelerator IP match must NEVER auto-ban");
        assertTrue(res.netScore() < 2.0, "UU accelerator cardinality + ASN dampening should crush netScore");
        assertEquals(EvasionDisposition.NO_ACTION, res.disposition());
        assertTrue(res.score() < 45.0);
    }

    @Test
    void mobileCgnatSharedIpProducesNoActionAndZeroAutoBan() {
        IpRiskVerdict cnMobileCgnat = verdict(IpCategory.MOBILE_CGNAT, 9808, "China Mobile CGNAT");
        EvasionCandidate innocentCgnat = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                60,
                cnMobileCgnat,
                60L,
                true,
                true,
                true,
                0.05,
                true,
                false,
                false,
                WantedLevel.L4_WANTED
        );

        EvasionVerdict res = correlator.evaluate(innocentCgnat);
        assertFalse(res.autoBanAllowed(), "CGNAT match must NEVER auto-ban");
        assertTrue(res.netScore() < 3.5);
        assertEquals(EvasionDisposition.NO_ACTION, res.disposition());
    }

    @Test
    void residentialSameIpAloneIsCappedAt35AndNeverTriggersBlindAutoBan() {
        IpRiskVerdict homeIsp = verdict(IpCategory.RESIDENTIAL, 4134, "Home Residential");
        // Sibling on same residential router joins 3 days later with different client
        EvasionCandidate sibling = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                2,
                homeIsp,
                3 * 86_400L,
                false,
                false,
                false,
                0.0,
                false,
                false,
                false,
                WantedLevel.L4_WANTED
        );

        EvasionVerdict res = correlator.evaluate(sibling);
        assertEquals(35.0, res.netScore(), 0.01);
        assertTrue(res.score() < 45.0);
        assertEquals(EvasionDisposition.NO_ACTION, res.disposition());
        assertFalse(res.autoBanAllowed());
    }

    @Test
    void mediumScoreTriggersSilentStaffAlertWithoutAutoBan() {
        IpRiskVerdict homeIsp = verdict(IpCategory.RESIDENTIAL, 4134, "Home Residential");
        EvasionCandidate suspicious = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                2,
                homeIsp,
                3600L, // 1 hour later -> softer decay (~14.4)
                true,
                false,
                false,
                0.5,
                true,
                false,
                false,
                WantedLevel.L2_CAUTION
        );

        EvasionVerdict res = correlator.evaluate(suspicious);
        assertTrue(res.score() >= 45.0 && res.score() < 70.0, "Score was " + res.score());
        assertEquals(EvasionDisposition.SILENT_STAFF_ALERT, res.disposition());
        assertFalse(res.autoBanAllowed());
    }

    @Test
    void highScoreWithoutHardLinkQueuesHumanReviewOrSoftQuarantineAndNeverAutoBans() {
        IpRiskVerdict homeIsp = verdict(IpCategory.RESIDENTIAL, 4134, "Home Residential");
        // Max every probabilistic channel: net=35, temp=45, beh=35 -> clamped score=100
        EvasionCandidate l2Evader = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                2,
                homeIsp,
                15L,
                true,
                true,
                true,
                1.0,
                true,
                true,
                true,
                WantedLevel.L2_CAUTION
        );
        EvasionVerdict l2Verdict = correlator.evaluate(l2Evader);
        assertEquals(35.0, l2Verdict.netScore(), 0.01);
        assertEquals(45.0, l2Verdict.tempScore(), 0.01);
        assertEquals(35.0, l2Verdict.behScore(), 0.01);
        assertEquals(100.0, l2Verdict.score(), 0.01);
        assertEquals(EvasionDisposition.HUMAN_REVIEW_QUEUE, l2Verdict.disposition());
        assertFalse(l2Verdict.autoBanAllowed(), "autoBanAllowed MUST remain false without exactHardLink even at score 100!");

        // Same evader when banned account is L3+ -> SOFT_QUARANTINE_AND_REVIEW, still NO auto-ban
        EvasionCandidate l3Evader = new EvasionCandidate(
                NEW_ACC, BANNED_ACC, false, true, true, 2, homeIsp, 15L,
                true, true, true, 1.0, true, true, true, WantedLevel.L3_WATCHLIST
        );
        EvasionVerdict l3Verdict = correlator.evaluate(l3Evader);
        assertEquals(EvasionDisposition.SOFT_QUARANTINE_AND_REVIEW, l3Verdict.disposition());
        assertFalse(l3Verdict.autoBanAllowed());
    }

    @Test
    void realEvaderHidingBehindAcceleratorIsCaughtByTemporalClientAndBehavioralChannels() {
        IpRiskVerdict uu = verdict(IpCategory.GAME_ACCELERATOR, 45062, "NetEase UU");
        EvasionCandidate realAlt = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                false,
                true,
                true,
                180,
                uu,
                25L,
                true,
                true,
                true,
                0.95, // rare modded cheat client signature
                true,
                true, // ran straight back to victim's base (+20)
                true, // repeated exact exploit (+15)
                WantedLevel.L4_WANTED
        );

        EvasionVerdict res = correlator.evaluate(realAlt);
        assertTrue(res.netScore() < 2.0);
        assertTrue(res.tempScore() > 40.0);
        assertEquals(35.0, res.behScore(), 0.01);
        assertTrue(res.score() >= 70.0);
        assertEquals(EvasionDisposition.SOFT_QUARANTINE_AND_REVIEW, res.disposition());
        assertFalse(res.autoBanAllowed());
    }

    @Test
    void exactHardLinkIsTheOnlyPathThatPermitsAutoBan() {
        EvasionCandidate hardMatch = new EvasionCandidate(
                NEW_ACC,
                BANNED_ACC,
                true,
                false,
                false,
                0,
                null,
                500_000L,
                false,
                false,
                false,
                0.0,
                false,
                false,
                false,
                WantedLevel.L1_ADVISORY
        );

        EvasionVerdict res = correlator.evaluate(hardMatch);
        assertEquals(100.0, res.score(), 0.01);
        assertEquals(EvasionDisposition.HARD_MATCH_CONFIRMED, res.disposition());
        assertTrue(res.autoBanAllowed());
    }

    @Test
    void cloudRelayPrivateBogonAndTrustedCdnApplyProperMultiplierAndNeverAutoBan() {
        IpRiskVerdict cloudRelay = verdict(IpCategory.CN_CLOUD_RELAY, 45102, "Alibaba Cloud Relay");
        EvasionVerdict relayRes = correlator.evaluate(new EvasionCandidate(
                NEW_ACC, BANNED_ACC, false, true, true, 120, cloudRelay, 60L,
                true, true, true, 0.05, true, false, false, WantedLevel.L5_CRITICAL_THREAT
        ));
        assertTrue(relayRes.netScore() < 2.0);
        assertEquals(EvasionDisposition.NO_ACTION, relayRes.disposition());
        assertFalse(relayRes.autoBanAllowed());

        IpRiskVerdict privateBogon = verdict(IpCategory.PRIVATE_BOGON, 0, "RFC1918 Local Proxy");
        EvasionVerdict bogonRes = correlator.evaluate(new EvasionCandidate(
                NEW_ACC, BANNED_ACC, false, true, true, 2, privateBogon, 10L,
                false, false, false, 0.0, true, false, false, WantedLevel.L5_CRITICAL_THREAT
        ));
        assertEquals(0.0, bogonRes.netScore(), 1e-9);
        assertEquals(EvasionDisposition.NO_ACTION, bogonRes.disposition());
        assertFalse(bogonRes.autoBanAllowed());
    }

    @Test
    void subnetAndAsnMatchIsDampenedByCardinalityOnSharedUnknownAndResidentialNat() {
        double expectedPenalty = 1.0 + 0.6 * Math.pow(500 - 2, 1.2);

        // 500 shared accounts on an UNKNOWN NAT (m_asn = 0.85) with sameSubnetAndAsn only
        IpRiskVerdict unknownNat = verdict(IpCategory.UNKNOWN, 64512, "Unclassified Campus NAT");
        EvasionVerdict subnetOnly = correlator.evaluate(new EvasionCandidate(
                NEW_ACC, BANNED_ACC, false, false, true, 500, unknownNat, 60L,
                true, true, true, 0.05, true, false, false, WantedLevel.L4_WANTED
        ));
        double expectedSubnetUnknown = (10.0 * unknownNat.evasionWeightMultiplier()) / expectedPenalty;
        assertEquals(Math.round(expectedSubnetUnknown * 100.0) / 100.0, subnetOnly.netScore(), 0.01);
        assertTrue(subnetOnly.netScore() < 0.1,
                "500 shared accounts on UNKNOWN NAT must NOT get undampened +8.5, got " + subnetOnly.netScore());
        assertEquals(EvasionDisposition.NO_ACTION, subnetOnly.disposition());
        assertFalse(subnetOnly.autoBanAllowed());

        // 500 shared accounts on a RESIDENTIAL NAT (m_asn = 1.0) with BOTH sameKeyedIpToken and sameSubnetAndAsn
        IpRiskVerdict resNat = verdict(IpCategory.RESIDENTIAL, 4134, "Large Residential CGNAT");
        EvasionVerdict bothSignals = correlator.evaluate(new EvasionCandidate(
                NEW_ACC, BANNED_ACC, false, true, true, 500, resNat, 60L,
                true, true, true, 0.05, true, false, false, WantedLevel.L5_CRITICAL_THREAT
        ));
        double expectedBoth = (35.0 * resNat.evasionWeightMultiplier()) / expectedPenalty;
        assertEquals(Math.round(expectedBoth * 100.0) / 100.0, bothSignals.netScore(), 0.01);
        assertTrue(bothSignals.netScore() < 0.1,
                "500 shared accounts on RESIDENTIAL NAT must NOT get undampened +10, got " + bothSignals.netScore());
        assertEquals(EvasionDisposition.NO_ACTION, bothSignals.disposition());
        assertFalse(bothSignals.autoBanAllowed());
    }

    private static IpRiskVerdict verdict(IpCategory category, int asn, String org) {
        return new IpRiskVerdict(
                "198.51.100.0/24",
                false,
                asn,
                org,
                "CN",
                Set.of(category),
                category.baseRisk(),
                category.isSharedByDefault(),
                category.evasionMultiplier(),
                List.of("test-feed")
        );
    }
}
