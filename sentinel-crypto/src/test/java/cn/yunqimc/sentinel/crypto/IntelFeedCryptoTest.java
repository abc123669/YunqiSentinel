package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.model.IntelFeedEntry;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.SignedIntelFeed;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

final class IntelFeedCryptoTest {

    @Test
    void signAndVerifyRoundTripRejectsTamperWrongKeyAndOfflineIdentities() {
        KeyPair hubKp = Ed25519KeyManager.generateKeyPair();
        KeyPair attackerKp = Ed25519KeyManager.generateKeyPair();
        String hubKeyId = Ed25519KeyManager.deriveKeyId(hubKp.getPublic(), "hub");

        long now = 1_798_375_000L;
        IntelFeedEntry onlineEntry = new IntelFeedEntry(
                PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "GrieferOne"),
                40.0, 74.5, 74.5, 0.0,
                WantedLevel.L4_WANTED, 3, 2, now,
                List.of("Corroborated griefing across 2 clusters"),
                "rep_001"
        );
        IntelFeedEntry offlineEntry = new IntelFeedEntry(
                PlayerIdentity.offline("srv_local", "11111111-2222-3333-4444-555555555555", "LocalOnly"),
                50.0, 20.0, 0.0, 0.0,
                WantedLevel.L1_ADVISORY, 1, 1, now,
                List.of("Local only"),
                "rep_local"
        );

        SignedIntelFeed feed = IntelFeedCrypto.signFeed(
                hubKp.getPrivate(),
                hubKp.getPublic(),
                "hub_origin_test",
                hubKeyId,
                "YunqiSentinel Official Hub",
                now,
                now + 86_400L,
                12L,
                "a".repeat(64),
                List.of(onlineEntry, offlineEntry)
        );

        // signFeed automatically strips non-federatable OFFLINE_LOCAL entries
        assertEquals(1, feed.entryCount());
        assertEquals(1, feed.entries().size());
        assertEquals("069a79f4-44e9-4726-a5be-fca90e38aaf5", feed.entries().get(0).identity().uuid());

        // Valid verification with pinned key
        IntelFeedCrypto.VerificationResult ok = IntelFeedCrypto.verifyFeed(feed, hubKp.getPublic(), now + 60, false);
        assertTrue(ok.valid(), ok.reason());
        assertFalse(ok.expired());
        assertNotNull(ok.verifiedHubPublicKey());

        // Valid verification with TOFU (null pinned key)
        IntelFeedCrypto.VerificationResult tofuOk = IntelFeedCrypto.verifyFeed(feed, null, now + 60, false);
        assertTrue(tofuOk.valid(), tofuOk.reason());

        // Wrong pinned key MUST fail
        IntelFeedCrypto.VerificationResult wrongKey = IntelFeedCrypto.verifyFeed(feed, attackerKp.getPublic(), now + 60, false);
        assertFalse(wrongKey.valid());
        assertTrue(wrongKey.reason().contains("mismatch"));

        // Tampered entry score MUST fail
        IntelFeedEntry tamperedEntry = new IntelFeedEntry(
                onlineEntry.identity(), 40.0, 99.9, 99.9, 0.0,
                WantedLevel.L5_CRITICAL_THREAT, 3, 2, now,
                onlineEntry.explanations(), onlineEntry.latestReportId()
        );
        SignedIntelFeed tamperedFeed = new SignedIntelFeed(
                feed.schemaVersion(), feed.origin(), feed.hubKeyId(), feed.hubName(),
                feed.hubPublicKeyBase64(), feed.generatedAtEpochSec(), feed.expiresAtEpochSec(),
                feed.auditTreeSize(), feed.auditRootHashHex(), 1, feed.entriesSha256(),
                List.of(tamperedEntry), feed.hubSignature()
        );
        IntelFeedCrypto.VerificationResult tamperRes = IntelFeedCrypto.verifyFeed(tamperedFeed, hubKp.getPublic(), now + 60, false);
        assertFalse(tamperRes.valid());

        // Expired feed: rejected for fresh fetch, accepted as stale for offline cache
        IntelFeedCrypto.VerificationResult expiredLive = IntelFeedCrypto.verifyFeed(feed, hubKp.getPublic(), now + 100_000L, false);
        assertFalse(expiredLive.valid());
        IntelFeedCrypto.VerificationResult expiredCache = IntelFeedCrypto.verifyFeed(feed, hubKp.getPublic(), now + 100_000L, true);
        assertTrue(expiredCache.valid());
        assertTrue(expiredCache.expired());
    }
}
