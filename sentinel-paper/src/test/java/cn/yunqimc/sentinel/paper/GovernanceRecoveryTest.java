package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class GovernanceRecoveryTest {
    @TempDir Path dir;
    private final PlayerIdentity player = PlayerIdentity.online("11111111-1111-4111-8111-111111111111", "Alice");
    private final long now = Instant.now().getEpochSecond();

    private PunishmentSyncEvent event(String id, String server, EnforcementAction action, boolean revoked, Long until) {
        return new PunishmentSyncEvent(id, server, "cluster", player, action, "test", "", now - 50,
                until, revoked, revoked ? "review" : null, "sig");
    }

    @Test void foreignPressureAndCollisionNeverReplaceLocalOrResurrectAfterRestart() {
        var deny = EnforcementAction.DENY_JOIN;
        try (var store = new LocalGovernanceStore(dir)) {
            store.bindLocalServer("here");
            store.savePunishment(event("own", "here", deny, false, null));
            for (int i = 0; i < 2010; i++) store.mergeSyncedPunishment(event("x" + i, "away", deny, false, null));
            store.mergeSyncedPunishment(event("own", "away", deny, true, null));
            assertTrue(store.findActiveDenyPunishment(player, "here").isPresent());
            store.mergeSyncedPunishment(event("own", "here", deny, true, null));
            store.mergeSyncedPunishment(event("unknown", "here", deny, false, null));
            store.mergeSyncedPunishment(event("late", "away", deny, true, null));
        }
        try (var store = new LocalGovernanceStore(dir)) {
            store.bindLocalServer("here");
            store.mergeSyncedPunishment(event("own", "here", deny, false, null));
            store.mergeSyncedPunishment(event("late", "away", deny, false, null));
            assertTrue(store.findActiveDenyPunishment(player, "here").isEmpty());
            assertTrue(store.findActiveForeignPunishments(player.canonicalKey(), "here").stream()
                    .noneMatch(e -> e.eventId().equals("late")));
        }
    }

    @Test void revokeOnlyReleasesMatchingHoldAndNeverManualOrBrake() {
        try (var store = new LocalGovernanceStore(dir)) {
            store.bindLocalServer("here");
            var soft = EnforcementAction.SOFT_QUARANTINE;
            store.savePunishment(event("a", "here", soft, false, null));
            store.savePunishment(event("b", "here", soft, false, null));
            store.markPunishmentRevoked("a", "review");
            assertTrue(store.activeFor(player).isPresent());
            store.mergeSyncedPunishment(event("b", "here", soft, true, null));
            assertTrue(store.activeFor(player).isEmpty());
            store.savePunishment(event("expired", "here", soft, false, now));
            assertTrue(store.activeFor(player).isEmpty());
            store.setQuarantine(player, "manual", "Alice", false, 0);
            store.applyEmergencyBrake(player, true, "Emergency Brake: test", 300);
            store.reconcilePolicy(player, "L3", now);
            store.mergeSyncedPunishment(event("b", "here", soft, true, null));
            assertTrue(store.activeFor(player).orElseThrow().privilegedActor());
            store.expireRestrictions(now + 1000);
            assertEquals("Alice", store.activeFor(player).orElseThrow().issuedBy());
            assertTrue(store.activeFor(PlayerIdentity.offline("here", player.uuid(), "Alice")).isEmpty());
        }
    }

    @Test void policyDoesNotRenewOnReconnectAndRecoveryIsDurable() {
        try (var store = new LocalGovernanceStore(dir)) {
            store.reconcilePolicy(player, "L3", now);
            long end = store.activeFor(player).orElseThrow().expiresAtEpochSec();
            assertTrue(end > now);
            store.reconcilePolicy(player, "L3", now + 2);
            assertEquals(end, store.activeFor(player).orElseThrow().expiresAtEpochSec());
            store.expireRestrictions(end);
        }
        try (var store = new LocalGovernanceStore(dir)) {
            store.reconcilePolicy(player, "L3", now + 2000);
            assertTrue(store.activeFor(player).isEmpty());
            assertFalse(store.recoveryAudit().isEmpty());
            store.reconcilePolicy(player, null, now + 2001);
            store.reconcilePolicy(player, "L3", now + 2002);
            assertTrue(store.activeFor(player).isPresent());
            store.reconcilePolicy(player, null, now + 2003);
            assertTrue(store.activeFor(player).isEmpty());
        }
    }

    @Test void legacyPolicyReleasedButStaffWithReservedDisplayNameSurvives() throws Exception {
        var other = PlayerIdentity.online("22222222-2222-4222-8222-222222222222", "Bob");
        var legacy = new LocalGovernanceStore.QuarantineRecord(player.canonicalKey(), player.uuid(), "Alice",
                "Policy L3_WATCHLIST", "POLICY", false, now - 10000, 0);
        var manual = new LocalGovernanceStore.QuarantineRecord(other.canonicalKey(), other.uuid(), "Bob",
                "Manual quarantine by POLICY", "POLICY", false, now - 10000, 0);
        var json = cn.yunqimc.sentinel.api.json.SentinelGson.compact().toJson(java.util.Map.of("quarantines",
                java.util.Map.of(player.uuid(), legacy, other.uuid(), manual)));
        java.nio.file.Files.writeString(dir.resolve(LocalGovernanceStore.STATE_FILE), json);
        for (int i = 0; i < 2; i++) {
            try (var store = new LocalGovernanceStore(dir)) {
                store.bindLocalServer("here");
                store.reconcilePolicy(player, "L3_WATCHLIST", now);
                assertTrue(store.activeFor(player).isEmpty());
                assertEquals(manual, store.activeFor(other).orElseThrow());
                assertEquals(1, store.recoveryAudit().size());
            }
        }
    }

    @Test void snapshotsRequireRemainingLiveLocalDeny() {
        try (var store = new LocalGovernanceStore(dir)) {
            store.bindLocalServer("here");
            var deny = EnforcementAction.TEMP_BAN;
            store.savePunishment(event("ban1", "here", deny, false, now + 300));
            store.savePunishment(event("ban2", "here", deny, false, now + 600));
            store.recordBannedAccount(new LocalGovernanceStore.BannedAccountSnapshot(player, "token", "", 0,
                    "", 0, "", WantedLevel.L3_WATCHLIST, now, "review"));
            store.mergeSyncedPunishment(event("ban1", "here", deny, true, now + 300));
            assertEquals(1, store.recentBannedAccounts().size());
            store.expireRestrictions(now + 600);
            assertTrue(store.recentBannedAccounts().isEmpty());
        }
    }

    @Test void onlyTargetActionsOrCausalAttributionCount() {
        assertFalse(SentinelPluginRuntime.targetTelemetry(player, "mojang:other", null, ForensicAction.BLOCK_BREAK));
        assertFalse(SentinelPluginRuntime.targetTelemetry(player, player.canonicalKey(), null, ForensicAction.PLAYER_JOIN));
        assertTrue(SentinelPluginRuntime.targetTelemetry(player, "entity:tnt", player.canonicalKey(), ForensicAction.EXPLOSION));
        assertTrue(SentinelPluginRuntime.targetTelemetry(player, player.canonicalKey(), null, ForensicAction.BLOCK_BREAK));
    }

    @Test void evasionAloneCannotRestrictButCorroboratedRiskCan() {
        var weak = new RiskProfile(player, 0, 90, 0, 0, 90, 0, WantedLevel.L3_WATCHLIST, 0, 0, now, java.util.List.of());
        var strong = new RiskProfile(player, 0, 90, 90, 0, 0, 0, WantedLevel.L4_WANTED, 3, 3, now, java.util.List.of());
        for (var action : java.util.List.of(EnforcementAction.SOFT_QUARANTINE, EnforcementAction.DENY_JOIN, EnforcementAction.TEMP_BAN)) {
            assertEquals(EnforcementAction.STAFF_ALERT, SentinelPluginRuntime.supportedAction(weak, action));
            assertEquals(action, SentinelPluginRuntime.supportedAction(strong, action));
        }
    }

    @Test void syncUsesObservationWindowNotOriginalIssueTime() {
        assertEquals(now - 5, SentinelPluginRuntime.syncCursor(now - 100, now, 1));
        assertEquals(now - 100, SentinelPluginRuntime.syncCursor(now - 100, now, 100));
        assertEquals(now - 100, SentinelPluginRuntime.syncCursor(now - 100, now, 0));
    }
}