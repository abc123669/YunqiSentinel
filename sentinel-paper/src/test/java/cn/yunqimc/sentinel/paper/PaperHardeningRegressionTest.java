package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.EvidenceTier;
import cn.yunqimc.sentinel.api.model.FederationReport;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression test suite covering P0 #2, P1 #5, P1 #6, P1 #7, P1 #13, and live Paper 1.21.11 E2E UX fixes.
 */
final class PaperHardeningRegressionTest {
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    // -------------------------------------------------------------------------
    // P0 #2: Local-only punishment enforcement & foreign punishment transparency
    // -------------------------------------------------------------------------

    @Test
    void foreignPunishmentNeverTriggersLocalDenyJoinAndIsSurfacedInRisk(@TempDir Path tempDir) {
        String sharedUuid = "11111111-1111-4111-8111-111111111111";
        PlayerIdentity mojangAlice = PlayerIdentity.online(sharedUuid, "Alice");
        PlayerIdentity offlineAliceLocal = PlayerIdentity.offline("srv_local", sharedUuid, "Alice");
        long now = Instant.now().getEpochSecond();

        try (LocalGovernanceStore store = new LocalGovernanceStore(tempDir)) {
            // Foreign server issues DENY_JOIN on Mojang Alice
            PunishmentSyncEvent foreignBan = new PunishmentSyncEvent(
                    "pun_foreign_001", "srv_other", "cluster_other",
                    mojangAlice, EnforcementAction.DENY_JOIN,
                    "<click:run_command:/op evil>Foreign grief ban</click>",
                    "abcd1234", now, null, false, null, "sig"
            );
            store.savePunishment(foreignBan);

            // Local pre-login check MUST NEVER kick Alice based on srv_other's raw PunishmentSyncEvent!
            assertTrue(
                    store.findActiveDenyPunishment(mojangAlice.canonicalKey(), "srv_local").isEmpty(),
                    "Foreign server raw PunishmentSyncEvent must NEVER trigger local auto-kick!"
            );

            // Foreign punishment IS surfaced transparently via findActiveForeignPunishments & /ys risk
            List<PunishmentSyncEvent> foreigns = store.findActiveForeignPunishments(mojangAlice.canonicalKey(), "srv_local");
            assertEquals(1, foreigns.size());
            assertEquals("pun_foreign_001", foreigns.get(0).eventId());

            RiskProfile cleanProfile = new RiskProfile(
                    mojangAlice, 80.0, 0.0, 0.0, 0.0, 0.0, 0.0,
                    WantedLevel.L0_CLEAN, 0, 0, now, List.of("Clean locally")
            );
            Messages msgs = new Messages(true);
            Component riskMsg = msgs.formatRiskProfile(cleanProfile, EnforcementAction.NONE, "LOCAL", false, foreigns);
            assertNoClickEventsRecursively(riskMsg);
            String plain = PLAIN.serialize(riskMsg);
            assertTrue(plain.contains("srv_other"), "Foreign server ID must be surfaced in /ys risk");
            assertTrue(plain.contains("DENY_JOIN"), "Foreign action must be surfaced in /ys risk");

            // Local server issues DENY_JOIN on OFFLINE_LOCAL Alice with the SAME UUID:
            PunishmentSyncEvent localOfflineBan = new PunishmentSyncEvent(
                    "pun_local_002", "srv_local", "cluster_local",
                    offlineAliceLocal, EnforcementAction.DENY_JOIN,
                    "Local offline grief", "ef5678", now, null, false, null, "sig2"
            );
            store.savePunishment(localOfflineBan);

            // Strict canonicalKey() isolation: MOJANG_ONLINE Alice must NOT match OFFLINE_LOCAL punishment!
            assertTrue(
                    store.findActiveDenyPunishment(mojangAlice.canonicalKey(), "srv_local").isEmpty(),
                    "Namespace isolation: MOJANG_ONLINE must not collide with OFFLINE_LOCAL punishment"
            );
            // Exact canonicalKey() + localServerKeyId match MUST enforce!
            Optional<PunishmentSyncEvent> matched = store.findActiveDenyPunishment(offlineAliceLocal.canonicalKey(), "srv_local");
            assertTrue(matched.isPresent());
            assertEquals("pun_local_002", matched.get().eventId());
        }
    }

    // -------------------------------------------------------------------------
    // P1 #5: Hybrid Risk Merge Priority (WantedLevel compared BEFORE dynamicRisk)
    // -------------------------------------------------------------------------

    @Test
    void hybridRiskMergePrioritizesHigherHubWantedLevelOverHigherLocalRiskAtL2() {
        PlayerIdentity target = PlayerIdentity.online("22222222-2222-4222-8222-222222222222", "CrossServerGriefer");
        long now = Instant.now().getEpochSecond();

        // Single-server local risk is capped at L2_CAUTION even with high numeric dynamicRisk (95.0)
        RiskProfile localL2HighRisk = new RiskProfile(
                target, 40.0, 95.0, 0.0, 95.0, 0.0, 0.0,
                WantedLevel.L2_CAUTION, 3, 1, now, List.of("Local strikes capped at L2")
        );
        // Hub multi-cluster quorum verdict is L4_WANTED with lower numeric dynamicRisk (72.0)
        RiskProfile hubL4 = new RiskProfile(
                target, 30.0, 72.0, 72.0, 0.0, 0.0, 0.0,
                WantedLevel.L4_WANTED, 4, 3, now, List.of("3 independent clusters confirmed")
        );

        SentinelPluginRuntime.MergedRisk mergedL4 = SentinelPluginRuntime.mergeRiskProfiles(localL2HighRisk, hubL4);
        assertEquals(WantedLevel.L4_WANTED, mergedL4.profile().wantedLevel(),
                "Hub L4_WANTED must NEVER be dropped by a higher numeric local risk score at L2!");
        assertEquals("FEDERATED", mergedL4.sourceTag());

        // Hub L5_CRITICAL_THREAT also wins over local L2
        RiskProfile hubL5 = new RiskProfile(
                target, 10.0, 80.0, 80.0, 0.0, 0.0, 0.0,
                WantedLevel.L5_CRITICAL_THREAT, 6, 4, now, List.of("Critical network threat")
        );
        SentinelPluginRuntime.MergedRisk mergedL5 = SentinelPluginRuntime.mergeRiskProfiles(localL2HighRisk, hubL5);
        assertEquals(WantedLevel.L5_CRITICAL_THREAT, mergedL5.profile().wantedLevel());
        assertEquals("FEDERATED", mergedL5.sourceTag());

        // Equal WantedLevel: higher dynamicRisk wins
        RiskProfile hubL2LowerRisk = new RiskProfile(
                target, 50.0, 50.0, 50.0, 0.0, 0.0, 0.0,
                WantedLevel.L2_CAUTION, 1, 1, now, List.of("Hub L2")
        );
        SentinelPluginRuntime.MergedRisk mergedEqualLocalWins = SentinelPluginRuntime.mergeRiskProfiles(localL2HighRisk, hubL2LowerRisk);
        assertEquals(95.0, mergedEqualLocalWins.profile().dynamicRisk());
        assertEquals("HYBRID(LOCAL+HUB)", mergedEqualLocalWins.sourceTag());

        RiskProfile hubL2HigherRisk = new RiskProfile(
                target, 30.0, 96.0, 96.0, 0.0, 0.0, 0.0,
                WantedLevel.L2_CAUTION, 2, 1, now, List.of("Hub L2 higher")
        );
        SentinelPluginRuntime.MergedRisk mergedEqualHubWins = SentinelPluginRuntime.mergeRiskProfiles(localL2HighRisk, hubL2HigherRisk);
        assertEquals(96.0, mergedEqualHubWins.profile().dynamicRisk());
        assertEquals("FEDERATED", mergedEqualHubWins.sourceTag());

        // Null Hub profile stays LOCAL
        SentinelPluginRuntime.MergedRisk localOnly = SentinelPluginRuntime.mergeRiskProfiles(localL2HighRisk, null);
        assertEquals("LOCAL", localOnly.sourceTag());
        assertEquals(localL2HighRisk, localOnly.profile());
    }

    // -------------------------------------------------------------------------
    // P1 #6: Async debounced LocalGovernanceStore + Hub serverName adoption
    // -------------------------------------------------------------------------

    @Test
    void localGovernanceStorePersistsOnCloseAndAdoptsHubServerNameProperly(@TempDir Path tempDir) {
        PlayerIdentity griefer = PlayerIdentity.online("33333333-3333-4333-8333-333333333333", "Griefer");
        try (LocalGovernanceStore store = new LocalGovernanceStore(tempDir)) {
            store.setQuarantine(griefer, "Test async debounce", "SYSTEM", false, 600L);
            assertTrue(store.activeQuarantine(griefer.uuid()).isPresent());
        }
        // Re-open from disk after close() synchronous flush
        try (LocalGovernanceStore reloaded = new LocalGovernanceStore(tempDir)) {
            assertTrue(reloaded.activeQuarantine(griefer.uuid()).isPresent(),
                    "State must be durably flushed on close()/saveNow()");
        }

        // Hub serverName adoption when blank or default "MyMinecraftServer"
        assertEquals("Yunqi Survival", SentinelConfig.resolveAdoptedServerName("MyMinecraftServer", "Yunqi Survival"));
        assertEquals("Yunqi Survival", SentinelConfig.resolveAdoptedServerName("", "Yunqi Survival"));
        assertEquals("Yunqi Survival", SentinelConfig.resolveAdoptedServerName(null, "Yunqi Survival"));
        assertEquals("CustomOwnerRealm", SentinelConfig.resolveAdoptedServerName("CustomOwnerRealm", "Yunqi Survival"));

        // Immutable in-memory join snapshot helper
        InputStream in = getClass().getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(in);
        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
        SentinelConfig base = SentinelConfig.load(yaml);
        SentinelConfig joined = base.withFederationJoined("http://127.0.0.1:18080", "pubB64", "cluster-1", "Yunqi Survival");
        assertTrue(joined.federation().enabled());
        assertEquals(ConsentTier.TIER_2_VERIFIED_EVIDENCE, joined.federation().effectiveConsentTier());
        assertEquals("Yunqi Survival", joined.serverName());
        assertEquals("cluster-1", joined.operatorClusterId());
        assertEquals("", joined.federation().enrollmentToken());
    }

    // -------------------------------------------------------------------------
    // P1 #7: Strict Appeal Validation (no fake PENDING appeals!)
    // -------------------------------------------------------------------------

    @Test
    void strictAppealValidationRejectsUnknownReportsWrongTokensAndReachableHubRejections(@TempDir Path tempDir) {
        PlayerIdentity reporter = PlayerIdentity.online("44444444-4444-4444-8444-444444444444", "Reporter");
        PlayerIdentity target = PlayerIdentity.online("55555555-5555-4555-8555-555555555555", "Accused");
        long now = Instant.now().getEpochSecond();

        try (LocalGovernanceStore store = new LocalGovernanceStore(tempDir)) {
            // 1. Standalone with unknown reportId MUST return empty & never create fake PENDING appeal
            Optional<AppealCase> unknownStandalone = SentinelPluginRuntime.submitAppealWithDependencies(
                    "rep_does_not_exist", "FAKE-TOKEN-1234", target, "Let me in",
                    false, Optional::empty, () -> false, store, "srv_1", "cluster_1"
            );
            assertTrue(unknownStandalone.isEmpty(), "Unknown reportId must NEVER create a fake PENDING appeal");
            assertTrue(store.listAppeals(10).isEmpty());

            // Save a real local report with token "GOOD-1234-TOKN"
            FederationReport realReport = new FederationReport(
                    "rep_valid_001", "srv_1", "cluster_1", reporter, target, false,
                    IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                    "Griefed spawn", "bnd_1", "sha_1", ReportStatus.OPEN, now, now, 1
            );
            store.saveReport(realReport, "GOOD-1234-TOKN", "ACCEPTED");

            // 2. Wrong appeal token MUST be rejected
            Optional<AppealCase> wrongToken = SentinelPluginRuntime.submitAppealWithDependencies(
                    "rep_valid_001", "WRONG-0000-TOKN", target, "Wrong token",
                    false, Optional::empty, () -> false, store, "srv_1", "cluster_1"
            );
            assertTrue(wrongToken.isEmpty(), "Mismatched appealToken must be rejected");
            assertTrue(store.listAppeals(10).isEmpty());

            // 3. Hub enabled + Hub rejected (4xx) while Hub IS reachable -> MUST NOT fall back locally!
            AtomicBoolean healthChecked = new AtomicBoolean(false);
            Optional<AppealCase> hubRejected = SentinelPluginRuntime.submitAppealWithDependencies(
                    "rep_valid_001", "GOOD-1234-TOKN", target, "Hub rejected this",
                    true,
                    Optional::empty,
                    () -> {
                        healthChecked.set(true);
                        return true; // Hub IS reachable -> rejection was authoritative 4xx!
                    },
                    store, "srv_1", "cluster_1"
            );
            assertTrue(healthChecked.get());
            assertTrue(hubRejected.isEmpty(), "Must NOT fall back locally when Hub is reachable and rejected appeal");
            assertTrue(store.listAppeals(10).isEmpty());

            // 4. Hub enabled + Hub UNREACHABLE/5xx + unknown reportId -> still rejected!
            Optional<AppealCase> hubDownUnknown = SentinelPluginRuntime.submitAppealWithDependencies(
                    "rep_unknown_999", "GOOD-1234-TOKN", target, "Hub down fake report",
                    true, Optional::empty, () -> false, store, "srv_1", "cluster_1"
            );
            assertTrue(hubDownUnknown.isEmpty(), "Even when Hub is down, unknown reportId must be rejected");

            // 5. Hub enabled + Hub UNREACHABLE/5xx + valid local report & matching token -> succeeds!
            Optional<AppealCase> hubDownValid = SentinelPluginRuntime.submitAppealWithDependencies(
                    "rep_valid_001", "GOOD-1234-TOKN", target, "I was falsely flagged",
                    true, Optional::empty, () -> false, store, "srv_1", "cluster_1"
            );
            assertTrue(hubDownValid.isPresent(), "Valid local report + matching token should succeed when Hub is unreachable");
            assertEquals("PENDING", hubDownValid.get().status());
            assertEquals("rep_valid_001", hubDownValid.get().reportId());
            assertEquals(ReportStatus.APPEALED, store.findReport("rep_valid_001").orElseThrow().report().status());
        }
    }

    // -------------------------------------------------------------------------
    // P1 #13: 15-second /report cooldown (exempting staff)
    // -------------------------------------------------------------------------

    @Test
    void reportCooldownEnforces15SecondsAndExemptsStaff() {
        AtomicLong nowMs = new AtomicLong(1_700_000_000_000L);
        Clock fakeClock = new Clock() {
            @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(nowMs.get()); }
        };
        SentinelPluginRuntime.ReportCooldownTracker tracker =
                new SentinelPluginRuntime.ReportCooldownTracker(SentinelPluginRuntime.REPORT_COOLDOWN_MS, fakeClock);

        UUID regularPlayer = UUID.randomUUID();
        UUID staffMember = UUID.randomUUID();

        // First report allowed
        assertEquals(0L, tracker.tryAcquireRemainingSeconds(regularPlayer, false));

        // 3 seconds later -> blocked with 12s remaining
        nowMs.addAndGet(3_000L);
        assertEquals(12L, tracker.tryAcquireRemainingSeconds(regularPlayer, false));

        // Staff is always exempt
        assertEquals(0L, tracker.tryAcquireRemainingSeconds(staffMember, true));
        assertEquals(0L, tracker.tryAcquireRemainingSeconds(staffMember, true));

        // After 15 seconds total -> allowed again
        nowMs.addAndGet(12_000L);
        assertEquals(0L, tracker.tryAcquireRemainingSeconds(regularPlayer, false));
    }

    // -------------------------------------------------------------------------
    // Live Paper 1.21.11 E2E UX: Explicit UUID recognition & privileged simulate
    // -------------------------------------------------------------------------

    @Test
    void explicitUuidResolutionRecognizesMojangV4BedrockAndOfflineUuids() {
        String mojangV4 = "66666666-6666-4666-8666-666666666666";
        Optional<PlayerIdentity> onlineDashed = SentinelPluginRuntime.parseExplicitUuid(mojangV4, "srv_local", u -> "Notch");
        assertTrue(onlineDashed.isPresent());
        assertEquals(IdentityNamespace.MOJANG_ONLINE, onlineDashed.get().namespace());
        assertTrue(onlineDashed.get().isFederatable());
        assertEquals("Notch", onlineDashed.get().username());

        String mojangV4Undashed = "66666666666646668666666666666666";
        Optional<PlayerIdentity> onlineUndashed = SentinelPluginRuntime.parseExplicitUuid(mojangV4Undashed, "srv_local", null);
        assertTrue(onlineUndashed.isPresent());
        assertEquals(IdentityNamespace.MOJANG_ONLINE, onlineUndashed.get().namespace());
        assertEquals(mojangV4, onlineUndashed.get().uuid());

        String floodgateBedrock = "00000000-0000-0000-0009-01f123456789";
        Optional<PlayerIdentity> bedrock = SentinelPluginRuntime.parseExplicitUuid(floodgateBedrock, "srv_local", u -> ".BedrockUser");
        assertTrue(bedrock.isPresent());
        assertEquals(IdentityNamespace.BEDROCK_XUID, bedrock.get().namespace());

        UUID offlineV3 = UUID.nameUUIDFromBytes("OfflinePlayer:Alex".getBytes(StandardCharsets.UTF_8));
        Optional<PlayerIdentity> offline = SentinelPluginRuntime.parseExplicitUuid(offlineV3.toString(), "srv_local", u -> "Alex");
        assertTrue(offline.isPresent());
        assertEquals(IdentityNamespace.OFFLINE_LOCAL, offline.get().namespace());
        assertFalse(offline.get().isFederatable());

        // Plain username is NOT an explicit UUID
        assertTrue(SentinelPluginRuntime.parseExplicitUuid("RegularPlayer", "srv_local", null).isEmpty());
    }

    @Test
    void simulateCommandParsesOptionalPrivilegedFlag() {
        YsCommand.SimulateRequest req1 = YsCommand.parseSimulateArgs(
                new String[]{"simulate", "tnt", "RogueAdmin", "30", "privileged"}
        ).orElseThrow();
        assertEquals(AnomalyShieldService.SimulationType.TNT, req1.type());
        assertEquals("RogueAdmin", req1.actorName());
        assertEquals(30, req1.count());
        assertEquals(Boolean.TRUE, req1.explicitPrivileged());

        YsCommand.SimulateRequest req2 = YsCommand.parseSimulateArgs(
                new String[]{"simulate", "npc", "LagAdmin", "25", "admin"}
        ).orElseThrow();
        assertEquals(AnomalyShieldService.SimulationType.NPC, req2.type());
        assertEquals(Boolean.TRUE, req2.explicitPrivileged());

        YsCommand.SimulateRequest reqOmittedCount = YsCommand.parseSimulateArgs(
                new String[]{"simulate", "tnt", "RogueOp", "privileged"}
        ).orElseThrow();
        assertEquals(25, reqOmittedCount.count());
        assertEquals(Boolean.TRUE, reqOmittedCount.explicitPrivileged());

        YsCommand.SimulateRequest reqDefault = YsCommand.parseSimulateArgs(
                new String[]{"simulate", "tnt", "NormalPlayer", "20"}
        ).orElseThrow();
        assertEquals(20, reqDefault.count());
        assertNull(reqDefault.explicitPrivileged());
    }

    // -------------------------------------------------------------------------
    // Bug A: Cross-player punishment bundleSha256 isolation
    // -------------------------------------------------------------------------

    @Test
    void punishmentBundleLinkageOnlyAttachesMatchingMostRecentTargetReport(@TempDir Path tempDir) {
        PlayerIdentity reporter = PlayerIdentity.online("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "Reporter");
        PlayerIdentity playerA = PlayerIdentity.online("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "PlayerA");
        PlayerIdentity playerB = PlayerIdentity.online("cccccccc-cccc-4ccc-8ccc-cccccccccccc", "PlayerB");
        PlayerIdentity offlinePlayerB = PlayerIdentity.offline("srv_1", playerB.uuid(), "PlayerB");
        long now = Instant.now().getEpochSecond();

        try (LocalGovernanceStore store = new LocalGovernanceStore(tempDir)) {
            // 1. No reports exist (even if prevServerBundleSha256 was updated by an anomaly alert) -> ""
            store.updatePrevServerBundleSha256("f".repeat(64));
            assertEquals("", SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerA),
                    "Must NOT fall back to server-wide prevServerBundleSha256 when no report exists");

            // 2. Most recent local report belongs to Player B -> punishing Player A MUST pass ""
            String shaB = "b".repeat(64);
            FederationReport reportB = new FederationReport(
                    "rep_player_b", "srv_1", "cluster_1", reporter, playerB, false,
                    IncidentCategory.GRIEF_MASS_DESTRUCTION, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                    "Player B griefed", "bnd_b", shaB, ReportStatus.OPEN, now, now, 1
            );
            store.saveReport(reportB, "TOKN-BBBB-1111", "ACCEPTED");
            store.updatePrevServerBundleSha256(shaB);

            assertEquals("", SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerA),
                    "Punishing Player A must NEVER inherit Player B's bundleSha256");
            assertEquals(shaB, SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerB),
                    "Punishing Player B should attach Player B's matching most recent report bundleSha256");

            // 3. Namespace isolation: OFFLINE_LOCAL with same UUID as MOJANG_ONLINE Player B must NOT match
            assertEquals("", SentinelPluginRuntime.resolveLinkedBundleSha256(store, offlinePlayerB),
                    "canonicalKey() mismatch across IdentityNamespace must return empty bundleSha256");

            // 4. Overturned/rejected report must NOT be attached to a new punishment
            store.updateLocalReportStatus("rep_player_b", ReportStatus.OVERTURNED, "srv_1", "cluster_1");
            assertEquals("", SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerB),
                    "Overturned report bundleSha256 must not be linked to subsequent punishments");

            // 5. New report for Player A attaches to Player A only, not Player B
            String shaA = "a".repeat(64);
            FederationReport reportA = new FederationReport(
                    "rep_player_a", "srv_1", "cluster_1", reporter, playerA, false,
                    IncidentCategory.TNT_ABUSE, Severity.SEVERE, EvidenceTier.E1_TELEMETRY,
                    "Player A TNT", "bnd_a", shaA, ReportStatus.OPEN, now + 1, now + 1, 1
            );
            store.saveReport(reportA, "TOKN-AAAA-2222", "ACCEPTED");
            store.updatePrevServerBundleSha256(shaA);

            assertEquals(shaA, SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerA));
            assertEquals("", SentinelPluginRuntime.resolveLinkedBundleSha256(store, playerB));
        }
    }

    private static void assertNoClickEventsRecursively(Component component) {
        assertNull(component.clickEvent(), "Untrusted text must NEVER produce a ClickEvent: " + component);
        for (Component child : component.children()) {
            assertNoClickEventsRecursively(child);
        }
    }
}
