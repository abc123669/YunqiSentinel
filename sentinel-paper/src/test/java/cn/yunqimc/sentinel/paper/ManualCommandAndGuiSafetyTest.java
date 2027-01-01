package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.Severity;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.event.inventory.ClickType;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** No Bukkit server, global mock state, filesystem, sleeps, or network required. */
class ManualCommandAndGuiSafetyTest {
    private final UUID operator = UUID.randomUUID();
    private final UUID targetId = UUID.randomUUID();
    private final PlayerIdentity target = PlayerIdentity.online(targetId.toString(), "PlayerOne");
    private final YsCommand.Confirmations pending = new YsCommand.Confirmations();
    private final YsCommand.ManualRequest request = new YsCommand.ManualRequest(
            target.username(), target, EnforcementAction.SOFT_QUARANTINE, "复核容器记录", true);

    @Test void moderationRequiresBothPermissions() {
        assertFalse(YsCommand.canModerate(false, false));
        assertFalse(YsCommand.canModerate(true, false));
        assertFalse(YsCommand.canModerate(false, true));
        assertTrue(YsCommand.canModerate(true, true));
    }

    @Test void previewBindsActorTargetModeActionReasonAndExpiryOnce() {
        String token = pending.preview(operator, request, 0);
        assertNull(pending.take(UUID.randomUUID(), token, 1));
        assertEquals(request, pending.take(operator, token, YsCommand.CONFIRM_NANOS - 1));
        assertNull(pending.take(operator, token, YsCommand.CONFIRM_NANOS - 1));
        String stale = pending.preview(operator, request, 0);
        assertNull(pending.take(operator, stale, YsCommand.CONFIRM_NANOS));
        String future = pending.preview(operator, request, 10);
        assertNull(pending.take(operator, future, 9));
    }

    @Test void newPreviewAndReleaseInvalidateEarlierRequests() {
        String old = pending.preview(operator, request, 0);
        var replacement = new YsCommand.ManualRequest("Other", PlayerIdentity.online(UUID.randomUUID().toString(), "Other"),
                EnforcementAction.DENY_JOIN, "复核另一项记录", false);
        pending.preview(operator, replacement, 1);
        assertNull(pending.take(operator, old, 2));
        String local = pending.preview(operator, request, 3);
        Object console = new Object();
        String other = pending.preview(console, replacement, 3);
        pending.cancelTarget(target.uuid());
        assertNull(pending.take(operator, local, 4));
        assertEquals(replacement, pending.take(console, other, 4));
        for (String alias : List.of("off", "CLEAR", "Remove")) assertTrue(YsCommand.release(alias));
        assertFalse(YsCommand.release("of"));
    }

    @Test void onlyDocumentedActionsAreAcceptedAndDurationsAreFinite() {
        for (EnforcementAction action : EnforcementAction.values()) {
            if (List.of("TEMP_BAN", "DENY_JOIN", "SOFT_QUARANTINE", "STAFF_ALERT").contains(action.name())) {
                assertEquals(action, YsCommand.manualAction(action.name()));
                var req = new YsCommand.ManualRequest("PlayerOne", target, action, "review event", false);
                assertEquals(action == EnforcementAction.SOFT_QUARANTINE ? 300L : 3600L, req.seconds());
            } else assertNull(YsCommand.manualAction(action.name()));
        }
        assertEquals(300L, request.seconds());
        assertNull(YsCommand.manualAction("ban"));
    }

    @Test void rejectsSelfUnknownIdsAndEmptyOrMisleadingReasons() {
        assertFalse(YsCommand.otherPlayer(targetId, target));
        assertFalse(YsCommand.otherPlayer(operator, null));
        assertFalse(YsCommand.otherPlayer(operator, PlayerIdentity.online(new UUID(0, 0).toString(), "Unknown")));
        assertTrue(YsCommand.otherPlayer(operator, target));
        assertEquals(targetId, YsCommand.explicitId(target.uuid().replace("-", "")));
        assertNull(YsCommand.explicitId("1-2-3-4-5"));
        assertTrue(YsCommand.playerName(".Bedrock_1"));
        for (String raw : List.of("", "@a", "player name", "a/b", "a\nb", "*")) assertFalse(YsCommand.playerName(raw));
        for (String reason : List.of("", "  ", "...", "§khidden", "a\nb", "a\u202eb", "a".repeat(257))) {
            assertFalse(YsCommand.validReason(reason));
        }
        assertTrue(YsCommand.validReason("请核对 12:30 的容器交互"));
    }

    @Test void menuIgnoresNonStandardClicksAndDoesNotReconfirmAppealsOrClosedCases() {
        for (ClickType click : ClickType.values()) {
            assertEquals(click == ClickType.LEFT || click == ClickType.RIGHT, SentinelGuiManager.ordinaryClick(click));
        }
        for (ReportStatus status : ReportStatus.values()) {
            assertEquals(status == ReportStatus.OPEN || status == ReportStatus.UNDER_REVIEW
                            || status == ReportStatus.ESCALATED_STEWARD,
                    SentinelGuiManager.canConfirm(status, request.reason(), operator, target));
        }
        assertFalse(SentinelGuiManager.canConfirm(ReportStatus.OPEN, "", operator, target));
        assertFalse(SentinelGuiManager.canConfirm(ReportStatus.OPEN, request.reason(), targetId, target));
    }

    @Test void alertsOnlySuggestReasonEntryAndNeverTargetSyntheticActors() {
        var synthetic = YsCommand.simulationActor("local", target.username());
        assertNotEquals(target.uuid(), synthetic.uuid());
        assertFalse(synthetic.isFederatable());
        for (boolean zh : List.of(true, false)) {
            var messages = new Messages(zh);
            for (PlayerIdentity actor : List.of(target, synthetic)) {
                var alert = new AnomalyAlert("alert", "local", actor, true, IncidentCategory.TNT_ABUSE,
                        Severity.MODERATE, 1, 1, 50, "world", 1, 2, 3, false, "observed", 1);
                String notice = PlainTextComponentSerializer.plainText().serialize(messages.formatAnomalyAlert(alert, ""));
                assertTrue(notice.contains(zh ? "待复核" : "review required"));
                assertFalse(notice.contains("恶意"));
                var actions = clicks(messages.formatAnomalyAlert(alert, ""))
                        .filter(c -> c.value().startsWith("/ys quarantine")).toList();
                if (actor == synthetic) assertTrue(actions.isEmpty());
                else assertEquals(List.of(ClickEvent.suggestCommand("/ys quarantine " + targetId + " on ")), actions);
            }
            Component screen = messages.formatDenyJoinScreen("local", null, "review", "", "pun_1", "appeal");
            String plain = PlainTextComponentSerializer.plainText().serialize(screen);
            assertFalse(plain.contains("L4_WANTED"));
            assertTrue(plain.contains("pun_1") && plain.contains("appeal"));
        }
    }

    private static Stream<ClickEvent> clicks(Component component) {
        return Stream.concat(Stream.ofNullable(component.clickEvent()),
                component.children().stream().flatMap(ManualCommandAndGuiSafetyTest::clicks));
    }
}
