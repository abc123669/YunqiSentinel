package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.AnomalyAlert;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.Severity;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.forensics.SuspectSummary;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.minimessage.tag.resolver.Placeholder;
import net.kyori.adventure.text.minimessage.tag.resolver.TagResolver;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Bilingual ({@code zh_CN} &amp; {@code en_US}) Adventure MiniMessage renderer.
 *
 * <p>Security invariant: ALL untrusted strings (usernames, reasons, IP/ASN orgs, commands,
 * report IDs, tokens, world names) MUST be interpolated strictly through
 * {@link Placeholder#unparsed(String, String)} so malicious MiniMessage tags (such as
 * {@code <click:run_command:/op evil>}) are rendered strictly as inert literal text.
 */
public final class Messages {
    public static final MiniMessage MM = MiniMessage.miniMessage();
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private static final String PREFIX_STR = "<gradient:#22d3ee:#3b82f6><bold>YunqiSentinel</bold></gradient> <dark_gray>»</dark_gray> ";

    private final boolean zh;

    public Messages(boolean chinese) {
        this.zh = chinese;
    }

    public Messages(SentinelConfig config) {
        this(config == null || config.isChinese());
    }

    public boolean isChinese() {
        return zh;
    }

    public String tr(String zhText, String enText) {
        return zh ? zhText : enText;
    }

    public Component parse(String template, TagResolver... resolvers) {
        return MM.deserialize(template, resolvers);
    }

    public Component prefixed(String template, TagResolver... resolvers) {
        return MM.deserialize(PREFIX_STR + template, resolvers);
    }

    public static TagResolver unparsed(String key, Object value) {
        return Placeholder.unparsed(key, value == null ? "" : String.valueOf(value));
    }

    public Component info(String zhTemplate, String enTemplate, TagResolver... resolvers) {
        return prefixed("<gray>" + tr(zhTemplate, enTemplate) + "</gray>", resolvers);
    }

    public Component success(String zhTemplate, String enTemplate, TagResolver... resolvers) {
        return prefixed("<green>" + tr(zhTemplate, enTemplate) + "</green>", resolvers);
    }

    public Component warn(String zhTemplate, String enTemplate, TagResolver... resolvers) {
        return prefixed("<yellow>" + tr(zhTemplate, enTemplate) + "</yellow>", resolvers);
    }

    public Component error(String zhTemplate, String enTemplate, TagResolver... resolvers) {
        return prefixed("<red>" + tr(zhTemplate, enTemplate) + "</red>", resolvers);
    }

    public Component noPermission() {
        return error("你没有权限执行此操作。", "You do not have permission to perform this action.");
    }

    public Component playerOnly() {
        return error("此命令仅限在线玩家使用。", "This command can only be used by an online player.");
    }

    public String labelActorKind(ActorKind kind) {
        if (kind == null) {
            return tr("未知来源", "Unknown");
        }
        return switch (kind) {
            case PLAYER -> tr("普通玩家", "Player");
            case ADMIN -> tr("管理员/特权", "Admin/Staff");
            case CONSOLE -> tr("控制台", "Console");
            case FAKE_PLAYER -> tr("假人/自动化", "Fake Player");
            case CONTRAPTION -> tr("机械装置", "Contraption");
            case SYSTEM -> tr("系统/环境", "System");
        };
    }

    public String labelCategory(IncidentCategory category) {
        if (category == null) {
            return tr("其他安全事件", "Other Security Incident");
        }
        return zh ? category.labelZh() : category.labelEn();
    }

    public String labelSeverity(Severity severity) {
        if (severity == null) {
            return tr("中度", "Moderate");
        }
        return zh ? severity.labelZh() : severity.labelEn();
    }

    public String labelReportStatus(ReportStatus status) {
        if (status == null) {
            return tr("待处理", "Open");
        }
        return switch (status) {
            case OPEN -> tr("待处理", "Open");
            case UNDER_REVIEW -> tr("复核中", "Under Review");
            case CONFIRMED -> tr("已确证", "Confirmed");
            case REJECTED -> tr("已驳回", "Rejected");
            case APPEALED -> tr("申诉复核中", "Appealed");
            case OVERTURNED -> tr("已翻案撤销", "Overturned");
            case ESCALATED_STEWARD -> tr("已升级独立治理员", "Escalated to Steward");
        };
    }

    public String labelAppealStatus(String status) {
        if (status == null || status.isBlank()) {
            return tr("待处理", "Pending");
        }
        return switch (status.trim().toUpperCase(Locale.ROOT)) {
            case "PENDING" -> tr("待独立复核", "Pending Review");
            case "UPHELD" -> tr("维持原判", "Upheld");
            case "OVERTURNED" -> tr("申诉通过(已撤销)", "Overturned");
            default -> status;
        };
    }

    public String labelDeliveryStatus(String status) {
        if (status == null || status.isBlank()) {
            return tr("本地已留证", "Local Only");
        }
        return switch (status.trim().toUpperCase(Locale.ROOT)) {
            case "LOCAL_ONLY", "LOCAL" -> tr("仅本服留证 (离线模式)", "Local Only");
            case "ACCEPTED" -> tr("已签名同步至联邦 Hub", "Synced to Federation Hub");
            case "SPOOLED_OFFLINE" -> tr("已本地暂存 (待联网自动同步)", "Spooled Offline (Auto-Sync Pending)");
            case "BLOCKED_BY_CONSENT" -> tr("仅本服留证 (当前隐私层级未上传)", "Local Only (Consent Tier)");
            case "REJECTED" -> tr("已本地留证 (Hub 暂未接收)", "Saved Locally (Hub Rejected)");
            default -> status;
        };
    }

    public String labelConsentTier(ConsentTier tier) {
        if (tier == null) {
            return ConsentTier.TIER_0_LOCAL_ONLY.name();
        }
        return tier.name() + " (" + (zh ? tier.labelZh() : tier.labelEn()) + ")";
    }

    public static IncidentCategory inferCategoryFromSuspect(SuspectSummary suspect) {
        if (suspect == null || suspect.actionBreakdown() == null || suspect.actionBreakdown().isEmpty()) {
            return IncidentCategory.GRIEF_MASS_DESTRUCTION;
        }
        Map<ForensicAction, Integer> bd = suspect.actionBreakdown();
        int tnt = bd.getOrDefault(ForensicAction.TNT_PRIME, 0) + bd.getOrDefault(ForensicAction.EXPLOSION, 0);
        int npc = bd.getOrDefault(ForensicAction.NPC_MANNEQUIN_SPAWN, 0);
        int theft = bd.getOrDefault(ForensicAction.CONTAINER_TAKE, 0);
        int adminCmd = bd.getOrDefault(ForensicAction.ADMIN_COMMAND, 0) + bd.getOrDefault(ForensicAction.PERMISSION_CHANGE, 0);
        int blocks = bd.getOrDefault(ForensicAction.BLOCK_BREAK, 0)
                + bd.getOrDefault(ForensicAction.FIRE_LAVA_PLACE, 0)
                + bd.getOrDefault(ForensicAction.BULK_EDIT, 0);

        if (suspect.actorKind() != null && suspect.actorKind().isPrivileged() && adminCmd > 0 && adminCmd >= blocks) {
            return IncidentCategory.ADMIN_POWER_ABUSE;
        }
        if (tnt > 0 && tnt >= blocks && tnt >= theft) {
            return IncidentCategory.TNT_ABUSE;
        }
        if (npc > 0 && npc >= blocks && npc >= theft) {
            return IncidentCategory.NPC_ENTITY_STORM;
        }
        if (theft > 0 && theft >= blocks) {
            return IncidentCategory.CONTAINER_THEFT;
        }
        return IncidentCategory.GRIEF_MASS_DESTRUCTION;
    }

    public Component formatReportHelp() {
        return parse(
                tr(
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel 安全举报指南</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "<gray>不需要提前截图！系统会自动附加本地 15–30 天 Ed25519 签名取证包：</gray>\n"
                                + "  <click:run_command:'/report'><aqua><underlined>/report</underlined></aqua></click> <gray>— 打开图形化举报中心（推荐）</gray>\n"
                                + "  <click:run_command:'/report here'><gold><underlined>/report here [半径] [天数]</underlined></gold></click> <gray>— 查看当前位置附近 15–30 天的相关记录</gray>\n"
                                + "  <click:suggest_command:'/report <玩家名> <详细原因>'><yellow>/report <玩家名> <原因...></yellow></click> <gray>— 直接举报指定玩家或管理员</gray>\n"
                                + "  <click:suggest_command:'/report appeal <案件号> <凭证> <申诉说明>'><green>/report appeal <案件号> <凭证> <说明></green></click> <gray>— 凭申诉凭证自助申诉</gray>\n"
                                + "<gold>公平保障：</gold><gray>举报 OP / 管理员 / 服主时会自动升级独立治理员复核，无法被本服单方压制。</gray>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>",
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel Report Guide</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "<gray>No screenshots needed! Local 15-30d Ed25519-signed forensic proof is attached automatically:</gray>\n"
                                + "  <click:run_command:'/report'><aqua><underlined>/report</underlined></aqua></click> <gray>— Open the native Report Center GUI (recommended)</gray>\n"
                                + "  <click:run_command:'/report here'><gold><underlined>/report here [radius] [days]</underlined></gold></click> <gray>— Investigate nearby grief/theft suspects over 15-30 days</gray>\n"
                                + "  <click:suggest_command:'/report <player> <reason>'><yellow>/report <player> <reason...></yellow></click> <gray>— Directly report a player or staff member</gray>\n"
                                + "  <click:suggest_command:'/report appeal <reportId> <token> <statement>'><green>/report appeal <id> <token> <statement></green></click> <gray>— Submit a self-service appeal</gray>\n"
                                + "<gold>Fair Governance:</gold> <gray>Reports against OP / Staff / Owners auto-escalate to independent Stewards.</gray>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>"
                )
        );
    }

    public Component formatAdminHelp() {
        return parse(
                tr(
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel 管理命令速查</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "  <click:run_command:'/ys'><aqua>/ys</aqua></click> <gray>— 打开图形化管理控制中心</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys wizard'><aqua>/ys wizard</aqua></click> <gray>— 交互配置向导</gray>\n"
                                + "  <click:run_command:'/ys doctor'><green>/ys doctor</green></click> <gray>— 全面自检诊断</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys intel status'><aqua>/ys intel</aqua></click> <gray>— 官方签名情报管理</gray>\n"
                                + "  <click:suggest_command:'/ys join <hubUrl> <token> '><gold>/ys join</gold></click> <gray>— 一键接入联盟 Hub</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys inspect 16 30'><yellow>/ys inspect [半径] [天数] [玩家]</yellow></click> <gray>— 空间取证检索</gray>\n"
                                + "  <click:suggest_command:'/ys risk '><yellow>/ys risk <玩家|UUID></yellow></click> <gray>— 查信誉/风险</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:suggest_command:'/ys ip '><yellow>/ys ip <IP|refresh></yellow></click> <gray>— 离线双栈 IP 情报</gray>\n"
                                + "  <gray>/ys quarantine 玩家 on 原因（5 分钟）或 off；手动处置需在 30 秒内确认。</gray>\n"
                                + "  <gray>处置与运维:</gray> <white>/ys report</white> | <white>/ys punish</white> | <white>/ys revoke</white> | <white>/ys quarantine</white> | <white>/ys brake</white> | <white>/ys purge</white> | <white>/ys simulate</white> | <white>/ys reload</white>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>",
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel Admin Reference</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "  <click:run_command:'/ys'><aqua>/ys</aqua></click> <gray>— Admin Control Center GUI</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys wizard'><aqua>/ys wizard</aqua></click> <gray>— Interactive Setup Wizard</gray>\n"
                                + "  <click:run_command:'/ys doctor'><green>/ys doctor</green></click> <gray>— Full Diagnostics</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys intel status'><aqua>/ys intel</aqua></click> <gray>— Official Signed Intel</gray>\n"
                                + "  <click:suggest_command:'/ys join <hubUrl> <token> '><gold>/ys join</gold></click> <gray>— 1-Command Hub Join</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:run_command:'/ys inspect 16 30'><yellow>/ys inspect [radius] [days] [actor]</yellow></click> <gray>— Spatial Forensics</gray>\n"
                                + "  <click:suggest_command:'/ys risk '><yellow>/ys risk <player|UUID></yellow></click> <gray>— Trust/Risk</gray>  <dark_gray>|</dark_gray>  "
                                + "<click:suggest_command:'/ys ip '><yellow>/ys ip <addr|refresh></yellow></click> <gray>— Offline IP Intel</gray>\n"
                                + "  <gray>/ys quarantine player on reason (5 minutes) or off; confirm manual actions within 30s.</gray>\n"
                                + "  <gray>Ops:</gray> <white>/ys report</white> | <white>/ys punish</white> | <white>/ys revoke</white> | <white>/ys quarantine</white> | <white>/ys brake</white> | <white>/ys purge</white> | <white>/ys simulate</white> | <white>/ys reload</white>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>"
                )
        );
    }

    /**
     * Renders a single untrusted-safe user report confirmation message (also used in unit tests
     * to guarantee MiniMessage tag injection resistance).
     */
    public Component formatReportSubmitted(
            String reportId,
            String targetName,
            String categoryLabel,
            String reason,
            String bundleSha256,
            String appealToken,
            String deliveryStatus,
            boolean privilegedTarget
    ) {
        String shortHash = bundleSha256 != null && bundleSha256.length() > 16
                ? bundleSha256.substring(0, 16) + "..."
                : (bundleSha256 == null ? "-" : bundleSha256);
        String privNote = privilegedTarget
                ? tr("\n<gold>⚠ 目标为特权账号（管理员/服主），案件已标记为独立治理员复核，无法被本服管理员单方压制。</gold>",
                     "\n<gold>⚠ Privileged target detected: case flagged for independent Steward review.</gold>")
                : "";
        return prefixed(
                tr(
                        "<green>举报已提交并生成 Ed25519 签名取证包！</green>\n"
                                + "<gray>案件编号:</gray> <aqua><id></aqua> <dark_gray>|</dark_gray> <gray>目标:</gray> <white><target></white> <dark_gray>|</dark_gray> <gray>类型:</gray> <yellow><cat></yellow>\n"
                                + "<gray>原因:</gray> <white><reason></white>\n"
                                + "<gray>证据哈希:</gray> <dark_aqua><hash></dark_aqua> <dark_gray>|</dark_gray> <gray>状态:</gray> <white><status></white>\n"
                                + "<gray>申诉凭证:</gray> <gold><token></gold>" + privNote,
                        "<green>Report submitted with Ed25519-signed evidence bundle!</green>\n"
                                + "<gray>Report ID:</gray> <aqua><id></aqua> <dark_gray>|</dark_gray> <gray>Target:</gray> <white><target></white> <dark_gray>|</dark_gray> <gray>Category:</gray> <yellow><cat></yellow>\n"
                                + "<gray>Reason:</gray> <white><reason></white>\n"
                                + "<gray>Bundle Hash:</gray> <dark_aqua><hash></dark_aqua> <dark_gray>|</dark_gray> <gray>Status:</gray> <white><status></white>\n"
                                + "<gray>Appeal Token:</gray> <gold><token></gold>" + privNote
                ),
                unparsed("id", reportId),
                unparsed("target", targetName),
                unparsed("cat", categoryLabel),
                unparsed("reason", reason),
                unparsed("hash", shortHash),
                unparsed("status", labelDeliveryStatus(deliveryStatus)),
                unparsed("token", appealToken == null || appealToken.isBlank() ? "N/A" : appealToken)
        );
    }

    /**
     * Renders the transparent Deny-Join kick screen showing exact Wanted Level, Bundle Hash,
     * and Appeal instructions so no player is ever silently black-boxed.
     */
    public Component formatDenyJoinScreen(
            String serverName,
            WantedLevel wantedLevel,
            String reason,
            String bundleSha256,
            String reportId,
            String appealHint
    ) {
        String shortHash = bundleSha256 != null && bundleSha256.length() > 20
                ? bundleSha256.substring(0, 20) + "..."
                : (bundleSha256 == null || bundleSha256.isBlank() ? "N/A" : bundleSha256);
        String wlText = wantedLevel == null ? tr("人工复核", "Manual review") : wantedLevel.name() + " (" + (zh ? wantedLevel.labelZh() : wantedLevel.labelEn()) + ")";
        return parse(
                tr(
                        "<gradient:#ef4444:#f97316><bold>YunqiSentinel 访问受限</bold></gradient>\n\n"
                                + "<gray>服务器:</gray> <white><server></white>\n"
                                + "<gray>复核信息:</gray> <red><level></red>\n"
                                + "<gray>拦截原因:</gray> <white><reason></white>\n"
                                + "<gray>关联案件 / 证据哈希:</gray> <aqua><report></aqua> <dark_gray>/</dark_gray> <dark_aqua><hash></dark_aqua>\n\n"
                                + "<yellow>如认为存在误判，您拥有完整申诉权利：</yellow>\n"
                                + "<gray><appeal></gray>",
                        "<gradient:#ef4444:#f97316><bold>YunqiSentinel Access Restricted</bold></gradient>\n\n"
                                + "<gray>Server:</gray> <white><server></white>\n"
                                + "<gray>Review:</gray> <red><level></red>\n"
                                + "<gray>Reason:</gray> <white><reason></white>\n"
                                + "<gray>Case / Bundle Hash:</gray> <aqua><report></aqua> <dark_gray>/</dark_gray> <dark_aqua><hash></dark_aqua>\n\n"
                                + "<yellow>If you believe this is an error, you may appeal transparently:</yellow>\n"
                                + "<gray><appeal></gray>"
                ),
                unparsed("server", serverName),
                unparsed("level", wlText),
                unparsed("reason", reason),
                unparsed("report", reportId == null || reportId.isBlank() ? "LOCAL-POLICY" : reportId),
                unparsed("hash", shortHash),
                unparsed("appeal", appealHint)
        );
    }

    /**
     * Renders the interactive clickable MiniMessage setup wizard for {@code /ys wizard}.
     */
    public Component formatSetupWizard(SentinelConfig config, String keyId) {
        ConsentTier activeTier = config.federation().effectiveConsentTier();
        boolean brakeOn = config.emergencyBrake().enabled();
        boolean intelOn = config.effectiveOfficialIntelEnabled();
        return parse(
                tr(
                        "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>\n"
                                + "<gradient:#22d3ee:#3b82f6><bold>YunqiSentinel 配置向导</bold></gradient> <dark_gray>(节点: <aqua><keyid></aqua>)</dark_gray>\n"
                                + "<gray>官方签名风险情报 (只读零上传):</gray> " + (intelOn ? "<green><bold>已开启</bold></green>" : "<gray>已关闭</gray>") + " "
                                + "<click:run_command:'/ys intel " + (intelOn ? "off" : "on") + "'><hover:show_text:'<gray>切换官方签名风险情报接收（无需邀请码，不上传玩家/服务器数据）</gray>'><aqua>[" + (intelOn ? "关闭官方情报" : "开启官方情报") + "]</aqua></hover></click>\n"
                                + "<gray>联邦上报隐私层级 (默认零上传):</gray> <yellow><tier></yellow>\n"
                                + "<gray>点击切换数据共享层级:</gray>\n"
                                + "  <click:run_command:'/ys wizard tier TIER_0_LOCAL_ONLY'><hover:show_text:'<green>完全离线，零外发数据包</green>'><aqua>[T0 仅本地]</aqua></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_1_READ_ONLY'><hover:show_text:'<yellow>仅向 Hub 查询风险档案与 STH</yellow>'><yellow>[T1 只读联防]</yellow></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_2_VERIFIED_EVIDENCE'><hover:show_text:'<green>需服主明确同意：共享 Ed25519 签名取证包</green>'><green>[T2 签名取证]</green></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_3_EVASION_TELEMETRY'><hover:show_text:'<gold>显式开启：仅发轮换 HMAC IP 令牌，绝不发原始 IP</gold>'><gold>[T3 规避遥测]</gold></hover></click>\n"
                                + "<gray>一键接入联盟 Hub:</gray> "
                                + "<click:suggest_command:'/ys join https://sentinel.yunqimc.cn <TOKEN> <CLUSTER>'><hover:show_text:'<gray>点击自动填充 /ys join 命令</gray>'><aqua><underlined>[点击填入 /ys join 命令]</underlined></aqua></hover></click>\n"
                                + "<gray>实验性紧急熔断 (默认关闭):</gray> " + (brakeOn ? "<red><bold>已启用</bold></red>" : "<green>已关闭(安全默认)</green>") + " "
                                + "<click:run_command:'/ys brake " + (brakeOn ? "off" : "on") + "'><hover:show_text:'<red>实验性功能：自动制止炸服/刷实体并临时软隔离行为人</red>'><gold>[" + (brakeOn ? "关闭熔断" : "开启实验熔断") + "]</gold></hover></click>\n"
                                + "<gray>快捷操作:</gray> "
                                + "<click:run_command:'/ys doctor'><green>[运行全面体检 /ys doctor]</green></click> "
                                + "<click:run_command:'/ys wizard lang en_US'><gray>[Switch to English]</gray></click>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>",
                        "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>\n"
                                + "<gradient:#22d3ee:#3b82f6><bold>YunqiSentinel Setup Wizard</bold></gradient> <dark_gray>(Node: <aqua><keyid></aqua>)</dark_gray>\n"
                                + "<gray>Official Signed Intel (Pull-Only, Zero Upload):</gray> " + (intelOn ? "<green><bold>ENABLED</bold></green>" : "<gray>DISABLED</gray>") + " "
                                + "<click:run_command:'/ys intel " + (intelOn ? "off" : "on") + "'><hover:show_text:'<gray>Toggle official Ed25519-signed risk intel feed (no invite code, zero player/server uploads)</gray>'><aqua>[" + (intelOn ? "Disable Official Intel" : "Enable Official Intel") + "]</aqua></hover></click>\n"
                                + "<gray>Federation Upload Consent Tier (Default Zero Upload):</gray> <yellow><tier></yellow>\n"
                                + "<gray>Click to set Consent Tier:</gray>\n"
                                + "  <click:run_command:'/ys wizard tier TIER_0_LOCAL_ONLY'><hover:show_text:'<green>100% offline, zero egress</green>'><aqua>[T0 Local]</aqua></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_1_READ_ONLY'><hover:show_text:'<yellow>Read-only Hub risk & STH checks</yellow>'><yellow>[T1 Read-Only]</yellow></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_2_VERIFIED_EVIDENCE'><hover:show_text:'<green>Explicit opt-in: share Ed25519 signed evidence bundles</green>'><green>[T2 Evidence]</green></hover></click> "
                                + "<click:run_command:'/ys wizard tier TIER_3_EVASION_TELEMETRY'><hover:show_text:'<gold>Opt-in rotating HMAC IP token telemetry (never raw IP)</gold>'><gold>[T3 Evasion]</gold></hover></click>\n"
                                + "<gray>1-Command Hub Onboarding:</gray> "
                                + "<click:suggest_command:'/ys join https://sentinel.yunqimc.cn <TOKEN> <CLUSTER>'><hover:show_text:'<gray>Click to pre-fill /ys join</gray>'><aqua><underlined>[Click to fill /ys join]</underlined></aqua></hover></click>\n"
                                + "<gray>Experimental Emergency Brake (default OFF):</gray> " + (brakeOn ? "<red><bold>ENABLED</bold></red>" : "<green>DISABLED (Safe Default)</green>") + " "
                                + "<click:run_command:'/ys brake " + (brakeOn ? "off" : "on") + "'><hover:show_text:'<red>EXPERIMENTAL: cancels ongoing TNT/NPC storms & quarantines actor</red>'><gold>[" + (brakeOn ? "Disable Brake" : "Enable Experimental Brake") + "]</gold></hover></click>\n"
                                + "<gray>Quick Actions:</gray> "
                                + "<click:run_command:'/ys doctor'><green>[Run Diagnostics /ys doctor]</green></click> "
                                + "<click:run_command:'/ys wizard lang zh_CN'><gray>[切换中文]</gray></click>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>"
                ),
                unparsed("keyid", keyId),
                unparsed("tier", activeTier.name() + " - " + (zh ? activeTier.labelZh() : activeTier.labelEn()))
        );
    }

    /**
     * One-time transparent first-run notice shown to server owners/admins explaining that official
     * signed risk intel is pull-only, uploads ZERO player/server data, and can be disabled anytime.
     */
    public Component formatOfficialIntelFirstNotice(String hubUrl) {
        return parse(
                tr(
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel 首次隐私告知</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "<gray>本服已开箱启用</gray> <aqua>官方签名风险情报</aqua> <dark_gray>(<url>)</dark_gray>\n"
                                + "<green>✔ 只读拉取 + Ed25519 验签 + 本地内存匹配</green>：无需邀请码、不内置秘密。\n"
                                + "<green>✔ 零上传承诺</green>：绝不默认上传任何玩家 UUID/IP/聊天或服务器数据；证据上报默认关闭（须服主显式同意）。\n"
                                + "<gray>出站请求均记录在</gray> <dark_aqua>plugins/YunqiSentinel/egress-audit.jsonl</dark_aqua> <gray>供核查。</gray>\n"
                                + "<click:run_command:'/ys intel status'><aqua>[查看状态 /ys intel status]</aqua></click> "
                                + "<click:run_command:'/ys intel off'><yellow>[关闭官方情报 /ys intel off]</yellow></click> "
                                + "<click:run_command:'/ys wizard'><green>[配置向导 /ys wizard]</green></click>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>",
                        "<dark_gray>━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel First-Run Privacy Notice</bold></gradient><dark_gray> ━━━━━━━━</dark_gray>\n"
                                + "<gray>Official Signed Risk Intelligence is active out-of-the-box</gray> <dark_gray>(<url>)</dark_gray>\n"
                                + "<green>✔ Pull-only + Ed25519 verified + local RAM lookup</green>: no invite code, no embedded secrets.\n"
                                + "<green>✔ Zero default upload</green>: ZERO player UUIDs, IPs, chat, or server data leave your server; evidence reporting is OFF until explicit owner consent.\n"
                                + "<gray>Every outbound GET is logged in</gray> <dark_aqua>plugins/YunqiSentinel/egress-audit.jsonl</dark_aqua><gray>.</gray>\n"
                                + "<click:run_command:'/ys intel status'><aqua>[Status /ys intel status]</aqua></click> "
                                + "<click:run_command:'/ys intel off'><yellow>[Disable /ys intel off]</yellow></click> "
                                + "<click:run_command:'/ys wizard'><green>[Wizard /ys wizard]</green></click>\n"
                                + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>"
                ),
                unparsed("url", hubUrl)
        );
    }

    /**
     * Renders a single clickable suspect row for {@code /report here} (15-30d no-screenshot reporting).
     */
    public Component formatSuspectLine(int index, SuspectSummary suspect, int radius, int days) {
        String breakdown = suspect.actionBreakdown().entrySet().stream()
                .sorted(Map.Entry.<ForensicAction, Integer>comparingByValue().reversed())
                .limit(4)
                .map(e -> (zh ? e.getKey().labelZh() : e.getKey().labelEn()) + "×" + e.getValue())
                .collect(Collectors.joining(", "));
        String lastTime = TS_FMT.format(Instant.ofEpochSecond(suspect.lastEpochSec()));
        String firstTime = TS_FMT.format(Instant.ofEpochSecond(suspect.firstEpochSec()));
        String safeTargetArg = suspect.actorName();
        IncidentCategory inferredCat = inferCategoryFromSuspect(suspect);
        String kindLabel = labelActorKind(suspect.actorKind());
        String catLabel = labelCategory(inferredCat);
        String defaultReason = tr(
                "坐标(" + suspect.sampleX() + "," + suspect.sampleY() + "," + suspect.sampleZ() + ")附近发现相关记录",
                "Suspicious_activity_near_" + suspect.sampleX() + "_" + suspect.sampleY() + "_" + suspect.sampleZ()
        );
        String reportCmd = "/report submit " + safeTargetArg + " " + inferredCat.name() + " " + defaultReason;
        String hoverDetail = tr(
                "行为人: " + suspect.actorName() + " (" + kindLabel + ")\n"
                        + "推荐分类: " + catLabel + "\n"
                        + "总计事件: " + suspect.totalEvents() + "\n"
                        + "明细: " + breakdown + "\n"
                        + "时间范围: " + firstTime + " ~ " + lastTime + "\n"
                        + "样例坐标: " + suspect.sampleX() + ", " + suspect.sampleY() + ", " + suspect.sampleZ() + "\n"
                        + "点击填入无截图签名举报命令，可直接回车或补充说明后提交！",
                "Actor: " + suspect.actorName() + " (" + kindLabel + ")\n"
                        + "Suggested category: " + catLabel + "\n"
                        + "Total events: " + suspect.totalEvents() + "\n"
                        + "Breakdown: " + breakdown + "\n"
                        + "Window: " + firstTime + " ~ " + lastTime + "\n"
                        + "Sample pos: " + suspect.sampleX() + ", " + suspect.sampleY() + ", " + suspect.sampleZ() + "\n"
                        + "Click to pre-fill signed report command — press Enter to submit!"
        );

        // Escape hover text via TagResolver by constructing component safely
        Component hoverComp = Component.text(hoverDetail);
        Component button = parse(
                tr("<gold><bold>[一键举报]</bold></gold>", "<gold><bold>[Report]</bold></gold>")
        ).clickEvent(net.kyori.adventure.text.event.ClickEvent.suggestCommand(reportCmd))
         .hoverEvent(net.kyori.adventure.text.event.HoverEvent.showText(hoverComp));

        String kindColor = (suspect.actorKind() != null && suspect.actorKind().isPrivileged()) ? "<gold>" : "<dark_gray>";
        String kindClose = "</" + stripBrackets(kindColor) + ">";
        Component prefix = parse(
                "<dark_gray>#<idx></dark_gray> <white><actor></white> " + kindColor + "(<kind>)" + kindClose + " "
                        + "<yellow><count></yellow> <gray><breakdown></gray> <dark_gray>[@ <time>]</dark_gray> ",
                unparsed("idx", index),
                unparsed("actor", suspect.actorName()),
                unparsed("kind", kindLabel),
                unparsed("count", suspect.totalEvents()),
                unparsed("breakdown", breakdown),
                unparsed("time", lastTime)
        );
        return YsCommand.playerName(suspect.actorName()) ? prefix.append(button) : prefix;
    }

    /**
     * Renders a single forensic log record line for {@code /ys inspect}.
     */
    public Component formatForensicRecord(ForensicRecord rec) {
        String time = TS_FMT.format(Instant.ofEpochSecond(rec.epochSec()));
        String actionLabel = zh ? rec.action().labelZh() : rec.action().labelEn();
        String burstInfo = rec.burst() ? (" [×" + rec.burstCount() + "]") : "";
        String payloadPart = (rec.payload() != null && !rec.payload().isBlank()) ? (" (" + rec.payload() + ")") : "";
        return parse(
                "<dark_gray>[<time>]</dark_gray> <aqua><actor></aqua> <yellow><action><burst></yellow> <white><subject></white><gray><payload></gray> <dark_gray>@ <world> <x>,<y>,<z></dark_gray>",
                unparsed("time", time),
                unparsed("actor", rec.effectiveActorName()),
                unparsed("action", actionLabel),
                unparsed("burst", burstInfo),
                unparsed("subject", rec.subject()),
                unparsed("payload", payloadPart),
                unparsed("world", rec.world()),
                unparsed("x", rec.x()),
                unparsed("y", rec.y()),
                unparsed("z", rec.z())
        );
    }

    String observation(IncidentCategory category) {
        String signal = switch (category) {
            case TNT_ABUSE -> tr("高频直接点燃 TNT", "Frequent direct TNT ignition");
            case NPC_ENTITY_STORM -> tr("短时大量生成实体", "Entity spawn burst");
            case ADMIN_POWER_ABUSE -> tr("高频高影响指令", "High-impact command burst");
            case GRIEF_MASS_DESTRUCTION -> tr("短时大量破坏方块", "Block break burst");
            case CONTAINER_THEFT -> tr("频繁容器交互", "Frequent container interactions");
            default -> tr("异常活动", "Unusual activity");
        };
        return signal + tr("（待复核）", " (review required)");
    }

    /**
     * Renders a staff high-priority anomaly alert with clickable quick-action buttons.
     */
    public Component formatAnomalyAlert(AnomalyAlert alert, String bundleSha256) {
        String actorName = alert.actor() != null ? alert.actor().username() : "UNKNOWN";
        var actorId = alert.actor() == null ? null : YsCommand.explicitId(alert.actor().uuid());
        String cat = observation(alert.category());
        String privBadge = alert.actorIsPrivileged()
                ? tr("<red><bold>[特权账号/管理员]</bold></red> ", "<red><bold>[PRIVILEGED/STAFF]</bold></red> ")
                : "";
        String brakeBadge = alert.brakeTriggered()
                ? tr("<dark_red><bold>[已触发紧急熔断]</bold></dark_red>", "<dark_red><bold>[BRAKE TRIGGERED]</bold></dark_red>")
                : tr("<yellow>[监控预警]</yellow>", "<yellow>[MONITOR ALERT]</yellow>");
        String shortHash = bundleSha256 != null && bundleSha256.length() > 12 ? bundleSha256.substring(0, 12) : "-";

        Component inspectBtn = parse(tr(" <aqua>[查取证]</aqua>", " <aqua>[Inspect]</aqua>"))
                .clickEvent(net.kyori.adventure.text.event.ClickEvent.runCommand(
                        "/ys inspect " + sanitizeCommandToken(alert.world()) + " "
                                + alert.x() + " " + alert.y() + " " + alert.z() + " 16 1"));
        Component quarantineBtn = actorId == null || !YsCommand.otherPlayer(null, alert.actor()) || !YsCommand.playerName(actorName)
                ? Component.empty() : parse(tr(" <yellow>[填写临时隔离原因]</yellow>", " <yellow>[Draft quarantine reason]</yellow>"))
                .clickEvent(net.kyori.adventure.text.event.ClickEvent.suggestCommand("/ys quarantine " + actorId + " on "));

        Component body = prefixed(
                privBadge + brakeBadge + " <white><actor></white> <gray>-</gray> <gold><cat></gold> "
                        + "<dark_gray>(<count> events, <rate>/s, MSPT=<mspt>, #<hash>)</dark_gray>\n"
                        + "<gray><desc></gray>",
                unparsed("actor", actorName),
                unparsed("cat", cat),
                unparsed("count", alert.eventCount()),
                unparsed("rate", String.format(Locale.ROOT, "%.1f", alert.ratePerSecond())),
                unparsed("mspt", String.format(Locale.ROOT, "%.1f", alert.serverMspt())),
                unparsed("hash", shortHash),
                unparsed("desc", alert.description())
        );
        return body.append(inspectBtn).append(quarantineBtn);
    }

    /**
     * Renders an offline/hybrid IP intelligence verdict for {@code /ys ip <address>}.
     */
    public Component formatIpVerdict(String queriedIp, IpRiskVerdict verdict) {
        String cats = verdict.categories().stream()
                .map(c -> zh ? c.labelZh() : c.labelEn())
                .collect(Collectors.joining(", "));
        String feeds = verdict.matchedFeeds().isEmpty() ? "-" : String.join(", ", verdict.matchedFeeds());
        String riskColor = verdict.riskScore() >= 70 ? "<red>" : (verdict.riskScore() >= 35 ? "<yellow>" : "<green>");
        String orgText = verdict.asnOrg().isBlank() ? tr("未收录组织", "Unknown Org") : verdict.asnOrg();
        String asnDisplay = verdict.asn() > 0
                ? ("AS" + verdict.asn() + " " + orgText)
                : (verdict.asnOrg().isBlank() ? tr("未知 ASN", "Unknown ASN") : orgText);
        return prefixed(
                tr(
                        "<white>IP 情报查询:</white> <aqua><ip></aqua> <dark_gray>(<prefix>)</dark_gray>\n"
                                + "<gray>风险评分:</gray> " + riskColor + "<score>/100</" + stripBrackets(riskColor) + "> "
                                + "<dark_gray>|</dark_gray> <gray>分类:</gray> <yellow><cats></yellow>\n"
                                + "<gray>ASN / 组织:</gray> <white><asnorg></white> <dark_gray>[<cc>]</dark_gray>\n"
                                + "<gray>共享网络(CGNAT/加速器防误杀):</gray> <white><shared></white> <dark_gray>(规避权重系数 <mult>)</dark_gray>\n"
                                + "<gray>命中情报源:</gray> <dark_aqua><feeds></dark_aqua>",
                        "<white>IP Intelligence:</white> <aqua><ip></aqua> <dark_gray>(<prefix>)</dark_gray>\n"
                                + "<gray>Risk Score:</gray> " + riskColor + "<score>/100</" + stripBrackets(riskColor) + "> "
                                + "<dark_gray>|</dark_gray> <gray>Categories:</gray> <yellow><cats></yellow>\n"
                                + "<gray>ASN / Org:</gray> <white><asnorg></white> <dark_gray>[<cc>]</dark_gray>\n"
                                + "<gray>Shared Network (CGNAT/Accel Safe):</gray> <white><shared></white> <dark_gray>(evasion mult <mult>)</dark_gray>\n"
                                + "<gray>Matched Feeds:</gray> <dark_aqua><feeds></dark_aqua>"
                ),
                unparsed("ip", queriedIp),
                unparsed("prefix", verdict.normalizedPrefix()),
                unparsed("score", verdict.riskScore()),
                unparsed("cats", cats),
                unparsed("asnorg", asnDisplay),
                unparsed("cc", verdict.countryCode().isBlank() ? "--" : verdict.countryCode()),
                unparsed("shared", verdict.sharedNetwork() ? tr("是", "Yes") : tr("否", "No")),
                unparsed("mult", String.format(Locale.ROOT, "%.2f", verdict.evasionWeightMultiplier())),
                unparsed("feeds", feeds)
        );
    }

    /**
     * Renders a player's decoupled Trust &amp; Dynamic Risk profile for {@code /ys risk <player>}.
     */
    public Component formatRiskProfile(RiskProfile profile, EnforcementAction localPolicyAction, String sourceTag, boolean quarantined) {
        return formatRiskProfile(profile, localPolicyAction, sourceTag, quarantined, List.of());
    }

    /**
     * Renders a player's decoupled Trust &amp; Dynamic Risk profile together with any advisory-only
     * foreign synced punishments (never auto-enforced as blind global kicks).
     */
    public Component formatRiskProfile(
            RiskProfile profile,
            EnforcementAction localPolicyAction,
            String sourceTag,
            boolean quarantined,
            List<PunishmentSyncEvent> foreignPunishments
    ) {
        WantedLevel wl = profile.wantedLevel();
        String wlColor = wl.level() >= 4 ? "<red>" : (wl.level() >= 2 ? "<yellow>" : "<green>");
        String wlClose = "</" + stripBrackets(wlColor) + ">";
        String explanations = profile.explanations().stream().limit(4).collect(Collectors.joining(" | "));
        boolean hasForeign = foreignPunishments != null && !foreignPunishments.isEmpty();
        String foreignSummary = hasForeign
                ? foreignPunishments.stream()
                        .limit(3)
                        .map(ev -> ev.serverKeyId() + ":" + ev.action().name()
                                + (ev.reason() != null && !ev.reason().isBlank() ? "(" + ev.reason() + ")" : ""))
                        .collect(Collectors.joining("; "))
                : "";
        String foreignLineZh = hasForeign
                ? "\n<yellow>他服同步处罚参考 (仅提示，本服自治不自动封禁):</yellow> <white><foreign></white>"
                : "";
        String foreignLineEn = hasForeign
                ? "\n<yellow>Foreign Synced Punishments (advisory only, local autonomy preserved):</yellow> <white><foreign></white>"
                : "";
        return prefixed(
                tr(
                        "<white>玩家风险画像:</white> <aqua><name></aqua> <dark_gray>(<ns>, 来源: <src>)</dark_gray>\n"
                                + "<gray>信誉分 Trust(T):</gray> <green><trust></green> <dark_gray>|</dark_gray> <gray>动态风险 Risk(R):</gray> " + wlColor + "<risk>" + wlClose + "\n"
                                + "<gray>通缉等级:</gray> " + wlColor + "<wl>" + wlClose + " <dark_gray>|</dark_gray> <gray>本服策略:</gray> <yellow><policy></yellow>\n"
                                + "<gray>分项:</gray> <gray>联邦=<fed> 本地=<loc> 规避=<eva> 突发=<vel> | 有效记录=<strikes> 独立集群=<clusters></gray>\n"
                                + "<gray>软隔离状态:</gray> " + (quarantined ? "<red>已隔离</red>" : "<green>正常</green>")
                                + foreignLineZh + "\n"
                                + "<dark_gray>说明: <exp></dark_gray>",
                        "<white>Player Risk Profile:</white> <aqua><name></aqua> <dark_gray>(<ns>, source: <src>)</dark_gray>\n"
                                + "<gray>Trust Score (T):</gray> <green><trust></green> <dark_gray>|</dark_gray> <gray>Dynamic Risk (R):</gray> " + wlColor + "<risk>" + wlClose + "\n"
                                + "<gray>Risk level:</gray> " + wlColor + "<wl>" + wlClose + " <dark_gray>|</dark_gray> <gray>Local Policy:</gray> <yellow><policy></yellow>\n"
                                + "<gray>Breakdown:</gray> <gray>Fed=<fed> Local=<loc> Evasion=<eva> Vel=<vel> | Strikes=<strikes> Clusters=<clusters></gray>\n"
                                + "<gray>Soft Quarantine:</gray> " + (quarantined ? "<red>ACTIVE</red>" : "<green>None</green>")
                                + foreignLineEn + "\n"
                                + "<dark_gray>Details: <exp></dark_gray>"
                ),
                unparsed("name", profile.identity().username().isBlank() ? profile.identity().uuid() : profile.identity().username()),
                unparsed("ns", profile.identity().namespace().name()),
                unparsed("src", sourceTag),
                unparsed("trust", String.format(Locale.ROOT, "%.1f", profile.trustScore())),
                unparsed("risk", String.format(Locale.ROOT, "%.1f", profile.dynamicRisk())),
                unparsed("wl", wl.name() + " (" + (zh ? wl.labelZh() : wl.labelEn()) + ")"),
                unparsed("policy", zh ? localPolicyAction.labelZh() : localPolicyAction.labelEn()),
                unparsed("fed", String.format(Locale.ROOT, "%.1f", profile.federatedRisk())),
                unparsed("loc", String.format(Locale.ROOT, "%.1f", profile.localRisk())),
                unparsed("eva", String.format(Locale.ROOT, "%.1f", profile.evasionRisk())),
                unparsed("vel", String.format(Locale.ROOT, "%.1f", profile.velocityRisk())),
                unparsed("strikes", profile.activeStrikeCount()),
                unparsed("clusters", profile.corroboratingClusters()),
                unparsed("foreign", foreignSummary),
                unparsed("exp", explanations.isBlank() ? "-" : explanations)
        );
    }

    public static String formatTime(long epochSec) {
        return TS_FMT.format(Instant.ofEpochSecond(epochSec));
    }

    public static String sanitizeCommandToken(String raw) {
        if (raw == null || raw.isBlank()) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '.') {
                sb.append(c);
            }
        }
        return sb.isEmpty() ? "unknown" : sb.toString();
    }

    private static String stripBrackets(String tag) {
        return tag.replace("<", "").replace(">", "");
    }
}
