package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.SignedTreeHead;
import cn.yunqimc.sentinel.client.FederationClient;
import cn.yunqimc.sentinel.client.HubHealth;
import cn.yunqimc.sentinel.client.OfficialIntelClient;
import cn.yunqimc.sentinel.client.SthVerificationResult;
import cn.yunqimc.sentinel.client.UpdateChecker;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.forensics.ForensicStats;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.RemoteConsoleCommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;

/**
 * Staff/Admin/Owner {@code /ys} ({@code /yunqisentinel}, {@code /sentinel}) control center command.
 */
public final class YsCommand implements CommandExecutor, TabCompleter {
    private static final long RCON_WAIT_TIMEOUT_MS = 4_000L;
    private static final List<String> SUBCOMMANDS = List.of(
            "help", "wizard", "intel", "join", "doctor", "inspect", "risk", "ip", "report",
            "punish", "revoke", "quarantine", "brake", "purge", "simulate", "update", "reload"
    );

    record SimulateRequest(
            AnomalyShieldService.SimulationType type,
            String actorName,
            int count,
            Boolean explicitPrivileged
    ) {}

    private final SentinelPluginRuntime runtime;

    public YsCommand(SentinelPluginRuntime runtime) {
        this.runtime = runtime;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.staff")) {
            confirmations.take(sender instanceof Player p ? p.getUniqueId() : sender, null, System.nanoTime());
            sender.sendMessage(m.noPermission());
            return true;
        }

        if (args.length == 0) {
            if (sender instanceof Player player) {
                runtime.guiManager().openAdminControlCenter(player);
            } else {
                sendConsoleSummary(sender);
            }
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "help", "?" -> sender.sendMessage(m.formatAdminHelp());
            case "wizard" -> handleWizard(sender, args);
            case "intel" -> handleIntel(sender, args);
            case "join" -> handleJoin(sender, args);
            case "doctor" -> handleDoctor(sender);
            case "inspect" -> handleInspect(sender, args);
            case "risk" -> handleRisk(sender, args);
            case "ip" -> handleIp(sender, args);
            case "report" -> handleStaffReport(sender, args);
            case "punish", "quarantine", "confirm" -> handleManual(sender, sub, args);
            case "revoke" -> handleRevoke(sender, args);
            case "brake" -> handleBrake(sender, args);
            case "purge" -> handlePurge(sender, args);
            case "simulate" -> handleSimulate(sender, args);
            case "update" -> handleUpdate(sender);
            case "reload" -> handleReload(sender);
            default -> sender.sendMessage(m.warn(
                    "未知子命令。输入 /ys help 查看帮助，可用: /ys <help|wizard|join|doctor|inspect|risk|ip|report|punish|revoke|quarantine|brake|purge|simulate|update|reload>",
                    "Unknown subcommand. Run /ys help for reference: /ys <help|wizard|join|doctor|inspect|risk|ip|report|punish|revoke|quarantine|brake|purge|simulate|update|reload>"
            ));
        }
        return true;
    }

    private void sendConsoleSummary(CommandSender sender) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        ForensicStats fs = runtime.forensicEngine() != null ? runtime.forensicEngine().stats() : null;
        sender.sendMessage(m.prefixed(
                "<aqua>YunqiSentinel v<ver></aqua> | Node=<white><key></white> | Tier=<yellow><tier></yellow> | Brake=<brake> | Forensics=<events> events (<segs> segs) | MSPT=<mspt>",
                Messages.unparsed("ver", runtime.scheduler().pluginVersion()),
                Messages.unparsed("key", runtime.serverKeyId()),
                Messages.unparsed("tier", cfg.federation().effectiveConsentTier().name()),
                Messages.unparsed("brake", cfg.emergencyBrake().enabled() ? "ON(EXPERIMENTAL)" : "OFF"),
                Messages.unparsed("events", fs != null ? fs.totalLogicalEvents() : 0),
                Messages.unparsed("segs", fs != null ? fs.segmentCount() : 0),
                Messages.unparsed("mspt", String.format(Locale.ROOT, "%.1f", runtime.scheduler().currentMspt()))
        ));
    }

    private void handleWizard(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (args.length >= 3 && "tier".equalsIgnoreCase(args[1])) {
            if (!sender.hasPermission("yunqisentinel.owner")) {
                sender.sendMessage(m.noPermission());
                return;
            }
            ConsentTier tier = SentinelConfig.parseConsentTier(args[2], null);
            if (tier == null) {
                sender.sendMessage(m.error("无效的共享层级: <t>", "Invalid ConsentTier: <t>", Messages.unparsed("t", args[2])));
                return;
            }
            if (tier.allowsEvidenceUpload()) {
                boolean confirmed = args.length >= 4 && "confirm".equalsIgnoreCase(args[3]);
                if (!confirmed) {
                    sender.sendMessage(m.parse(
                            m.tr(
                                    "<yellow>⚠ 证据上报须服主明确同意！</yellow> 切换到 <aqua><tier></aqua> 后，本服仅在主动举报/处罚同步时向已配置的联邦 Hub (<url>) 上报 Ed25519 签名取证包（绝不上报私聊/插件列表/原始IP）。\n"
                                            + "如确认同意，请执行或点击: <click:run_command:'/ys wizard tier <raw> confirm'><green><bold>[确认同意开启 /ys wizard tier <raw> confirm]</bold></green></click>",
                                    "<yellow>⚠ Explicit owner consent required!</yellow> Switching to <aqua><tier></aqua> enables uploading Ed25519-signed evidence bundles on reports/punishments to your configured Hub (<url>) (never private chat, plugin lists, or raw IPs).\n"
                                            + "To confirm, run or click: <click:run_command:'/ys wizard tier <raw> confirm'><green><bold>[Confirm Consent: /ys wizard tier <raw> confirm]</bold></green></click>"
                            ),
                            Messages.unparsed("tier", m.labelConsentTier(tier)),
                            Messages.unparsed("url", runtime.config().federation().hubUrl()),
                            Messages.unparsed("raw", tier.name())
                    ));
                    return;
                }
            }
            SentinelConfig updated = SentinelConfig.setConsentTier(runtime.plugin(), tier);
            runtime.applyUpdatedConfig(updated);
            sender.sendMessage(m.success("已切换数据共享层级为 <aqua><tier></aqua> 并写入 config.yml。", "ConsentTier updated to <aqua><tier></aqua> and saved.",
                    Messages.unparsed("tier", m.labelConsentTier(tier))));
            return;
        }
        if (args.length >= 3 && "lang".equalsIgnoreCase(args[1])) {
            if (!sender.hasPermission("yunqisentinel.admin")) {
                sender.sendMessage(m.noPermission());
                return;
            }
            SentinelConfig updated = SentinelConfig.setLanguage(runtime.plugin(), args[2]);
            runtime.applyUpdatedConfig(updated);
            sender.sendMessage(runtime.messages().success("显示语言已切换为 <lang>。", "Display language switched to <lang>.",
                    Messages.unparsed("lang", updated.language())));
            return;
        }
        sender.sendMessage(m.formatSetupWizard(runtime.config(), runtime.serverKeyId()));
    }

    private void handleIntel(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        String action = args.length >= 2 ? args[1].toLowerCase(Locale.ROOT) : "status";
        switch (action) {
            case "status" -> {
                OfficialIntelClient intel = runtime.officialIntelClient();
                OfficialIntelClient.IntelStatusSnapshot st = intel != null ? intel.status() : null;
                SentinelConfig cfg = runtime.config();
                String stateLabel = cfg.effectiveOfficialIntelEnabled()
                        ? m.tr("已开启 (只读拉取、零上传)", "ENABLED (Pull-Only, Zero Upload)")
                        : (cfg.isUsingCustomSelfHostedHub()
                                ? m.tr("已自动停用 (已接入自建 Hub，绝不回连官方)", "AUTO-DISABLED (Self-Hosted Hub Active)")
                                : m.tr("已关闭", "DISABLED"));
                String connLabel = cfg.officialIntel().directConnection()
                        ? m.tr("直连(NO_PROXY)", "DIRECT(NO_PROXY)")
                        : m.tr("系统代理", "SYSTEM_PROXY");
                sender.sendMessage(m.info(
                        "官方签名风险情报: <aqua><state></aqua> | 源=<white><url></white> | 连接=<white><conn></white> | 信任=<yellow><trust></yellow> (<kid>) | 缓存条目=<green><cnt></green> | STH=<tree> | 状态=<sync> (<msg>)",
                        "Official Signed Intel: <aqua><state></aqua> | Hub=<white><url></white> | Conn=<white><conn></white> | Trust=<yellow><trust></yellow> (<kid>) | Entries=<green><cnt></green> | STH=<tree> | Sync=<sync> (<msg>)",
                        Messages.unparsed("state", stateLabel),
                        Messages.unparsed("url", cfg.officialIntel().hubUrl()),
                        Messages.unparsed("conn", connLabel),
                        Messages.unparsed("trust", st != null ? st.trustMode().name() : "UNPINNED"),
                        Messages.unparsed("kid", st != null && !st.pinnedHubKeyId().isEmpty() ? st.pinnedHubKeyId() : "-"),
                        Messages.unparsed("cnt", st != null ? st.cachedEntryCount() : 0),
                        Messages.unparsed("tree", st != null ? st.auditTreeSize() : 0),
                        Messages.unparsed("sync", st != null ? st.lastSyncStatus().name() : "DISABLED"),
                        Messages.unparsed("msg", st != null ? st.lastMessage() : "-")
                ));
            }
            case "refresh" -> {
                if (!sender.hasPermission("yunqisentinel.admin")) {
                    sender.sendMessage(m.noPermission());
                    return;
                }
                OfficialIntelClient intel = runtime.officialIntelClient();
                if (intel == null || !runtime.config().effectiveOfficialIntelEnabled()) {
                    sender.sendMessage(m.warn(
                            "官方签名情报当前未启用。可用 /ys intel on 开启。",
                            "Official signed intel is currently disabled. Run /ys intel on to enable."
                    ));
                    return;
                }
                runAsyncWithReplies(sender, () -> {
                    OfficialIntelClient.SyncResult res = intel.syncNow();
                    if (res.ok()) {
                        return List.of(m.success(
                                "官方签名风险情报同步成功 [<st>]: 条目=<cnt>, Hub=<kid>, treeSize=<tree> (<msg>)",
                                "Official signed intel synced [<st>]: entries=<cnt>, hub=<kid>, treeSize=<tree> (<msg>)",
                                Messages.unparsed("st", res.status().name()),
                                Messages.unparsed("cnt", res.entryCount()),
                                Messages.unparsed("kid", res.hubKeyId()),
                                Messages.unparsed("tree", res.auditTreeSize()),
                                Messages.unparsed("msg", res.message())
                        ));
                    }
                    return List.of(m.warn(
                            "官方签名风险情报同步未更新 [<st>]: <msg>",
                            "Official signed intel sync did not update [<st>]: <msg>",
                            Messages.unparsed("st", res.status().name()),
                            Messages.unparsed("msg", res.message())
                    ));
                });
            }
            case "on", "enable" -> {
                if (!sender.hasPermission("yunqisentinel.owner")) {
                    sender.sendMessage(m.noPermission());
                    return;
                }
                SentinelConfig updated = SentinelConfig.setOfficialIntelEnabled(runtime.plugin(), true);
                runtime.applyUpdatedConfig(updated);
                sender.sendMessage(m.success(
                        "已开启官方签名风险情报接收（只读零上传）并写入 config.yml。",
                        "Enabled official signed risk intel reception (pull-only, zero upload) and saved config.yml."
                ));
            }
            case "off", "disable" -> {
                if (!sender.hasPermission("yunqisentinel.owner")) {
                    sender.sendMessage(m.noPermission());
                    return;
                }
                SentinelConfig updated = SentinelConfig.setOfficialIntelEnabled(runtime.plugin(), false);
                runtime.applyUpdatedConfig(updated);
                sender.sendMessage(m.success(
                        "已彻底关闭官方签名风险情报接收并写入 config.yml。",
                        "Disabled official signed risk intel reception and saved config.yml."
                ));
            }
            case "reset-pin" -> {
                if (!sender.hasPermission("yunqisentinel.owner")) {
                    sender.sendMessage(m.noPermission());
                    return;
                }
                OfficialIntelClient intel = runtime.officialIntelClient();
                if (intel != null) {
                    try {
                        intel.resetTrustPin();
                        sender.sendMessage(m.warn(
                                "已清除官方情报本地 TOFU 公钥与 STH 固定记录，下次同步将重新验证并固定。",
                                "Cleared local official intel TOFU key & STH pin; next sync will re-verify and pin."
                        ));
                    } catch (IOException e) {
                        sender.sendMessage(m.error("重置失败: <e>", "Reset failed: <e>", Messages.unparsed("e", e.getMessage())));
                    }
                }
            }
            default -> sender.sendMessage(m.warn(
                    "用法: /ys intel <status|refresh|on|off|reset-pin>",
                    "Usage: /ys intel <status|refresh|on|off|reset-pin>"
            ));
        }
    }

    private void handleJoin(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.owner")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        if (args.length < 3) {
            sender.sendMessage(m.warn(
                    "用法: /ys join <hubUrl> <enrollmentToken> [clusterId]",
                    "Usage: /ys join <hubUrl> <enrollmentToken> [clusterId]"
            ));
            return;
        }
        String hubUrl = args[1];
        String token = args[2];
        String clusterId = args.length >= 4 ? args[3] : null;
        if (!(sender instanceof RemoteConsoleCommandSender)) {
            sender.sendMessage(m.info("正在使用本服 Ed25519 公钥向 Hub 注册节点 <key>...", "Registering server Ed25519 key <key> with Hub...",
                    Messages.unparsed("key", runtime.serverKeyId())));
        }

        runAsyncWithReplies(sender, () -> {
            SentinelPluginRuntime.JoinFederationResult res = runtime.joinFederation(hubUrl, token, clusterId);
            if (res.success()) {
                String sthText = res.sthVerification() != null ? res.sthVerification().status().name() : "NOT_PINNED";
                return List.of(m.success(
                        "成功接入联邦 Hub！节点: <aqua><key></aqua> | 隐私层级已升级为 <yellow>TIER_2_VERIFIED_EVIDENCE</yellow> | STH: <green><sth></green> (已写入 config.yml)",
                        "Joined Federation Hub! Node: <aqua><key></aqua> | ConsentTier upgraded to <yellow>TIER_2_VERIFIED_EVIDENCE</yellow> | STH: <green><sth></green> (saved to config.yml)",
                        Messages.unparsed("key", res.registration().serverKeyId()),
                        Messages.unparsed("sth", sthText)
                ));
            }
            return List.of(m.error(
                    "接入 Hub 失败: <msg>", "Failed to join Federation Hub: <msg>",
                    Messages.unparsed("msg", res.message())
            ));
        });
    }

    private void handleDoctor(CommandSender sender) {
        Messages m = runtime.messages();
        if (!(sender instanceof RemoteConsoleCommandSender)) {
            sender.sendMessage(m.info("正在执行 YunqiSentinel 全面自检诊断...", "Running YunqiSentinel comprehensive diagnostics..."));
        }
        runAsyncWithReplies(sender, () -> {
            SentinelConfig cfg = runtime.config();
            ForensicEngine engine = runtime.forensicEngine();
            ForensicStats fs = engine != null ? engine.stats() : null;
            IpIntelService ipSvc = runtime.ipIntelService();
            DualStackIpIndex ipIdx = ipSvc != null ? ipSvc.currentIndex() : DualStackIpIndex.empty();
            FederationClient fed = runtime.federationClient();
            OfficialIntelClient intel = runtime.officialIntelClient();
            OfficialIntelClient.IntelStatusSnapshot intelSt = intel != null ? intel.status() : null;

            Optional<HubHealth> healthOpt = (fed != null && cfg.federation().effectiveConsentTier().allowsRead())
                    ? fed.checkHealth()
                    : Optional.empty();
            SignedTreeHead pinnedSth = fed != null ? fed.sthPinStore().getPinned().orElse(null) : null;
            SthVerificationResult lastSth = runtime.lastSthCheck();

            String intelLine = cfg.effectiveOfficialIntelEnabled()
                    ? (m.tr("已开启(只读零上传)", "ON (Pull-Only)")
                            + (cfg.officialIntel().directConnection() ? " | conn=DIRECT(NO_PROXY)" : " | conn=SYSTEM_PROXY")
                            + " | entries=" + (intelSt != null ? intelSt.cachedEntryCount() : 0)
                            + " | trust=" + (intelSt != null ? intelSt.trustMode().name() : "UNPINNED")
                            + " | sync=" + (intelSt != null ? intelSt.lastSyncStatus().name() : "IDLE"))
                    : (cfg.isUsingCustomSelfHostedHub()
                            ? m.tr("已停用 (自建 Hub 绝不回连)", "OFF (Self-Hosted Hub)")
                            : m.tr("已关闭", "OFF"));

            String hubLine = healthOpt.isPresent()
                    ? (m.tr("在线", "ONLINE") + " (" + healthOpt.get().hubName() + ", treeSize=" + healthOpt.get().treeSize() + ")")
                    : (cfg.federation().effectiveConsentTier().allowsRead()
                            ? m.tr("离线/不可达", "OFFLINE / UNREACHABLE")
                            : m.tr("仅本地离线 (TIER_0)", "LOCAL_ONLY (TIER_0)"));
            String sthLine = pinnedSth != null
                    ? ("treeSize=" + pinnedSth.treeSize() + ", root=" + shortHex(pinnedSth.rootHashHex())
                    + (lastSth != null ? " [" + lastSth.status().name() + "]" : ""))
                    : m.tr("未固定 (离线模式)", "UNPINNED");
            String egressPath = fed != null ? fed.egressLogger().auditFilePath().toString() : "-";
            int spoolSize = fed != null ? fed.spoolQueue().size() : 0;

            return List.of(m.parse(
                    m.tr(
                            "<dark_gray>━━━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel 自检诊断</bold></gradient><dark_gray> ━━━━━━━━━━</dark_gray>\n"
                                    + "<gray>运行平台:</gray> <white><plat></white> <dark_gray>|</dark_gray> <gray>Java:</gray> <white><java></white> <dark_gray>|</dark_gray> <gray>MSPT:</gray> <aqua><mspt>ms</aqua>\n"
                                    + "<gray>节点身份:</gray> <aqua><keyid></aqua> <dark_gray>(服名=<srv>, 正版验证=<online>, 集群=<cluster>)</dark_gray>\n"
                                    + "<gray>本地取证 (.yqseg):</gray> <white><segs> 段</white>, <white><events> 条逻辑事件</white>, <aqua><disk></aqua> (<bpe> B/事件), 保留=<ret>天, 丢弃=<drop>\n"
                                    + "<gray>离线双栈 IPDB:</gray> <aqua>IPv4=<v4> 条, IPv6=<v6> 条, ASN段=<asns>, DROP-ASN=<dasn></aqua>\n"
                                    + "<gray>官方签名情报:</gray> <aqua><intel></aqua>\n"
                                    + "<gray>联邦联防:</gray> <yellow><tier></yellow> | Hub=<white><hub></white> | 离线队列=<white><spool></white>\n"
                                    + "<gray>透明度日志 STH:</gray> <green><sth></green>\n"
                                    + "<gray>出站透明审计:</gray> <dark_aqua><egress></dark_aqua>\n"
                                    + "<gray>实验性紧急熔断:</gray> " + (cfg.emergencyBrake().enabled() ? "<red><bold>已启用</bold></red>" : "<green>已关闭 (安全默认)</green>")
                                    + " <dark_gray>| 当前软隔离: <quar> 人</dark_gray>\n"
                                    + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>",
                            "<dark_gray>━━━━━━━━━━ </dark_gray><gradient:#22d3ee:#3b82f6><bold>YunqiSentinel Doctor</bold></gradient><dark_gray> ━━━━━━━━━━</dark_gray>\n"
                                    + "<gray>Platform:</gray> <white><plat></white> <dark_gray>|</dark_gray> <gray>Java:</gray> <white><java></white> <dark_gray>|</dark_gray> <gray>MSPT:</gray> <aqua><mspt>ms</aqua>\n"
                                    + "<gray>Identity:</gray> <aqua><keyid></aqua> <dark_gray>(Server=<srv>, OnlineMode=<online>, Cluster=<cluster>)</dark_gray>\n"
                                    + "<gray>Forensics (.yqseg):</gray> <white><segs> segs</white>, <white><events> logical</white>, <aqua><disk></aqua> (<bpe> B/ev), retention=<ret>d, dropped=<drop>\n"
                                    + "<gray>IPDB (Offline Dual-Stack):</gray> <aqua>v4=<v4> CIDRs, v6=<v6> CIDRs, ASNs=<asns>, DROP-ASN=<dasn></aqua>\n"
                                    + "<gray>Official Signed Intel:</gray> <aqua><intel></aqua>\n"
                                    + "<gray>Federation:</gray> <yellow><tier></yellow> | Hub=<white><hub></white> | Spool=<white><spool></white>\n"
                                    + "<gray>Transparency STH:</gray> <green><sth></green>\n"
                                    + "<gray>Egress Audit Log:</gray> <dark_aqua><egress></dark_aqua>\n"
                                    + "<gray>Emergency Brake (Experimental):</gray> " + (cfg.emergencyBrake().enabled() ? "<red><bold>ENABLED</bold></red>" : "<green>DISABLED (Safe Default)</green>")
                                    + " <dark_gray>| Active Quarantines: <quar></dark_gray>\n"
                                    + "<dark_gray>━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━</dark_gray>"
                    ),
                    Messages.unparsed("plat", runtime.scheduler().platformName() + " " + runtime.scheduler().platformVersion()),
                    Messages.unparsed("java", System.getProperty("java.version")),
                    Messages.unparsed("mspt", String.format(Locale.ROOT, "%.1f", runtime.scheduler().currentMspt())),
                    Messages.unparsed("keyid", runtime.serverKeyId()),
                    Messages.unparsed("srv", cfg.serverName()),
                    Messages.unparsed("online", runtime.scheduler().isOnlineMode()),
                    Messages.unparsed("cluster", cfg.operatorClusterId()),
                    Messages.unparsed("segs", fs != null ? fs.segmentCount() : 0),
                    Messages.unparsed("events", fs != null ? fs.totalLogicalEvents() : 0),
                    Messages.unparsed("disk", formatBytes(fs != null ? fs.totalDiskBytes() : 0)),
                    Messages.unparsed("bpe", fs != null ? String.format(Locale.ROOT, "%.1f", fs.bytesPerLogicalEvent()) : "0.0"),
                    Messages.unparsed("ret", fs != null ? fs.retentionDays() : cfg.forensics().retentionDays()),
                    Messages.unparsed("drop", fs != null ? fs.droppedEvents() : 0),
                    Messages.unparsed("v4", ipIdx.ipv4CidrCount()),
                    Messages.unparsed("v6", ipIdx.ipv6CidrCount()),
                    Messages.unparsed("asns", ipIdx.ipv4AsnRangeCount() + ipIdx.ipv6AsnRangeCount()),
                    Messages.unparsed("dasn", ipIdx.droppedAsnCount()),
                    Messages.unparsed("intel", intelLine),
                    Messages.unparsed("tier", m.labelConsentTier(cfg.federation().effectiveConsentTier())),
                    Messages.unparsed("hub", hubLine),
                    Messages.unparsed("spool", spoolSize),
                    Messages.unparsed("sth", sthLine),
                    Messages.unparsed("egress", egressPath),
                    Messages.unparsed("quar", runtime.localStore().activeQuarantineCount())
            ));
        });
    }

    private void handleInspect(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            sender.sendMessage(m.warn("取证引擎尚未就绪或未启用。", "Forensic engine is not active."));
            return;
        }

        if (args.length >= 2 && ("help".equalsIgnoreCase(args[1]) || "?".equals(args[1]))) {
            sender.sendMessage(m.info(
                    "用法: /ys inspect [半径] [天数] [行为人] | 控制台: /ys inspect <世界> <x> <y> <z> [半径] [天数] [行为人]",
                    "Usage: /ys inspect [radius] [days] [actor] | Console: /ys inspect <world> <x> <y> <z> [radius] [days] [actor]"
            ));
            return;
        }
        String world;
        int x, y, z;
        int radius = runtime.config().forensics().playerInspectRadius();
        int days = 30;
        String actorFilter = null;

        if (sender instanceof Player player && (args.length <= 4 && (args.length < 2 || isInteger(args[1])))) {
            Location loc = player.getLocation();
            world = loc.getWorld() != null ? loc.getWorld().getName() : "world";
            x = loc.getBlockX();
            y = loc.getBlockY();
            z = loc.getBlockZ();
            if (args.length >= 2) radius = clamp(parseIntOr(args[1], radius), 1, 128);
            if (args.length >= 3) days = clamp(parseIntOr(args[2], days), 1, 365);
            if (args.length >= 4) actorFilter = args[3];
        } else if (args.length >= 5) {
            // /ys inspect <world> <x> <y> <z> [radius] [days] [actor]
            world = args[1];
            x = parseIntOr(args[2], 0);
            y = parseIntOr(args[3], 64);
            z = parseIntOr(args[4], 0);
            if (args.length >= 6) radius = clamp(parseIntOr(args[5], radius), 1, 128);
            if (args.length >= 7) days = clamp(parseIntOr(args[6], days), 1, 365);
            if (args.length >= 8) actorFilter = args[7];
        } else {
            // Console default fallback: world 0,64,0
            world = Bukkit.getWorlds().isEmpty() ? "world" : Bukkit.getWorlds().get(0).getName();
            x = 0;
            y = 64;
            z = 0;
            if (args.length >= 2) radius = clamp(parseIntOr(args[1], radius), 1, 128);
            if (args.length >= 3) days = clamp(parseIntOr(args[2], days), 1, 365);
            if (args.length >= 4) actorFilter = args[3];
        }

        final String fWorld = world, fActor = actorFilter;
        final int fx = x, fy = y, fz = z, fRad = radius, fDays = days;
        runAsyncWithReplies(sender, () -> {
            long now = Instant.now().getEpochSecond();
            ForensicQuery q = new ForensicQuery(
                    fWorld, fx, fy, fz, fRad, fActor, null,
                    Math.max(0L, now - (long) fDays * 86_400L), now, 20, true
            );
            List<ForensicRecord> records;
            try {
                records = engine.query(q);
            } catch (IOException e) {
                return List.of(m.error("查询失败: <e>", "Inspect failed: <e>", Messages.unparsed("e", e.getMessage())));
            }
            if (records.isEmpty()) {
                return List.of(m.warn(
                        "在 <w> (<x>,<y>,<z>) 半径 <r> 格过去 <d> 天内未找到取证记录。",
                        "No forensic records found at <w> (<x>,<y>,<z>) r=<r> over <d> days.",
                        Messages.unparsed("w", fWorld), Messages.unparsed("x", fx), Messages.unparsed("y", fy),
                        Messages.unparsed("z", fz), Messages.unparsed("r", fRad), Messages.unparsed("d", fDays)
                ));
            }
            List<Component> lines = new ArrayList<>(records.size() + 1);
            lines.add(m.success(
                    "取证记录 (<n> 条, <w> <x>,<y>,<z> r=<r> <d>天):",
                    "Forensic records (<n> shown, <w> <x>,<y>,<z> r=<r> <d>d):",
                    Messages.unparsed("n", records.size()), Messages.unparsed("w", fWorld),
                    Messages.unparsed("x", fx), Messages.unparsed("y", fy), Messages.unparsed("z", fz),
                    Messages.unparsed("r", fRad), Messages.unparsed("d", fDays)
            ));
            for (ForensicRecord rec : records) {
                lines.add(m.formatForensicRecord(rec));
            }
            return lines;
        });
    }

    private void handleRisk(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (args.length < 2) {
            sender.sendMessage(m.warn("用法: /ys risk <玩家名|UUID>", "Usage: /ys risk <player|UUID>"));
            return;
        }
        PlayerIdentity id = runtime.resolvePlayerByName(args[1]);
        runAsyncWithReplies(sender, () -> {
            SentinelPluginRuntime.EvaluatedRiskResult res = runtime.evaluatePlayerRisk(id);
            return List.of(m.formatRiskProfile(
                    res.profile(), res.localPolicyAction(), res.sourceTag(), res.quarantined(), res.foreignPunishments()
            ));
        });
    }

    private void handleIp(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        IpIntelService ipSvc = runtime.ipIntelService();
        if (ipSvc == null) {
            sender.sendMessage(m.warn("IPDB 服务未启用或正在启动。", "IPDB service is disabled or starting."));
            return;
        }
        if (args.length < 2) {
            sender.sendMessage(m.warn("用法: /ys ip <IP地址|refresh>", "Usage: /ys ip <address|refresh>"));
            return;
        }
        if ("refresh".equalsIgnoreCase(args[1])) {
            if (!sender.hasPermission("yunqisentinel.admin")) {
                sender.sendMessage(m.noPermission());
                return;
            }
            sender.sendMessage(m.info("正在异步刷新离线 IPDB 开源情报源...", "Refreshing open IPDB feeds asynchronously..."));
            ipSvc.refreshFeedsAsync().thenAccept(rep -> dispatchReply(sender, () -> {
                DualStackIpIndex idx = ipSvc.currentIndex();
                long totalFeeds = rep.feedResults().size();
                long failedFeeds = rep.feedResults().stream()
                        .filter(r -> r.status() == IpIntelService.FeedRefreshStatus.FAILED)
                        .count();
                long okFeeds = totalFeeds - failedFeeds;
                String mirrorHint = failedFeeds > 0
                        ? m.tr("（有 " + failedFeeds + " 个源失败，如在国内网络请在 config.yml 配置 ipdb.github-mirror）",
                               " (" + failedFeeds + " feed(s) failed; check network or configure ipdb.github-mirror)")
                        : "";
                sender.sendMessage(m.success(
                        "IPDB 刷新完成 (<ms>ms): 情报源 <ok>/<tot>, IPv4=<v4>, IPv6=<v6>, 恶意ASN=<dasn><hint>",
                        "IPDB refreshed (<ms>ms): feeds <ok>/<tot>, IPv4=<v4>, IPv6=<v6>, DroppedASNs=<dasn><hint>",
                        Messages.unparsed("ms", rep.elapsedMillis()),
                        Messages.unparsed("ok", okFeeds),
                        Messages.unparsed("tot", totalFeeds),
                        Messages.unparsed("v4", idx.ipv4CidrCount()),
                        Messages.unparsed("v6", idx.ipv6CidrCount()),
                        Messages.unparsed("dasn", idx.droppedAsnCount()),
                        Messages.unparsed("hint", mirrorHint)
                ));
            }));
            return;
        }

        Optional<IpRiskVerdict> verdict = ipSvc.tryLookup(args[1]);
        if (verdict.isEmpty()) {
            sender.sendMessage(m.error("无效的 IPv4/IPv6 地址: <ip>", "Invalid IPv4/IPv6 address: <ip>", Messages.unparsed("ip", args[1])));
            return;
        }
        sender.sendMessage(m.formatIpVerdict(args[1], verdict.get()));
    }

    private void handleStaffReport(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.admin")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        if (args.length < 4) {
            sender.sendMessage(m.warn("用法: /ys report <玩家> <分类> <原因...>", "Usage: /ys report <player> <category> <reason...>"));
            return;
        }
        IncidentCategory cat;
        try {
            cat = IncidentCategory.valueOf(args[2].trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            sender.sendMessage(m.error("无效分类: <c>", "Invalid category: <c>", Messages.unparsed("c", args[2])));
            return;
        }
        String reason = joinArgs(args, 3).strip();
        PlayerIdentity target = checkedTarget(runtime, sender, args[1], reason);
        if (target == null) return;
        PlayerIdentity reporter = (sender instanceof Player p)
                ? runtime.resolveIdentity(p.getUniqueId(), p.getName())
                : PlayerIdentity.offline(runtime.serverKeyId(), "00000000-0000-0000-0000-000000000000", "CONSOLE");
        boolean priv = runtime.isPrivilegedOffline(UUID.fromString(target.uuid()));

        String world = (sender instanceof Player p && p.getLocation().getWorld() != null) ? p.getLocation().getWorld().getName() : null;
        Integer x = (sender instanceof Player p) ? p.getLocation().getBlockX() : null;
        Integer y = (sender instanceof Player p) ? p.getLocation().getBlockY() : null;
        Integer z = (sender instanceof Player p) ? p.getLocation().getBlockZ() : null;

        runAsyncWithReplies(sender, () -> {
            SentinelPluginRuntime.ReportSubmissionResult res = runtime.submitReport(reporter, target, priv, cat, reason, world, x, y, z);
            return List.of(m.formatReportSubmitted(
                    res.report().reportId(), target.username(),
                    m.isChinese() ? cat.labelZh() : cat.labelEn(),
                    res.report().reason(), res.bundleSha256(), res.appealToken(), res.deliveryStatus(), priv
            ));
        });
    }

    static final long CONFIRM_NANOS = TimeUnit.SECONDS.toNanos(30);
    static final long QUARANTINE_SECONDS = 300L;
    static final long RESTRICTION_SECONDS = 3600L;
    private static final UUID ZERO = new UUID(0, 0);
    private final Confirmations confirmations = new Confirmations();

    record ManualRequest(String input, PlayerIdentity target, EnforcementAction action, String reason, boolean localOnly) {
        long seconds() {
            return action == EnforcementAction.SOFT_QUARANTINE ? QUARANTINE_SECONDS : RESTRICTION_SECONDS;
        }
    }

    // The confirmation contains no editable payload. Replace older previews, consume before dispatch.
    static final class Confirmations {
        private record Pending(String token, ManualRequest request, long started) {}
        private final Map<Object, Pending> pending = new HashMap<>();

        synchronized String preview(Object actor, ManualRequest request, long now) {
            pending.values().removeIf(p -> now - p.started() >= CONFIRM_NANOS);
            String token = UUID.randomUUID().toString();
            pending.put(actor, new Pending(token, request, now));
            return token;
        }

        synchronized ManualRequest take(Object actor, String token, long now) {
            Pending p = pending.remove(actor);
            return p != null && p.token().equals(token) && now - p.started() >= 0
                    && now - p.started() < CONFIRM_NANOS ? p.request() : null;
        }

        synchronized void cancelTarget(String uuid) {
            pending.values().removeIf(p -> p.request().target().uuid().equalsIgnoreCase(uuid));
        }
    }

    static boolean validReason(String reason) {
        return reason != null && reason.length() <= 256 && reason.codePoints().anyMatch(Character::isLetterOrDigit)
                && reason.codePoints().noneMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT
                || c == '§' || c == 0x2028 || c == 0x2029);
    }

    static UUID explicitId(String raw) {
        if (raw == null || !raw.matches("(?i)[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")) return null;
        return UUID.fromString(raw.length() == 36 ? raw : raw.replaceFirst(
                "(.{8})(.{4})(.{4})(.{4})(.{12})", "$1-$2-$3-$4-$5"));
    }

    static boolean playerName(String name) {
        return name != null && name.matches("[.A-Za-z0-9_+-]{1,32}") && explicitId(name) == null;
    }

    // Do not mint OfflinePlayer UUIDs or treat unverified report history as proof of a local player.
    static PlayerIdentity knownTarget(SentinelPluginRuntime runtime, String raw) {
        UUID id = explicitId(raw);
        if (ZERO.equals(id) || (id == null && !playerName(raw))) return null;
        Player online = id == null ? Bukkit.getPlayerExact(raw) : Bukkit.getPlayer(id);
        OfflinePlayer found = online != null ? online : id == null
                ? Bukkit.getOfflinePlayerIfCached(raw) : Bukkit.getOfflinePlayer(id);
        if (found == null || (online == null && !found.hasPlayedBefore()) || ZERO.equals(found.getUniqueId())
                || !playerName(found.getName()) || (id == null && !raw.equalsIgnoreCase(found.getName()))) return null;
        return runtime.resolveIdentity(found.getUniqueId(), found.getName());
    }

    static boolean otherPlayer(UUID actor, PlayerIdentity target) {
        UUID id = target == null ? null : explicitId(target.uuid());
        return id != null && !ZERO.equals(id) && !id.equals(actor);
    }

    static PlayerIdentity checkedTarget(SentinelPluginRuntime runtime, CommandSender sender, String raw, String reason) {
        Messages m = runtime.messages();
        if (!validReason(reason)) {
            sender.sendMessage(m.warn("请填写具体原因（不超过 256 字符，不含控制符或颜色码）。",
                    "Provide a specific reason (up to 256 characters, without control or color codes)."));
            return null;
        }
        PlayerIdentity target = knownTarget(runtime, raw);
        if (!otherPlayer(sender instanceof Player p ? p.getUniqueId() : null, target)) {
            sender.sendMessage(m.warn("请指定其他已在本服登录过的玩家，使用完整名称或 UUID。",
                    "Specify another known local player by exact name or UUID."));
            return null;
        }
        return target;
    }

    static boolean canModerate(boolean staff, boolean admin) {
        return staff && admin;
    }

    static boolean release(String arg) {
        return "off".equalsIgnoreCase(arg) || "clear".equalsIgnoreCase(arg) || "remove".equalsIgnoreCase(arg);
    }

    static EnforcementAction manualAction(String raw) {
        return switch (raw.toUpperCase(Locale.ROOT)) {
            case "DENY_JOIN", "TEMP_BAN", "SOFT_QUARANTINE", "STAFF_ALERT" -> EnforcementAction.valueOf(raw.toUpperCase(Locale.ROOT));
            default -> null;
        };
    }

    private void handleManual(CommandSender sender, String sub, String[] args) {
        Messages m = runtime.messages();
        Object actor = sender instanceof Player p ? p.getUniqueId() : sender;
        if (!canModerate(sender.hasPermission("yunqisentinel.staff"), sender.hasPermission("yunqisentinel.admin"))
                || !(sender instanceof Player
                || sender instanceof ConsoleCommandSender || sender instanceof RemoteConsoleCommandSender)) {
            confirmations.take(actor, null, System.nanoTime());
            sender.sendMessage(m.noPermission());
            return;
        }
        if (sub.equals("confirm")) {
            ManualRequest request = confirmations.take(actor, args.length == 2 ? args[1] : null, System.nanoTime());
            if (request == null || !request.target().equals(checkedTarget(runtime, sender, request.input(), request.reason()))) {
                sender.sendMessage(m.warn("确认无效、已过期或目标已变化，请重新核对。",
                        "Confirmation invalid, expired or target changed. Review again."));
                return;
            }
            applyManual(sender, request);
            return;
        }
        boolean local = sub.equals("quarantine");
        if (local && args.length >= 3 && release(args[2])) {
            clearQuarantine(sender, args[1]);
            return;
        }
        if (args.length < 4 || (local && !"on".equalsIgnoreCase(args[2]))) {
            sender.sendMessage(local ? m.warn("用法: /ys quarantine <玩家> on <原因...> 或 /ys quarantine <玩家> off",
                    "Usage: /ys quarantine <player> on <reason...> or /ys quarantine <player> off")
                    : m.warn("用法: /ys punish <玩家> <DENY_JOIN|TEMP_BAN|SOFT_QUARANTINE|STAFF_ALERT> <原因...>",
                    "Usage: /ys punish <player> <DENY_JOIN|TEMP_BAN|SOFT_QUARANTINE|STAFF_ALERT> <reason...>"));
            return;
        }
        EnforcementAction action = local ? EnforcementAction.SOFT_QUARANTINE : manualAction(args[2]);
        if (action == null) {
            sender.sendMessage(m.error("无效处置动作。", "Unsupported action."));
            return;
        }
        String reason = joinArgs(args, 3).strip();
        PlayerIdentity target = checkedTarget(runtime, sender, args[1], reason);
        if (target == null) return;
        ManualRequest request = new ManualRequest(args[1], target, action, reason, local);
        String token = confirmations.preview(actor, request, System.nanoTime());
        String scope = local ? m.tr("仅本地", "local only") : m.tr("本地，可能同步", "local, may sync");
        sender.sendMessage(m.warn("待确认：<p> (<id>) · <act> · <sec> 秒 · <scope> · 原因：<reason>\n30 秒内输入 /ys confirm <token>",
                "Review: <p> (<id>) · <act> · <sec>s · <scope> · Reason: <reason>\nWithin 30s type /ys confirm <token>",
                Messages.unparsed("p", target.username()), Messages.unparsed("id", target.uuid()),
                Messages.unparsed("act", action.name()), Messages.unparsed("sec", request.seconds()),
                Messages.unparsed("scope", scope), Messages.unparsed("reason", reason), Messages.unparsed("token", token))
                .clickEvent(net.kyori.adventure.text.event.ClickEvent.suggestCommand("/ys confirm " + token)));
    }

    private void applyManual(CommandSender sender, ManualRequest request) {
        Messages m = runtime.messages();
        PlayerIdentity target = request.target();
        EnforcementAction action = request.action();
        String reason = request.reason();
        UUID id = UUID.fromString(target.uuid());
        if (request.localOnly()) {
            runtime.localStore().setQuarantine(target, "Manual quarantine by " + sender.getName() + ": " + reason,
                    sender.getName(), runtime.isPrivilegedOffline(id), request.seconds());
            sender.sendMessage(m.info("已对 <p> 设置 <sec> 秒临时隔离。", "Temporary quarantine for <p>: <sec>s.",
                    Messages.unparsed("p", target.username()), Messages.unparsed("sec", request.seconds())));
            return;
        }
        Player onlineTarget = Bukkit.getPlayer(id);
        runAsyncWithReplies(sender, () -> {
            long expires = Instant.now().getEpochSecond() + request.seconds();
            PunishmentSyncEvent ev = runtime.publishLocalAndFederatedPunishment(target, action, reason, expires);
            if (onlineTarget != null && (action == EnforcementAction.DENY_JOIN || action == EnforcementAction.TEMP_BAN)) {
                runtime.scheduler().runEntity(onlineTarget, () -> {
                    if (onlineTarget.isOnline()) {
                        onlineTarget.kick(m.formatDenyJoinScreen(
                                runtime.config().serverName(),
                                null,
                                reason + m.tr("；截止：", "; until: ") + Instant.ofEpochSecond(expires), ev.bundleSha256(), ev.eventId(),
                                m.tr("申诉请提供处罚编号 " + ev.eventId(), "Reference punishment ID " + ev.eventId() + " to appeal.")
                        ));
                    }
                });
            }
            return List.of(m.success(
                    "已记录处置 <aqua><id></aqua>: <white><p></white> -> <yellow><act></yellow> (<reason>)",
                    "Recorded action <aqua><id></aqua>: <white><p></white> -> <yellow><act></yellow> (<reason>)",
                    Messages.unparsed("id", ev.eventId()),
                    Messages.unparsed("p", target.username()),
                    Messages.unparsed("act", m.isChinese() ? (action.labelZh() + " (" + action.name() + ")") : action.name()),
                    Messages.unparsed("reason", reason)
            ));
        });
    }

    private void handleRevoke(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.admin")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        if (args.length < 3) {
            sender.sendMessage(m.warn("用法: /ys revoke <处罚事件ID> <撤销原因...>", "Usage: /ys revoke <eventId> <reason...>"));
            return;
        }
        String eventId = args[1];
        String reason = joinArgs(args, 2);
        runAsyncWithReplies(sender, () -> {
            boolean ok = runtime.revokePunishment(eventId, reason);
            if (ok) {
                return List.of(m.success("已撤销处罚 <aqua><id></aqua> (<reason>)。", "Revoked punishment <aqua><id></aqua> (<reason>).",
                        Messages.unparsed("id", eventId), Messages.unparsed("reason", reason)));
            }
            return List.of(m.warn("本地未找到该处罚记录且 Hub 未启用/未接受: <id>", "Punishment ID not found locally and not accepted by Hub: <id>",
                    Messages.unparsed("id", eventId)));
        });
    }

    private void clearQuarantine(CommandSender sender, String input) {
        Messages m = runtime.messages();
        // Permit release by UUID even after cache eviction, including self-release.
        PlayerIdentity target = knownTarget(runtime, input);
        if (target == null) target = runtime.resolvePlayerByName(input);
        confirmations.cancelTarget(target.uuid());
        boolean removed = runtime.localStore().clearQuarantine(target.uuid());
        runtime.anomalyShield().clearWindow(target.canonicalKey());
        sender.sendMessage(removed
                ? m.success("已解除 <white><p></white> 的软隔离状态。", "Cleared Soft Quarantine for <white><p></white>.", Messages.unparsed("p", target.username()))
                : m.warn("<white><p></white> 当前未处于软隔离状态。", "<white><p></white> is not currently quarantined.", Messages.unparsed("p", target.username())));
    }

    private void handleBrake(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        if (args.length < 2) {
            sender.sendMessage(m.info(
                    "实验性紧急熔断当前状态: " + (cfg.emergencyBrake().enabled() ? "<red><bold>已开启</bold></red>" : "<green>已关闭(安全默认)</green>")
                            + " | 用法: /ys brake <on|off>",
                    "Experimental Emergency Brake: " + (cfg.emergencyBrake().enabled() ? "<red><bold>ENABLED</bold></red>" : "<green>DISABLED (Safe Default)</green>")
                            + " | Usage: /ys brake <on|off>"
            ));
            return;
        }
        if (!sender.hasPermission("yunqisentinel.owner")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        boolean enable;
        if ("on".equalsIgnoreCase(args[1]) || "true".equalsIgnoreCase(args[1])) {
            enable = true;
        } else if ("off".equalsIgnoreCase(args[1]) || "false".equalsIgnoreCase(args[1])) {
            enable = false;
        } else {
            sender.sendMessage(m.warn("用法: /ys brake <on|off>", "Usage: /ys brake <on|off>"));
            return;
        }
        SentinelConfig updated = SentinelConfig.setEmergencyBrakeEnabled(runtime.plugin(), enable);
        runtime.applyUpdatedConfig(updated);
        sender.sendMessage(enable
                ? m.warn("已启用实验性紧急熔断 (已保存至 config.yml)：检测到严重炸服/刷实体风暴时按配置拦截相关动作，账号隔离须另行开启。",
                         "EXPERIMENTAL Emergency Brake ENABLED (saved): severe TNT/NPC storms use configured actions; account quarantine is opt-in.")
                : m.success("已关闭实验性紧急熔断 (恢复安全默认并保存至 config.yml)。",
                            "Experimental Emergency Brake DISABLED (safe default restored & saved)."));
    }

    private void handlePurge(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.owner")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            sender.sendMessage(m.warn("取证引擎尚未就绪。", "Forensic engine is not active."));
            return;
        }
        int days = args.length >= 2 ? clamp(parseIntOr(args[1], runtime.config().forensics().retentionDays()), 0, 365)
                : runtime.config().forensics().retentionDays();
        runAsyncWithReplies(sender, () -> {
            long start = System.nanoTime();
            try {
                int removed = engine.purgeOlderThan(days);
                long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
                return List.of(m.success(
                        "O(1) 过期取证清理完成 (<ms>ms): 删除 <n> 个超过 <d> 天的 .yqseg 数据段。",
                        "O(1) retention purge completed (<ms>ms): removed <n> .yqseg segment(s) older than <d> day(s).",
                        Messages.unparsed("ms", elapsedMs), Messages.unparsed("n", removed), Messages.unparsed("d", days)
                ));
            } catch (IOException e) {
                return List.of(m.error("清理失败: <e>", "Purge failed: <e>", Messages.unparsed("e", e.getMessage())));
            }
        });
    }

    static Optional<SimulateRequest> parseSimulateArgs(String[] args) {
        if (args == null || args.length < 3) {
            return Optional.empty();
        }
        AnomalyShieldService.SimulationType type;
        if ("tnt".equalsIgnoreCase(args[1])) {
            type = AnomalyShieldService.SimulationType.TNT;
        } else if ("npc".equalsIgnoreCase(args[1])) {
            type = AnomalyShieldService.SimulationType.NPC;
        } else {
            return Optional.empty();
        }
        String actorName = args[2];
        int count = 25;
        Boolean explicitPriv = null;
        if (args.length >= 4) {
            if (isInteger(args[3])) {
                count = clamp(parseIntOr(args[3], 25), 5, 100);
                if (args.length >= 5) {
                    explicitPriv = parsePrivilegedFlag(args[4]);
                }
            } else {
                explicitPriv = parsePrivilegedFlag(args[3]);
            }
        }
        return Optional.of(new SimulateRequest(type, actorName, count, explicitPriv));
    }

    private static Boolean parsePrivilegedFlag(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "privileged", "priv", "admin", "op", "staff", "true", "yes" -> Boolean.TRUE;
            case "normal", "player", "regular", "false", "no" -> Boolean.FALSE;
            default -> null;
        };
    }

    private void handleSimulate(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.admin")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        if (args.length < 3) {
            sender.sendMessage(m.warn(
                    "用法: /ys simulate <tnt|npc> <演练演员名> [次数] [privileged|admin]",
                    "Usage: /ys simulate <tnt|npc> <actorName> [count] [privileged|admin]"
            ));
            return;
        }
        Optional<SimulateRequest> reqOpt = parseSimulateArgs(args);
        if (reqOpt.isEmpty()) {
            sender.sendMessage(m.warn("演练类型仅支持 tnt 或 npc。", "Simulation type must be tnt or npc."));
            return;
        }
        SimulateRequest req = reqOpt.get();
        // The simulation service can trip the real emergency brake. Never feed it a real account.
        PlayerIdentity actor = simulationActor(runtime.serverKeyId(), req.actorName());
        boolean priv = Boolean.TRUE.equals(req.explicitPrivileged());

        String world = (sender instanceof Player p && p.getLocation().getWorld() != null) ? p.getLocation().getWorld().getName() : "world";
        int x = (sender instanceof Player p) ? p.getLocation().getBlockX() : 0;
        int y = (sender instanceof Player p) ? p.getLocation().getBlockY() : 64;
        int z = (sender instanceof Player p) ? p.getLocation().getBlockZ() : 0;

        runAsyncWithReplies(sender, () -> {
            AnomalyShieldService.AnomalyOutcome out = runtime.anomalyShield().simulateSyntheticAnomaly(
                    req.type(), actor, req.count(), priv, world, x, y, z
            );
            return List.of(m.success(
                    "安全演练完成 (未破坏真实方块): type=<t>, actor=<a1>, privileged=<priv>, count=<c>, anomalous=<an>, score=<sc>, brake=<br>, bundle=<hash>",
                    "Safe synthetic simulation finished (0 real blocks modified): type=<t>, actor=<a1>, privileged=<priv>, count=<c>, anomalous=<an>, score=<sc>, brake=<br>, bundle=<hash>",
                    Messages.unparsed("t", req.type().name()),
                    Messages.unparsed("a1", actor.username()),
                    Messages.unparsed("priv", priv),
                    Messages.unparsed("c", req.count()),
                    Messages.unparsed("an", out.anomalous()),
                    Messages.unparsed("sc", out.assessment().abuseScore()),
                    Messages.unparsed("br", out.brakeTriggered()),
                    Messages.unparsed("hash", shortHex(out.bundleSha256()))
            ));
        });
    }

    private void handleUpdate(CommandSender sender) {
        Messages m = runtime.messages();
        UpdateChecker checker = runtime.updateChecker();
        if (checker == null) {
            sender.sendMessage(m.warn("版本检测未启用。", "Update checker is disabled."));
            return;
        }
        sender.sendMessage(m.info("正在检查最新版本...", "Checking latest release asynchronously..."));
        checker.checkAsync().thenAccept(res -> dispatchReply(sender, () -> {
            if (res.status() == UpdateChecker.UpdateCheckResult.Status.UPDATE_AVAILABLE) {
                sender.sendMessage(m.warn(
                        "有新版本可用: <aqua><lat></aqua> (当前 <cur>) - <underlined><url></underlined>",
                        "Update available: <aqua><lat></aqua> (current <cur>) - <underlined><url></underlined>",
                        Messages.unparsed("lat", res.latestVersion()),
                        Messages.unparsed("cur", res.currentVersion()),
                        Messages.unparsed("url", res.releaseUrl())
                ));
            } else if (res.status() == UpdateChecker.UpdateCheckResult.Status.UP_TO_DATE) {
                sender.sendMessage(m.success(
                        "当前已是最新版本 <aqua><cur></aqua>。", "You are running the latest version <aqua><cur></aqua>.",
                        Messages.unparsed("cur", res.currentVersion())
                ));
            } else {
                sender.sendMessage(m.warn("检查更新失败: <err>", "Update check failed: <err>",
                        Messages.unparsed("err", res.errorMessage())));
            }
        }));
    }

    private void handleReload(CommandSender sender) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.admin")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        runtime.reloadConfiguration();
        sender.sendMessage(runtime.messages().success(
                "已重载 config.yml！当前隐私层级: <aqua><tier></aqua>, 紧急熔断: <brake>",
                "Reloaded config.yml! ConsentTier: <aqua><tier></aqua>, EmergencyBrake: <brake>",
                Messages.unparsed("tier", runtime.config().federation().effectiveConsentTier().name()),
                Messages.unparsed("brake", runtime.config().emergencyBrake().enabled() ? "ON" : "OFF")
        ));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!sender.hasPermission("yunqisentinel.staff")) {
            return List.of();
        }
        if (args.length == 1) {
            return filterPrefix(SUBCOMMANDS, args[0]);
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        if (args.length == 2) {
            return switch (sub) {
                case "risk", "report", "punish", "quarantine" -> filterPrefix(onlineNames(), args[1]);
                case "ip" -> filterPrefix(List.of("refresh", "1.1.1.1", "8.8.8.8"), args[1]);
                case "inspect" -> filterPrefix(List.of("8", "16", "32", "64"), args[1]);
                case "join" -> filterPrefix(List.of("https://sentinel.yunqimc.cn", "http://127.0.0.1:18080"), args[1]);
                case "intel" -> filterPrefix(List.of("status", "refresh", "on", "off", "reset-pin"), args[1]);
                case "brake" -> filterPrefix(List.of("on", "off"), args[1]);
                case "simulate" -> filterPrefix(List.of("tnt", "npc"), args[1]);
                case "wizard" -> filterPrefix(List.of("tier", "lang"), args[1]);
                case "purge" -> filterPrefix(List.of("7", "15", "30"), args[1]);
                default -> List.of();
            };
        }
        if (args.length == 3) {
            return switch (sub) {
                case "report" -> filterPrefix(Arrays.stream(IncidentCategory.values()).map(Enum::name).toList(), args[2]);
                case "inspect" -> filterPrefix(List.of("7", "15", "30"), args[2]);
                case "punish" -> filterPrefix(List.of("DENY_JOIN", "TEMP_BAN", "SOFT_QUARANTINE", "STAFF_ALERT"), args[2]);
                case "quarantine" -> filterPrefix(List.of("on", "off"), args[2]);
                case "simulate" -> filterPrefix(onlineNames(), args[2]);
                case "wizard" -> "tier".equalsIgnoreCase(args[1])
                        ? filterPrefix(Arrays.stream(ConsentTier.values()).map(Enum::name).toList(), args[2])
                        : filterPrefix(List.of("zh_CN", "en_US"), args[2]);
                default -> List.of();
            };
        }
        if (args.length == 4 && "inspect".equals(sub)) {
            return filterPrefix(onlineNames(), args[3]);
        }
        if (args.length == 4 && "simulate".equals(sub)) {
            return filterPrefix(List.of("25", "30", "privileged", "admin"), args[3]);
        }
        if (args.length == 5 && "simulate".equals(sub)) {
            return filterPrefix(List.of("privileged", "admin", "normal"), args[4]);
        }
        return List.of();
    }

    /**
     * Executes async command work and delivers formatted messages:
     * <ul>
     *   <li>For {@link RemoteConsoleCommandSender} (RCON / Pterodactyl / MCSManager panels):
     *       awaits up to 4s on a {@link CompletableFuture} and sends all replies directly to
     *       {@code sender.sendMessage(...)} BEFORE {@code onCommand} returns so panels immediately
     *       receive the complete formatted output.</li>
     *   <li>For in-game {@link Player}s and standard console: stays 100% non-blocking async
     *       and replies via Paper/Folia {@code EntityScheduler}/{@code GlobalRegionScheduler}.</li>
     * </ul>
     */
    private void runAsyncWithReplies(CommandSender sender, Supplier<List<Component>> work) {
        if (sender instanceof RemoteConsoleCommandSender) {
            CompletableFuture<List<Component>> future = new CompletableFuture<>();
            runtime.scheduler().runAsync(() -> {
                try {
                    future.complete(work.get());
                } catch (Throwable t) {
                    future.completeExceptionally(t);
                }
            });
            try {
                List<Component> lines = future.get(RCON_WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                if (lines != null) {
                    for (Component line : lines) {
                        if (line != null) {
                            sender.sendMessage(line);
                        }
                    }
                }
            } catch (TimeoutException e) {
                sender.sendMessage(runtime.messages().warn(
                        "后台操作仍在执行中（已超过 4s RCON 等待上限），请查看控制台日志或稍后重试。",
                        "Operation still running in background (exceeded 4s RCON wait budget); check console logs."
                ));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                sender.sendMessage(runtime.messages().error("命令等待被中断。", "Command execution interrupted."));
            } catch (ExecutionException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                sender.sendMessage(runtime.messages().error(
                        "命令执行失败: <err>", "Command failed: <err>",
                        Messages.unparsed("err", cause.getMessage())
                ));
            }
            return;
        }

        runtime.scheduler().runAsync(() -> {
            List<Component> lines;
            try {
                lines = work.get();
            } catch (Throwable t) {
                lines = List.of(runtime.messages().error(
                        "命令执行失败: <err>", "Command failed: <err>",
                        Messages.unparsed("err", t.getMessage())
                ));
            }
            final List<Component> finalLines = lines;
            if (finalLines != null && !finalLines.isEmpty()) {
                dispatchReply(sender, () -> {
                    for (Component line : finalLines) {
                        if (line != null) {
                            sender.sendMessage(line);
                        }
                    }
                });
            }
        });
    }

    private void dispatchReply(CommandSender sender, Runnable task) {
        if (sender instanceof Player p) {
            runtime.scheduler().runEntity(p, () -> { if (p.isOnline()) task.run(); });
        } else {
            runtime.scheduler().runGlobal(task);
        }
    }

    private static List<String> onlineNames() {
        return Bukkit.getOnlinePlayers().stream().map(Player::getName).toList();
    }

    private static List<String> filterPrefix(List<String> list, String prefix) {
        String p = prefix == null ? "" : prefix.toLowerCase(Locale.ROOT);
        return list.stream().filter(s -> s.toLowerCase(Locale.ROOT).startsWith(p)).toList();
    }

    private static String joinArgs(String[] args, int startIdx) {
        StringBuilder sb = new StringBuilder();
        for (int i = startIdx; i < args.length; i++) {
            if (i > startIdx) sb.append(' ');
            sb.append(args[i]);
        }
        return sb.toString();
    }

    private static boolean isInteger(String s) {
        try {
            Integer.parseInt(s);
            return true;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }

    private static int parseIntOr(String raw, int fallback) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    static PlayerIdentity simulationActor(String serverId, String label) {
        return PlayerIdentity.offline(serverId, UUID.randomUUID().toString(), "[SIM]" + label);
    }

    private static String shortHex(String hex) {
        if (hex == null || hex.isBlank()) return "-";
        return hex.length() > 16 ? hex.substring(0, 16) + "..." : hex;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
