package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.AppealCase;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.forensics.SuspectSummary;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.RemoteConsoleCommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;

/**
 * Player &amp; Staff {@code /report} command supporting:
 * <ul>
 *   <li>{@code /report} — opens zero-dependency Player Report GUI</li>
 *   <li>{@code /report here [radius] [days]} — 15-30d no-screenshot nearby suspect investigation</li>
 *   <li>{@code /report submit <target> <category> <reason...>} — direct categorized submission</li>
 *   <li>{@code /report <player> <reason...>} — direct player report with auto-attached signed evidence</li>
 *   <li>{@code /report appeal <reportId> <appealToken> <statement...>} — transparent player appeal</li>
 * </ul>
 */
public final class ReportCommand implements CommandExecutor, TabCompleter {
    private static final long RCON_WAIT_TIMEOUT_MS = 4_000L;
    private final SentinelPluginRuntime runtime;

    public ReportCommand(SentinelPluginRuntime runtime) {
        this.runtime = runtime;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.report")) {
            sender.sendMessage(m.noPermission());
            return true;
        }

        if (args.length == 0) {
            if (sender instanceof Player player) {
                runtime.guiManager().openReportRoot(player);
            } else {
                sender.sendMessage(m.info(
                        "用法: /report <玩家> <原因...> | /report appeal <案件号> <凭证> <说明>",
                        "Usage: /report <player> <reason...> | /report appeal <reportId> <token> <statement...>"
                ));
            }
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        if ("help".equals(sub) || "?".equals(sub)) {
            sender.sendMessage(m.formatReportHelp());
            return true;
        }
        if ("here".equals(sub)) {
            handleReportHere(sender, args);
            return true;
        }
        if ("appeal".equals(sub)) {
            handleAppeal(sender, args);
            return true;
        }
        if ("submit".equals(sub)) {
            handleCategorizedSubmit(sender, args);
            return true;
        }

        // /report <player> <reason...>
        if (args.length < 2) {
            sender.sendMessage(m.warn(
                    "用法: /report (打开举报界面) | /report here [半径] [天数] | /report <玩家名> <详细原因...>",
                    "Usage: /report (GUI) | /report here [radius] [days] | /report <player> <reason...>"
            ));
            return true;
        }
        String targetName = args[0];
        String reason = joinArgs(args, 1);
        submitReportAsync(sender, targetName, IncidentCategory.GRIEF_MASS_DESTRUCTION, reason);
        return true;
    }

    private void handleReportHere(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!(sender instanceof Player player)) {
            sender.sendMessage(m.playerOnly());
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            sender.sendMessage(m.warn("取证引擎正在启动或未开启。", "Forensic engine is initializing or disabled."));
            return;
        }
        int maxRadius = runtime.config().forensics().playerInspectRadius();
        int maxDays = runtime.config().forensics().playerInspectMaxDays();
        int radius = args.length >= 2 ? clamp(parseIntOr(args[1], maxRadius), 2, Math.max(maxRadius, 32)) : maxRadius;
        int days = args.length >= 3 ? clamp(parseIntOr(args[2], maxDays), 1, Math.max(maxDays, 30)) : maxDays;

        Location loc = player.getLocation();
        if (loc.getWorld() == null) return;
        String world = loc.getWorld().getName();
        int x = loc.getBlockX(), y = loc.getBlockY(), z = loc.getBlockZ();

        player.sendMessage(m.info(
                "正在扫描 <aqua><w> (<x>,<y>,<z>)</aqua> 周围 <r> 格过去 <d> 天的破坏/异常记录...",
                "Scanning <aqua><w> (<x>,<y>,<z>)</aqua> within <r> blocks over past <d> days...",
                Messages.unparsed("w", world), Messages.unparsed("x", x), Messages.unparsed("y", y),
                Messages.unparsed("z", z), Messages.unparsed("r", radius), Messages.unparsed("d", days)
        ));

        runtime.scheduler().runAsync(() -> {
            List<SuspectSummary> suspects;
            try {
                suspects = engine.findNearbySuspects(world, x, y, z, radius, days, 10);
            } catch (IOException e) {
                runtime.scheduler().runEntity(player, () -> player.sendMessage(m.error(
                        "取证查询失败: <err>", "Forensic scan failed: <err>", Messages.unparsed("err", e.getMessage())
                )));
                return;
            }
            runtime.scheduler().runEntity(player, () -> {
                if (!player.isOnline()) return;
                if (suspects.isEmpty()) {
                    player.sendMessage(m.warn(
                            "过去 <d> 天内周围 <r> 格没有找到嫌疑记录。可走近受损区域并尝试 <click:run_command:'/report here 32 30'><aqua><underlined>/report here 32 30</underlined></aqua></click> 扩大范围，或输入 <click:run_command:'/report'><gold><underlined>/report</underlined></gold></click> 打开举报中心。",
                            "No suspect activity found within <r> blocks over the past <d> days. Try moving closer, running <click:run_command:'/report here 32 30'><aqua><underlined>/report here 32 30</underlined></aqua></click>, or opening <click:run_command:'/report'><gold><underlined>/report</underlined></gold></click>.",
                            Messages.unparsed("d", days), Messages.unparsed("r", radius)
                    ));
                    return;
                }
                player.sendMessage(m.success(
                        "找到 <n> 位附近嫌疑人（15–30天无截图取证，点击 [一键举报] 填入命令后按回车即可提交，自动附加签名证据）:",
                        "Found <n> nearby suspect(s) (click [Report] to pre-fill the command and press Enter to submit with Ed25519-signed proof):",
                        Messages.unparsed("n", suspects.size())
                ));
                int idx = 1;
                for (SuspectSummary s : suspects) {
                    player.sendMessage(m.formatSuspectLine(idx++, s, radius, days));
                }
            });
        });
    }

    private void handleCategorizedSubmit(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (args.length < 4) {
            sender.sendMessage(m.warn(
                    "用法: /report submit <玩家名> <分类> <原因...>",
                    "Usage: /report submit <player> <category> <reason...>"
            ));
            return;
        }
        IncidentCategory cat = parseCategory(args[2]);
        submitReportAsync(sender, args[1], cat, joinArgs(args, 3));
    }

    private void submitReportAsync(CommandSender sender, String targetName, IncidentCategory cat, String reason) {
        Messages m = runtime.messages();
        if (sender instanceof Player player) {
            long remainingSec = runtime.tryAcquireReportCooldownSeconds(player);
            if (remainingSec > 0L) {
                player.sendMessage(m.warn(
                        "举报冷却中，请等待 <sec> 秒后再试。",
                        "Report cooldown active: please wait <sec>s before submitting another report.",
                        Messages.unparsed("sec", remainingSec)
                ));
                return;
            }
        }
        PlayerIdentity reporterId = (sender instanceof Player p)
                ? runtime.resolveIdentity(p.getUniqueId(), p.getName())
                : PlayerIdentity.offline(runtime.serverKeyId(), "00000000-0000-0000-0000-000000000000", "CONSOLE");

        String world = null;
        Integer x = null, y = null, z = null;
        if (sender instanceof Player p && p.getLocation().getWorld() != null) {
            Location loc = p.getLocation();
            world = loc.getWorld().getName();
            x = loc.getBlockX();
            y = loc.getBlockY();
            z = loc.getBlockZ();
        }
        final String fWorld = world;
        final Integer fx = x, fy = y, fz = z;

        Player onlineTarget = Bukkit.getPlayerExact(targetName);
        PlayerIdentity targetId = onlineTarget != null
                ? runtime.resolveIdentity(onlineTarget.getUniqueId(), onlineTarget.getName())
                : runtime.resolvePlayerByName(targetName);
        boolean targetPrivileged = onlineTarget != null
                ? runtime.isPrivileged(onlineTarget)
                : runtime.isPrivilegedOffline(tryParseUuid(targetId.uuid()));

        if (!(sender instanceof RemoteConsoleCommandSender)) {
            sender.sendMessage(m.info("正在采集本地取证并签名提交...", "Collecting forensic evidence and signing bundle..."));
        }
        runAsyncWithReplies(sender, () -> {
            SentinelPluginRuntime.ReportSubmissionResult res = runtime.submitReport(
                    reporterId, targetId, targetPrivileged, cat, reason, fWorld, fx, fy, fz
            );
            String catLabel = m.isChinese() ? cat.labelZh() : cat.labelEn();
            return List.of(m.formatReportSubmitted(
                    res.report().reportId(),
                    targetId.username(),
                    catLabel,
                    res.report().reason(),
                    res.bundleSha256(),
                    res.appealToken(),
                    res.deliveryStatus(),
                    targetPrivileged
            ));
        });
    }

    private void handleAppeal(CommandSender sender, String[] args) {
        Messages m = runtime.messages();
        if (!sender.hasPermission("yunqisentinel.appeal")) {
            sender.sendMessage(m.noPermission());
            return;
        }
        if (args.length < 4) {
            sender.sendMessage(m.warn(
                    "用法: /report appeal <案件号> <申诉凭证> <申诉说明...>",
                    "Usage: /report appeal <reportId> <appealToken> <statement...>"
            ));
            return;
        }
        String reportId = args[1];
        String token = args[2];
        String statement = joinArgs(args, 3);
        PlayerIdentity appellant = (sender instanceof Player p)
                ? runtime.resolveIdentity(p.getUniqueId(), p.getName())
                : PlayerIdentity.offline(runtime.serverKeyId(), "00000000-0000-0000-0000-000000000000", "CONSOLE");

        runAsyncWithReplies(sender, () -> {
            Optional<AppealCase> appealOpt = runtime.submitAppeal(reportId, token, appellant, statement);
            if (appealOpt.isPresent()) {
                AppealCase a = appealOpt.get();
                return List.of(m.success(
                        "申诉已受理！申诉单号: <aqua><aid></aqua> (案件 <rid>, 状态: <st>)",
                        "Appeal submitted! Appeal ID: <aqua><aid></aqua> (Report <rid>, status: <st>)",
                        Messages.unparsed("aid", a.appealId()),
                        Messages.unparsed("rid", a.reportId()),
                        Messages.unparsed("st", m.labelAppealStatus(a.status()))
                ));
            }
            return List.of(m.error(
                    "申诉提交失败：案件号或申诉凭证无效，请核对后重试。",
                    "Appeal submission failed: invalid reportId or appealToken."
            ));
        });
    }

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
                        "后台操作仍在执行中（已超过 4s RCON 等待上限），请查看控制台日志。",
                        "Operation still running in background (exceeded 4s RCON wait budget); check console logs."
                ));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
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
                Runnable deliver = () -> {
                    for (Component line : finalLines) {
                        if (line != null) {
                            sender.sendMessage(line);
                        }
                    }
                };
                if (sender instanceof Player p) {
                    runtime.scheduler().runEntity(p, () -> { if (p.isOnline()) deliver.run(); });
                } else {
                    runtime.scheduler().runGlobal(deliver);
                }
            }
        });
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            List<String> opts = new ArrayList<>();
            opts.add("here");
            opts.add("appeal");
            opts.add("submit");
            for (Player p : Bukkit.getOnlinePlayers()) {
                opts.add(p.getName());
            }
            return filterPrefix(opts, args[0]);
        }
        if (args.length == 2 && "here".equalsIgnoreCase(args[0])) {
            return filterPrefix(List.of("8", "16", "32"), args[1]);
        }
        if (args.length == 3 && "here".equalsIgnoreCase(args[0])) {
            return filterPrefix(List.of("7", "15", "30"), args[2]);
        }
        if (args.length == 2 && "submit".equalsIgnoreCase(args[0])) {
            List<String> names = Bukkit.getOnlinePlayers().stream().map(Player::getName).toList();
            return filterPrefix(names, args[1]);
        }
        if (args.length == 3 && "submit".equalsIgnoreCase(args[0])) {
            List<String> cats = Arrays.stream(IncidentCategory.values()).map(Enum::name).toList();
            return filterPrefix(cats, args[2]);
        }
        return List.of();
    }

    static IncidentCategory parseCategory(String raw) {
        if (raw == null || raw.isBlank()) {
            return IncidentCategory.OTHER;
        }
        String trimmed = raw.trim();
        try {
            return IncidentCategory.valueOf(trimmed.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            for (IncidentCategory cat : IncidentCategory.values()) {
                if (cat.labelZh().equalsIgnoreCase(trimmed) || cat.labelEn().equalsIgnoreCase(trimmed)) {
                    return cat;
                }
            }
            return switch (trimmed.toLowerCase(Locale.ROOT)) {
                case "grief", "destroy", "destruction", "破坏" -> IncidentCategory.GRIEF_MASS_DESTRUCTION;
                case "tnt", "explode", "explosion", "炸服" -> IncidentCategory.TNT_ABUSE;
                case "npc", "entity", "lag", "卡服" -> IncidentCategory.NPC_ENTITY_STORM;
                case "admin", "op", "owner", "staff", "abuse", "滥权" -> IncidentCategory.ADMIN_POWER_ABUSE;
                case "theft", "steal", "chest", "container", "偷盗", "偷窃" -> IncidentCategory.CONTAINER_THEFT;
                case "evasion", "alt", "ban_evasion", "小号" -> IncidentCategory.BAN_EVASION;
                case "exploit", "crash", "bug", "崩服" -> IncidentCategory.EXPLOIT_CRASH;
                case "cheat", "pvp", "combat", "作弊" -> IncidentCategory.CHEAT_COMBAT;
                case "xray", "矿透" -> IncidentCategory.CHEAT_XRAY;
                case "raid", "harassment", "骚扰" -> IncidentCategory.HARASSMENT_RAID;
                case "false", "false_report", "诬告" -> IncidentCategory.FALSE_REPORT_ABUSE;
                default -> IncidentCategory.OTHER;
            };
        }
    }

    private static List<String> filterPrefix(List<String> candidates, String prefix) {
        String p = prefix == null ? "" : prefix.toLowerCase(Locale.ROOT);
        return candidates.stream().filter(s -> s.toLowerCase(Locale.ROOT).startsWith(p)).toList();
    }

    private static String joinArgs(String[] args, int startIdx) {
        StringBuilder sb = new StringBuilder();
        for (int i = startIdx; i < args.length; i++) {
            if (i > startIdx) sb.append(' ');
            sb.append(args[i]);
        }
        return sb.toString();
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

    private static UUID tryParseUuid(String raw) {
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException e) {
            return new UUID(0L, 0L);
        }
    }
}
