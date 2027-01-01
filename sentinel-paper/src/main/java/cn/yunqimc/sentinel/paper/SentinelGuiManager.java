package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.ForensicQuery;
import cn.yunqimc.sentinel.api.model.ForensicRecord;
import cn.yunqimc.sentinel.api.model.IncidentCategory;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.ReportStatus;
import cn.yunqimc.sentinel.client.FederationClient;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.forensics.ForensicStats;
import cn.yunqimc.sentinel.forensics.SuspectSummary;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.TextDecoration;
import net.kyori.adventure.text.minimessage.tag.resolver.TagResolver;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.Material;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.inventory.ClickType;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.InventoryHolder;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.inventory.meta.SkullMeta;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Zero-dependency native Paper {@link InventoryHolder} GUI system with strict anti-dupe protection.
 *
 * <p>Provides:
 * <ul>
 *   <li>Player {@code /report} GUIs: Root Report Menu, Nearby 15-30d Suspect Picker, Online Player/Admin Picker, and 1-Click Category Picker.</li>
 *   <li>Admin {@code /ys} Control Center (54 slots): Setup Wizard, Forensic Inspector, Reports Queue, Anomaly Shield, Federation &amp; IPDB Status, and Self-Diagnostics.</li>
 * </ul>
 */
public final class SentinelGuiManager implements Listener {

    public enum MenuType {
        REPORT_ROOT,
        REPORT_NEARBY_SUSPECTS,
        REPORT_ONLINE_PLAYERS,
        REPORT_CATEGORY_PICKER,
        ADMIN_CONTROL_CENTER,
        ADMIN_SETUP_WIZARD,
        ADMIN_FORENSIC_INSPECTOR,
        ADMIN_REPORTS_QUEUE,
        ADMIN_ANOMALY_SHIELD,
        ADMIN_FEDERATION_IPDB,
        ADMIN_REVIEW_CONFIRM
    }

    /**
     * Custom {@link InventoryHolder} marking YunqiSentinel menus so all clicks, shift-clicks,
     * number-key swaps, offhand swaps, and drags are strictly cancelled (zero item duplication).
     */
    public static final class SentinelMenuHolder implements InventoryHolder {
        private final MenuType type;
        private final Map<Integer, Consumer<InventoryClickEvent>> actions = new HashMap<>();
        private Inventory inventory;
        private final UUID viewer;

        public SentinelMenuHolder(MenuType type) {
            this(type, null);
        }

        private SentinelMenuHolder(MenuType type, Player viewer) {
            this.type = type;
            this.viewer = viewer == null ? null : viewer.getUniqueId();
        }

        public MenuType type() {
            return type;
        }

        void bindInventory(Inventory inv) {
            this.inventory = inv;
        }

        void setAction(int slot, Consumer<InventoryClickEvent> action) {
            actions.put(slot, action);
        }

        void dispatch(int slot, InventoryClickEvent event) {
            Consumer<InventoryClickEvent> handler = actions.get(slot);
            if (handler != null) {
                handler.accept(event);
            }
        }

        @Override
        public Inventory getInventory() {
            return inventory;
        }
    }

    private final SentinelPluginRuntime runtime;

    public SentinelGuiManager(SentinelPluginRuntime runtime) {
        this.runtime = runtime;
    }

    // -------------------------------------------------------------------------
    // Strict Anti-Dupe Event Guards
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onMenuClick(InventoryClickEvent event) {
        Inventory top = event.getView().getTopInventory();
        if (!(top.getHolder() instanceof SentinelMenuHolder holder)) {
            return;
        }
        // Cancel unconditionally regardless of click type (NUMBER_KEY, SWAP_OFFHAND, MOVE_TO_OTHER_INVENTORY, COLLECT_TO_CURSOR, etc.)
        boolean blocked = event.isCancelled();
        event.setCancelled(true);
        if (blocked || !(event.getWhoClicked() instanceof Player viewer)
                || !viewer.getUniqueId().equals(holder.viewer) || !ordinaryClick(event.getClick())) return;
        String permission = holder.type().name().startsWith("ADMIN_") ? "yunqisentinel.staff" : "yunqisentinel.report";
        if (!viewer.hasPermission(permission)) {
            viewer.sendMessage(runtime.messages().noPermission());
            return;
        }
        if (event.getClickedInventory() == null || !event.getClickedInventory().equals(top)) {
            return;
        }
        holder.dispatch(event.getRawSlot(), event);
    }

    static boolean ordinaryClick(ClickType click) {
        return click == ClickType.LEFT || click == ClickType.RIGHT;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onMenuDrag(InventoryDragEvent event) {
        if (event.getView().getTopInventory().getHolder() instanceof SentinelMenuHolder) {
            event.setCancelled(true);
        }
    }

    // -------------------------------------------------------------------------
    // Player /report GUIs
    // -------------------------------------------------------------------------

    public void openReportRoot(Player player) {
        Messages m = runtime.messages();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.REPORT_ROOT, player);
        Inventory inv = createMenu(holder, 27, m.tr("<aqua><bold>YunqiSentinel 安全举报中心</bold></aqua>", "<aqua><bold>YunqiSentinel Report Center</bold></aqua>"));
        fillBorder(inv, Material.GRAY_STAINED_GLASS_PANE);

        int radius = runtime.config().forensics().playerInspectRadius();
        int days = runtime.config().forensics().playerInspectMaxDays();

        setButton(inv, holder, 11, makeItem(
                Material.SPYGLASS,
                m.tr("<gold><bold>🔍 调查附近破坏 (15–30天无截图取证)</bold></gold>", "<gold><bold>🔍 Investigate Nearby Grief (15-30d)</bold></gold>"),
                List.of(
                        m.tr("<gray>扫描你周围 <aqua>" + radius + " 格</aqua> 过去 <aqua>" + days + " 天</aqua> 的破坏/炸毁/偷窃记录</gray>",
                             "<gray>Scan <aqua>" + radius + " blocks</aqua> around you over the past <aqua>" + days + " days</aqua></gray>"),
                        m.tr("<gray>无需提前截图，自动生成 Ed25519 签名取证包！</gray>",
                             "<gray>No screenshots needed — auto-attaches Ed25519-signed forensic proof!</gray>"),
                        "",
                        m.tr("<yellow>▶ 点击开始异步扫描</yellow>", "<yellow>▶ Click to scan asynchronously</yellow>")
                )
        ), e -> runtime.scheduler().runEntity(player, () -> {
            if (!player.isOnline()) return;
            player.closeInventory();
            openNearbySuspectsGui(player, radius, days);
        }));

        setButton(inv, holder, 13, makeItem(
                Material.SHIELD,
                m.tr("<red><bold>🛡 举报在线玩家 / 管理员 / 服主</bold></red>", "<red><bold>🛡 Report Online Player / Staff / Owner</bold></red>"),
                List.of(
                        m.tr("<gray>选择在线玩家或管理员发起实名/签名举报</gray>", "<gray>Select an online player or privileged staff member</gray>"),
                        m.tr("<gold>公平治理保障：</gold><gray>举报管理员/服主时将自动升级独立治理员复核，</gray>",
                             "<gold>Anti-Abuse Guarantee:</gold> <gray>Reports against Staff/Owners auto-escalate</gray>"),
                        m.tr("<gray>本服管理员无法单方面删除或压制你的举报。</gray>",
                             "<gray>to independent Stewards and cannot be suppressed locally.</gray>"),
                        "",
                        m.tr("<yellow>▶ 点击查看在线列表</yellow>", "<yellow>▶ Click to browse online players</yellow>")
                )
        ), e -> openOnlinePlayerPicker(player));

        setButton(inv, holder, 15, makeItem(
                Material.WRITABLE_BOOK,
                m.tr("<aqua><bold>📜 提交申诉帮助</bold></aqua>", "<aqua><bold>📜 Appeal & Transparency Help</bold></aqua>"),
                List.of(
                        m.tr("<gray>如果你或好友受到联防限制，凭申诉令牌可提交复核</gray>", "<gray>Have an Appeal Token? Submit a transparent review request.</gray>"),
                        m.tr("<gray>命令格式: <white>/report appeal <案件号> <凭证> <理由></white></gray>",
                             "<gray>Command: <white>/report appeal <reportId> <token> <statement></white></gray>"),
                        "",
                        m.tr("<yellow>▶ 点击在聊天栏查看详细指引</yellow>", "<yellow>▶ Click for clickable appeal instructions</yellow>")
                )
        ), e -> runtime.scheduler().runEntity(player, () -> {
            if (!player.isOnline()) return;
            player.closeInventory();
            player.sendMessage(m.info(
                    "申诉命令: <click:suggest_command:'/report appeal <案件号> <凭证> <申诉说明>'><aqua><underlined>/report appeal <案件号> <凭证> <申诉说明></underlined></aqua></click>",
                    "Appeal command: <click:suggest_command:'/report appeal <reportId> <token> <statement>'><aqua><underlined>/report appeal <reportId> <token> <statement></underlined></aqua></click>"
            ));
        }));

        openOnEntityScheduler(player, inv);
    }

    public void openNearbySuspectsGui(Player player, int radius, int days) {
        Messages m = runtime.messages();
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            player.sendMessage(m.warn("取证引擎正在初始化或已关闭，请稍后重试。", "Forensic engine is initializing or disabled."));
            return;
        }
        Location loc = player.getLocation();
        if (loc.getWorld() == null) {
            return;
        }
        String world = loc.getWorld().getName();
        int x = loc.getBlockX(), y = loc.getBlockY(), z = loc.getBlockZ();
        player.sendMessage(m.info(
                "正在检索 <aqua><w> (<x>,<y>,<z>)</aqua> 半径 <r> 格内过去 <d> 天的嫌疑记录...",
                "Scanning <aqua><w> (<x>,<y>,<z>)</aqua> within <r> blocks over past <d> days...",
                Messages.unparsed("w", world), Messages.unparsed("x", x), Messages.unparsed("y", y),
                Messages.unparsed("z", z), Messages.unparsed("r", radius), Messages.unparsed("d", days)
        ));

        runtime.scheduler().runAsync(() -> {
            List<SuspectSummary> suspects;
            try {
                suspects = engine.findNearbySuspects(world, x, y, z, radius, days, 45);
            } catch (IOException ex) {
                runtime.scheduler().runEntity(player, () -> player.sendMessage(m.error(
                        "取证检索失败: <err>", "Forensic query failed: <err>", Messages.unparsed("err", ex.getMessage())
                )));
                return;
            }
            runtime.scheduler().runEntity(player, () -> {
                if (!player.isOnline()) return;
                if (suspects.isEmpty()) {
                    player.sendMessage(m.warn(
                            "过去 <d> 天内周围 <r> 格未发现相关行为记录。可走近受损区域或点击 <click:run_command:'/report here 32 30'><aqua><underlined>/report here 32 30</underlined></aqua></click> 扩大排查范围。",
                            "No suspect activity found within <r> blocks over the past <d> days. Move closer or click <click:run_command:'/report here 32 30'><aqua><underlined>/report here 32 30</underlined></aqua></click> to widen the scan.",
                            Messages.unparsed("d", days), Messages.unparsed("r", radius)
                    ));
                    return;
                }
                SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.REPORT_NEARBY_SUSPECTS, player);
                Inventory inv = createMenu(holder, 54, m.tr("<gold><bold>附近行为记录 (点击发起取证举报)</bold></gold>", "<gold><bold>Nearby Activity (Click to Report)</bold></gold>"));

                int slot = 0;
                for (SuspectSummary s : suspects) {
                    if (slot >= 45) break;
                    List<Component> lore = new ArrayList<>();
                    lore.add(mm(m.tr("<gray>身份类型:</gray> <white><kind></white>", "<gray>Actor Kind:</gray> <white><kind></white>"),
                            Messages.unparsed("kind", m.labelActorKind(s.actorKind()))));
                    if (s.actorKind().isPrivileged()) {
                        lore.add(mm(m.tr("<gold><bold>★ 特权账号 — 将自动升级独立治理员复核</bold></gold>",
                                "<gold><bold>★ Privileged Actor — auto-escalates to Stewards</bold></gold>")));
                    }
                    lore.add(mm(m.tr("<gray>事件总数:</gray> <yellow><cnt></yellow>", "<gray>Total Events:</gray> <yellow><cnt></yellow>"),
                            Messages.unparsed("cnt", s.totalEvents())));
                    String breakdown = s.actionBreakdown().entrySet().stream()
                            .sorted(Map.Entry.<ForensicAction, Integer>comparingByValue().reversed())
                            .limit(4)
                            .map(en -> (m.isChinese() ? en.getKey().labelZh() : en.getKey().labelEn()) + " × " + en.getValue())
                            .collect(Collectors.joining(", "));
                    lore.add(mm(m.tr("<gray>行为分布:</gray> <white><bd></white>", "<gray>Actions:</gray> <white><bd></white>"),
                            Messages.unparsed("bd", breakdown)));
                    lore.add(mm(m.tr("<gray>时间范围:</gray> <aqua><t1> ~ <t2></aqua>", "<gray>Window:</gray> <aqua><t1> ~ <t2></aqua>"),
                            Messages.unparsed("t1", Messages.formatTime(s.firstEpochSec())),
                            Messages.unparsed("t2", Messages.formatTime(s.lastEpochSec()))));
                    lore.add(mm(m.tr("<gray>样例坐标:</gray> <white><x>, <y>, <z></white>", "<gray>Sample Pos:</gray> <white><x>, <y>, <z></white>"),
                            Messages.unparsed("x", s.sampleX()),
                            Messages.unparsed("y", s.sampleY()),
                            Messages.unparsed("z", s.sampleZ())));
                    lore.add(Component.empty());
                    lore.add(mm(m.tr("<gold>▶ 点击选择举报分类并自动打包证据</gold>", "<gold>▶ Click to pick category & auto-attach proof</gold>")));

                    Material icon = s.actorKind().isPrivileged() ? Material.GOLDEN_HELMET
                            : (s.actorKind().isAutomation() ? Material.REDSTONE_BLOCK : Material.PLAYER_HEAD);
                    ItemStack item = makeItemComp(
                            icon,
                            mm("<yellow><bold><actor></bold></yellow>", Messages.unparsed("actor", s.actorName())),
                            lore
                    );

                    PlayerIdentity suspectIdentity = YsCommand.knownTarget(runtime, s.actorName());
                    if (!YsCommand.otherPlayer(player.getUniqueId(), suspectIdentity)
                            || !suspectIdentity.canonicalKey().equalsIgnoreCase(s.actorId())) continue;
                    boolean suspectPrivileged = s.actorKind().isPrivileged()
                            || runtime.isPrivilegedOffline(UUID.fromString(suspectIdentity.uuid()));
                    setButton(inv, holder, slot++, item, e ->
                            openCategoryPicker(player, suspectIdentity, suspectPrivileged, world, s.sampleX(), s.sampleY(), s.sampleZ())
                    );
                }
                setBackButton(inv, holder, 49, () -> openReportRoot(player));
                player.openInventory(inv);
            });
        });
    }

    public void openOnlinePlayerPicker(Player player) {
        Messages m = runtime.messages();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.REPORT_ONLINE_PLAYERS, player);
        Inventory inv = createMenu(holder, 54, m.tr("<red><bold>选择要举报的在线玩家 / 管理员</bold></red>", "<red><bold>Select Online Player / Staff</bold></red>"));

        int slot = 0;
        for (Player target : Bukkit.getOnlinePlayers()) {
            if (player.getUniqueId().equals(target.getUniqueId())) continue;
            if (slot >= 45) break;
            boolean priv = runtime.isPrivileged(target);
            List<Component> lore = new ArrayList<>();
            if (priv) {
                lore.add(mm(m.tr("<gold><bold>★ 特权账号 (管理员/服主)</bold></gold>", "<gold><bold>★ Privileged Actor (Staff/Owner)</bold></gold>")));
                lore.add(mm(m.tr("<gray>举报将自动升级至独立治理员复核！</gray>", "<gray>Auto-escalates to independent Stewards!</gray>")));
            } else {
                lore.add(mm(m.tr("<gray>普通在线玩家</gray>", "<gray>Online Player</gray>")));
            }
            lore.add(Component.empty());
            lore.add(mm(m.tr("<yellow>▶ 点击选择举报类型</yellow>", "<yellow>▶ Click to select category</yellow>")));

            Component headTitle = mm(priv ? "<gold><name></gold>" : "<white><name></white>",
                    Messages.unparsed("name", target.getName()));
            ItemStack head = makePlayerHeadComp(target, headTitle, lore);
            PlayerIdentity targetId = runtime.resolveIdentity(target.getUniqueId(), target.getName());
            Location loc = player.getLocation();
            String world = loc.getWorld() != null ? loc.getWorld().getName() : "world";
            setButton(inv, holder, slot++, head, e ->
                    openCategoryPicker(player, targetId, priv, world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ())
            );
        }
        setButton(inv, holder, 45, makeItem(
                Material.NAME_TAG,
                m.tr("<aqua><bold>💡 举报离线玩家 / 管理员？</bold></aqua>", "<aqua><bold>💡 Report an Offline Player / Staff?</bold></aqua>"),
                List.of(
                        m.tr("<gray>对方已下线也没关系！可在聊天栏直接输入：</gray>", "<gray>You can still report offline players or staff:</gray>"),
                        m.tr("<white>/report <玩家名> <详细原因></white>", "<white>/report <player> <reason...></white>"),
                        m.tr("<gray>或前往被破坏处使用 <gold>/report here</gold> 无截图追查！</gray>",
                             "<gray>Or stand near grief and run <gold>/report here</gold>!</gray>")
                )
        ), e -> runtime.scheduler().runEntity(player, () -> {
            if (!player.isOnline()) return;
            player.closeInventory();
            player.sendMessage(m.formatReportHelp());
        }));
        setBackButton(inv, holder, 49, () -> openReportRoot(player));
        openOnEntityScheduler(player, inv);
    }

    public void openCategoryPicker(
            Player reporter,
            PlayerIdentity target,
            boolean targetIsPrivileged,
            String world,
            int x,
            int y,
            int z
    ) {
        Messages m = runtime.messages();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.REPORT_CATEGORY_PICKER, reporter);
        Component title = mm(
                m.tr("<gold><bold>选择举报分类: </bold></gold><white><target></white>",
                     "<gold><bold>Select Category: </bold></gold><white><target></white>"),
                Messages.unparsed("target", target.username())
        );
        Inventory inv = createMenu(holder, 27, title);
        fillBorder(inv, Material.GRAY_STAINED_GLASS_PANE);

        record CatChoice(int slot, IncidentCategory cat, Material mat) {}
        List<CatChoice> choices = List.of(
                new CatChoice(10, IncidentCategory.GRIEF_MASS_DESTRUCTION, Material.DIAMOND_PICKAXE),
                new CatChoice(11, IncidentCategory.TNT_ABUSE, Material.TNT),
                new CatChoice(12, IncidentCategory.NPC_ENTITY_STORM, Material.ARMOR_STAND),
                new CatChoice(13, IncidentCategory.ADMIN_POWER_ABUSE, Material.COMMAND_BLOCK),
                new CatChoice(14, IncidentCategory.CONTAINER_THEFT, Material.CHEST),
                new CatChoice(15, IncidentCategory.EXPLOIT_CRASH, Material.BARRIER),
                new CatChoice(16, IncidentCategory.CHEAT_COMBAT, Material.NETHERITE_SWORD)
        );

        for (CatChoice c : choices) {
            String label = m.isChinese() ? c.cat.labelZh() : c.cat.labelEn();
            List<Component> lore = new ArrayList<>();
            lore.add(mm(m.tr("<gray>目标:</gray> <white><target></white>", "<gray>Target:</gray> <white><target></white>"),
                    Messages.unparsed("target", target.username())));
            lore.add(mm(m.tr("<gray>默认严重度:</gray> <yellow><sev></yellow>", "<gray>Default Severity:</gray> <yellow><sev></yellow>"),
                    Messages.unparsed("sev", m.labelSeverity(c.cat.defaultSeverity()))));
            if (targetIsPrivileged) {
                lore.add(mm(m.tr("<gold>⚠ 将自动升级独立治理员复核</gold>", "<gold>⚠ Auto-escalated to Stewards</gold>")));
            }
            lore.add(Component.empty());
            lore.add(mm(m.tr("<green>▶ 点击 1 键生成签名取证包并提交</green>", "<green>▶ Click to sign evidence & submit</green>")));

            ItemStack catItem = makeItemComp(
                    c.mat,
                    mm("<yellow><bold><lbl></bold></yellow>", Messages.unparsed("lbl", label)),
                    lore
            );
            setButton(inv, holder, c.slot, catItem, e -> {
                if (e.getClick() != ClickType.LEFT) return;
                if (!YsCommand.otherPlayer(reporter.getUniqueId(), target)
                        || !target.equals(YsCommand.knownTarget(runtime, target.uuid()))) {
                    reporter.sendMessage(m.warn("目标无效或身份已变化，请重新选择。", "Target unavailable or changed. Select again."));
                    return;
                }
                boolean privileged = targetIsPrivileged || runtime.isPrivilegedOffline(UUID.fromString(target.uuid()));
                long cooldownSec = runtime.tryAcquireReportCooldownSeconds(reporter);
                if (cooldownSec > 0L) {
                    runtime.scheduler().runEntity(reporter, () -> {
                        if (reporter.isOnline()) {
                            reporter.closeInventory();
                            reporter.sendMessage(m.warn(
                                    "举报冷却中，请等待 <sec> 秒后再试。",
                                    "Report cooldown active: please wait <sec>s before submitting another report.",
                                    Messages.unparsed("sec", cooldownSec)
                            ));
                        }
                    });
                    return;
                }
                PlayerIdentity reporterId = runtime.resolveIdentity(reporter.getUniqueId(), reporter.getName());
                runtime.scheduler().runEntity(reporter, () -> {
                    if (reporter.isOnline()) {
                        reporter.closeInventory();
                        reporter.sendMessage(m.info("正在生成 Ed25519 签名取证包并提交...", "Generating Ed25519-signed evidence bundle..."));
                    }
                });
                runtime.scheduler().runAsync(() -> {
                    String guiReason = m.tr(
                            "界面举报: " + c.cat.labelZh() + " @ " + world + " " + x + "," + y + "," + z,
                            "GUI Report: " + c.cat.labelEn() + " @ " + world + " " + x + "," + y + "," + z
                    );
                    SentinelPluginRuntime.ReportSubmissionResult res = runtime.submitReport(
                            reporterId, target, privileged, c.cat,
                            guiReason,
                            world, x, y, z
                    );
                    runtime.scheduler().runEntity(reporter, () -> {
                        if (reporter.isOnline()) {
                            reporter.sendMessage(m.formatReportSubmitted(
                                    res.report().reportId(),
                                    target.username(),
                                    label,
                                    res.report().reason(),
                                    res.bundleSha256(),
                                    res.appealToken(),
                                    res.deliveryStatus(),
                                    privileged
                            ));
                        }
                    });
                });
            });
        }
        setBackButton(inv, holder, 22, () -> openReportRoot(reporter));
        openOnEntityScheduler(reporter, inv);
    }

    // -------------------------------------------------------------------------
    // Admin /ys Control Center GUIs (54 slots)
    // -------------------------------------------------------------------------

    public void openAdminControlCenter(Player player) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_CONTROL_CENTER, player);
        Inventory inv = createMenu(holder, 54, m.tr("<aqua><bold>YunqiSentinel 管理控制中心</bold></aqua>", "<aqua><bold>YunqiSentinel Control Center</bold></aqua>"));
        fillBorder(inv, Material.BLACK_STAINED_GLASS_PANE);

        // 1. Setup Wizard
        String tierDisplay = m.labelConsentTier(cfg.federation().effectiveConsentTier());
        setButton(inv, holder, 11, makeItem(
                Material.NETHER_STAR,
                m.tr("<aqua><bold>⚙ 配置向导 (Consent Tier / 熔断 / 联防)</bold></aqua>", "<aqua><bold>⚙ Setup Wizard</bold></aqua>"),
                List.of(
                        m.tr("<gray>当前隐私层级:</gray> <yellow>" + tierDisplay + "</yellow>",
                             "<gray>Consent Tier:</gray> <yellow>" + tierDisplay + "</yellow>"),
                        m.tr("<gray>实验性紧急熔断:</gray> " + (cfg.emergencyBrake().enabled() ? "<red>已启用</red>" : "<green>已关闭(安全默认)</green>"),
                             "<gray>Emergency Brake:</gray> " + (cfg.emergencyBrake().enabled() ? "<red>ENABLED</red>" : "<green>DISABLED</green>")),
                        "",
                        m.tr("<yellow>▶ 点击打开配置向导</yellow>", "<yellow>▶ Click to open Setup Wizard</yellow>")
                )
        ), e -> openSetupWizardGui(player));

        // 2. Forensic Inspector
        ForensicEngine engine = runtime.forensicEngine();
        ForensicStats fStats = engine != null ? engine.stats() : null;
        setButton(inv, holder, 13, makeItem(
                Material.SPYGLASS,
                m.tr("<gold><bold>🔍 本地取证检索 (.yqseg)</bold></gold>", "<gold><bold>🔍 Forensic Inspector (.yqseg)</bold></gold>"),
                List.of(
                        m.tr("<gray>已记录事件:</gray> <white>" + (fStats != null ? fStats.totalLogicalEvents() : 0) + "</white>",
                             "<gray>Logical Events:</gray> <white>" + (fStats != null ? fStats.totalLogicalEvents() : 0) + "</white>"),
                        m.tr("<gray>压缩段数 / 占用:</gray> <aqua>" + (fStats != null ? fStats.segmentCount() : 0) + " segs / " + formatBytes(fStats != null ? fStats.totalDiskBytes() : 0) + "</aqua>",
                             "<gray>Segments / Disk:</gray> <aqua>" + (fStats != null ? fStats.segmentCount() : 0) + " segs / " + formatBytes(fStats != null ? fStats.totalDiskBytes() : 0) + "</aqua>"),
                        "",
                        m.tr("<yellow>▶ 点击查看附近 15–30 天取证记录</yellow>", "<yellow>▶ Click to inspect nearby 15-30d records</yellow>")
                )
        ), e -> openForensicInspectorGui(player));

        // 3. Reports & Local Queue
        int reportCount = runtime.localStore().listReports(100).size();
        setButton(inv, holder, 15, makeItem(
                Material.BOOK,
                m.tr("<yellow><bold>📋 举报与本地审核队列</bold></yellow>", "<yellow><bold>📋 Reports & Local Queue</bold></yellow>"),
                List.of(
                        m.tr("<gray>本地案件总数:</gray> <white>" + reportCount + "</white>", "<gray>Local Reports:</gray> <white>" + reportCount + "</white>"),
                        m.tr("<gray>左键复核 / 右键驳回 (特权目标受保护)</gray>", "<gray>Left-click review / Right-click dismiss locally</gray>"),
                        "",
                        m.tr("<yellow>▶ 点击查看案件列表</yellow>", "<yellow>▶ Click to manage reports</yellow>")
                )
        ), e -> openReportsQueueGui(player));

        // 4. Anomaly Shield
        double mspt = runtime.scheduler().currentMspt();
        int alertCount = runtime.anomalyShield().recentAlerts(50).size();
        setButton(inv, holder, 29, makeItem(
                cfg.emergencyBrake().enabled() ? Material.REDSTONE_TORCH : Material.SHIELD,
                m.tr("<red><bold>⚡ 行为异常盾与实验性熔断</bold></red>", "<red><bold>⚡ Anomaly Shield & Brake</bold></red>"),
                List.of(
                        m.tr("<gray>实时 MSPT:</gray> <aqua>" + String.format(Locale.ROOT, "%.1f ms", mspt) + "</aqua>",
                             "<gray>Live MSPT:</gray> <aqua>" + String.format(Locale.ROOT, "%.1f ms", mspt) + "</aqua>"),
                        m.tr("<gray>近期异常警报:</gray> <yellow>" + alertCount + "</yellow>", "<gray>Recent Alerts:</gray> <yellow>" + alertCount + "</yellow>"),
                        m.tr("<gray>当前软隔离人数:</gray> <gold>" + runtime.localStore().activeQuarantineCount() + "</gold>",
                             "<gray>Active Quarantines:</gray> <gold>" + runtime.localStore().activeQuarantineCount() + "</gold>"),
                        "",
                        m.tr("<yellow>▶ 点击查看异常记录与熔断状态</yellow>", "<yellow>▶ Click to inspect anomaly shield</yellow>")
                )
        ), e -> openAnomalyShieldGui(player));

        // 5. Federation & IPDB Status
        FederationClient fedClient = runtime.federationClient();
        IpIntelService ipSvc = runtime.ipIntelService();
        DualStackIpIndex ipIdx = ipSvc != null ? ipSvc.currentIndex() : DualStackIpIndex.empty();
        setButton(inv, holder, 31, makeItem(
                Material.ENDER_EYE,
                m.tr("<green><bold>🌐 联邦联防 & 离线 IPDB 状态</bold></green>", "<green><bold>🌐 Federation & IPDB Status</bold></green>"),
                List.of(
                        m.tr("<gray>节点 KeyID:</gray> <aqua>" + runtime.serverKeyId() + "</aqua>", "<gray>Node KeyID:</gray> <aqua>" + runtime.serverKeyId() + "</aqua>"),
                        m.tr("<gray>离线补偿队列:</gray> <white>" + (fedClient != null ? fedClient.spoolQueue().size() : 0) + "</white>",
                             "<gray>Offline Spool:</gray> <white>" + (fedClient != null ? fedClient.spoolQueue().size() : 0) + "</white>"),
                        m.tr("<gray>IPDB 前缀数:</gray> <aqua>v4=" + ipIdx.ipv4CidrCount() + ", v6=" + ipIdx.ipv6CidrCount() + "</aqua>",
                             "<gray>IPDB Prefixes:</gray> <aqua>v4=" + ipIdx.ipv4CidrCount() + ", v6=" + ipIdx.ipv6CidrCount() + "</aqua>"),
                        "",
                        m.tr("<yellow>▶ 点击查看详情或 1 键刷新 IPDB</yellow>", "<yellow>▶ Click for details & 1-click IPDB refresh</yellow>")
                )
        ), e -> openFederationIpdbGui(player));

        // 6. Self-Diagnostics (/ys doctor)
        setButton(inv, holder, 33, makeItem(
                Material.COMPARATOR,
                m.tr("<light_purple><bold>🩺 全面自检诊断 (/ys doctor)</bold></light_purple>", "<light_purple><bold>🩺 Run Self-Diagnostics</bold></light_purple>"),
                List.of(
                        m.tr("<gray>全面核查 Paper/Folia、Ed25519、.yqseg、IPDB、STH 与出站日志</gray>",
                             "<gray>Audit Paper/Folia, Ed25519, .yqseg, IPDB, STH & egress logs</gray>"),
                        "",
                        m.tr("<yellow>▶ 点击立即运行 /ys doctor</yellow>", "<yellow>▶ Click to execute /ys doctor</yellow>")
                )
        ), e -> runtime.scheduler().runEntity(player, () -> {
            if (!player.isOnline()) return;
            player.closeInventory();
            player.performCommand("ys doctor");
        }));

        openOnEntityScheduler(player, inv);
    }

    private void openSetupWizardGui(Player player) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_SETUP_WIZARD, player);
        Inventory inv = createMenu(holder, 36, m.tr("<aqua><bold>⚙ YunqiSentinel 配置向导</bold></aqua>", "<aqua><bold>⚙ Setup Wizard</bold></aqua>"));
        fillBorder(inv, Material.GRAY_STAINED_GLASS_PANE);

        ConsentTier current = cfg.federation().effectiveConsentTier();
        int[] tierSlots = {10, 11, 12, 13};
        ConsentTier[] tiers = ConsentTier.values();
        for (int i = 0; i < tiers.length; i++) {
            ConsentTier t = tiers[i];
            boolean active = t == current;
            setButton(inv, holder, tierSlots[i], makeItem(
                    active ? Material.LIME_DYE : Material.GRAY_DYE,
                    (active ? "<green><bold>✔ " : "<yellow>") + t.name() + (active ? "</bold></green>" : "</yellow>"),
                    List.of(
                            "<gray>" + (m.isChinese() ? t.labelZh() : t.labelEn()) + "</gray>",
                            "",
                            active ? m.tr("<green>当前已启用</green>", "<green>Currently Active</green>")
                                   : m.tr("<yellow>▶ 点击切换 (需 owner 权限)</yellow>", "<yellow>▶ Click to switch (requires owner)</yellow>")
                    )
            ), e -> {
                if (!player.hasPermission("yunqisentinel.owner")) {
                    player.sendMessage(m.noPermission());
                    return;
                }
                runtime.scheduler().runGlobal(() -> {
                    SentinelConfig updated = SentinelConfig.setConsentTier(runtime.plugin(), t);
                    runtime.applyUpdatedConfig(updated);
                    runtime.scheduler().runEntity(player, () -> {
                        if (!player.isOnline()) return;
                        player.sendMessage(m.success("隐私/共享层级已切换为 <aqua><tier></aqua>", "Consent Tier switched to <aqua><tier></aqua>", Messages.unparsed("tier", t.name())));
                        openSetupWizardGui(player);
                    });
                });
            });
        }

        boolean brakeOn = cfg.emergencyBrake().enabled();
        setButton(inv, holder, 15, makeItem(
                brakeOn ? Material.TNT : Material.IRON_DOOR,
                m.tr(brakeOn ? "<red><bold>⚠ 实验性紧急熔断: 已启用</bold></red>" : "<green><bold>实验性紧急熔断: 已关闭(默认)</bold></green>",
                     brakeOn ? "<red><bold>⚠ Experimental Brake: ON</bold></red>" : "<green><bold>Experimental Brake: OFF (Default)</bold></green>"),
                List.of(
                        m.tr("<red>实验性功能警告：</red><gray>启用后将在高分炸服/刷实体时拦截直接点火或生成，</gray>",
                             "<red>EXPERIMENTAL WARNING:</red> <gray>Cancels ongoing TNT/NPC storms</gray>"),
                        m.tr("<gray>默认只拦相关动作，账号隔离须另行开启。</gray>",
                             "<gray>Account quarantine requires separate opt-in.</gray>"),
                        "",
                        m.tr("<gold>▶ 点击切换开关 (需 owner 权限)</gold>", "<gold>▶ Click to toggle (requires owner)</gold>")
                )
        ), e -> {
            if (!player.hasPermission("yunqisentinel.owner")) {
                player.sendMessage(m.noPermission());
                return;
            }
            runtime.scheduler().runGlobal(() -> {
                SentinelConfig updated = SentinelConfig.setEmergencyBrakeEnabled(runtime.plugin(), !brakeOn);
                runtime.applyUpdatedConfig(updated);
                runtime.scheduler().runEntity(player, () -> {
                    if (!player.isOnline()) return;
                    player.sendMessage(m.warn(
                            "实验性紧急熔断已" + (!brakeOn ? "开启" : "关闭") + "并写入 config.yml。",
                            "Experimental Emergency Brake " + (!brakeOn ? "ENABLED" : "DISABLED") + " and saved to config.yml."
                    ));
                    openSetupWizardGui(player);
                });
            });
        });

        setButton(inv, holder, 16, makeItem(
                Material.PAPER,
                m.tr("<aqua><bold>🔗 一键接入联盟 Hub (/ys join)</bold></aqua>", "<aqua><bold>🔗 1-Command Hub Join</bold></aqua>"),
                List.of(
                        m.tr("<gray>在聊天栏执行:</gray>", "<gray>Run in chat:</gray>"),
                        "<white>/ys join <hubUrl> <enrollmentToken> [clusterId]</white>",
                        "",
                        m.tr("<yellow>▶ 点击在聊天栏打开交互向导</yellow>", "<yellow>▶ Click to open chat wizard</yellow>")
                )
        ), e -> runtime.scheduler().runEntity(player, () -> {
            if (!player.isOnline()) return;
            player.closeInventory();
            player.sendMessage(m.formatSetupWizard(runtime.config(), runtime.serverKeyId()));
        }));

        setBackButton(inv, holder, 31, () -> openAdminControlCenter(player));
        openOnEntityScheduler(player, inv);
    }

    private void openForensicInspectorGui(Player player) {
        Messages m = runtime.messages();
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            player.sendMessage(m.warn("取证引擎尚未就绪。", "Forensic engine not ready."));
            return;
        }
        Location loc = player.getLocation();
        if (loc.getWorld() == null) return;
        String world = loc.getWorld().getName();
        int x = loc.getBlockX(), y = loc.getBlockY(), z = loc.getBlockZ();
        int radius = runtime.config().forensics().playerInspectRadius();
        int days = runtime.config().forensics().playerInspectMaxDays();

        runtime.scheduler().runAsync(() -> {
            long now = Instant.now().getEpochSecond();
            ForensicQuery q = new ForensicQuery(world, x, y, z, radius, null, null, now - (long) days * 86_400L, now, 45, true);
            List<ForensicRecord> records;
            try {
                records = engine.query(q);
            } catch (IOException ex) {
                runtime.scheduler().runEntity(player, () -> player.sendMessage(m.error("取证查询失败: <e>", "Forensic query failed: <e>", Messages.unparsed("e", ex.getMessage()))));
                return;
            }
            runtime.scheduler().runEntity(player, () -> {
                if (!player.isOnline()) return;
                SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_FORENSIC_INSPECTOR, player);
                Inventory inv = createMenu(holder, 54, m.tr("<gold><bold>🔍 附近取证记录 (" + records.size() + ")</bold></gold>", "<gold><bold>🔍 Nearby Forensics (" + records.size() + ")</bold></gold>"));
                int slot = 0;
                for (ForensicRecord rec : records) {
                    if (slot >= 45) break;
                    String actionLabel = m.isChinese() ? rec.action().labelZh() : rec.action().labelEn();
                    Material mat = switch (rec.action()) {
                        case TNT_PRIME, EXPLOSION -> Material.TNT;
                        case NPC_MANNEQUIN_SPAWN, ENTITY_SPAWN -> Material.ARMOR_STAND;
                        case CONTAINER_OPEN, CONTAINER_TAKE, CONTAINER_PUT -> Material.CHEST;
                        case ADMIN_COMMAND, PERMISSION_CHANGE -> Material.COMMAND_BLOCK;
                        case EMERGENCY_BRAKE -> Material.REDSTONE_BLOCK;
                        case SIGN_EDIT -> Material.OAK_SIGN;
                        case FIRE_LAVA_PLACE -> Material.LAVA_BUCKET;
                        default -> Material.COBBLESTONE;
                    };
                    List<Component> lore = List.of(
                            mm("<gray><ts></gray>", Messages.unparsed("ts", Messages.formatTime(rec.epochSec()))),
                            mm(m.tr("<gray>行为人:</gray> <aqua><actor></aqua>", "<gray>Actor:</gray> <aqua><actor></aqua>"),
                                    Messages.unparsed("actor", rec.effectiveActorName())),
                            mm(m.tr("<gray>对象:</gray> <white><subj><burst></white>", "<gray>Subject:</gray> <white><subj><burst></white>"),
                                    Messages.unparsed("subj", rec.subject()),
                                    Messages.unparsed("burst", rec.burst() ? " ×" + rec.burstCount() : "")),
                            mm(m.tr("<gray>坐标:</gray> <white><w> <x>,<y>,<z></white>", "<gray>Pos:</gray> <white><w> <x>,<y>,<z></white>"),
                                    Messages.unparsed("w", rec.world()),
                                    Messages.unparsed("x", rec.x()),
                                    Messages.unparsed("y", rec.y()),
                                    Messages.unparsed("z", rec.z()))
                    );
                    setButton(inv, holder, slot++, makeItemComp(
                            mat,
                            mm("<yellow><act></yellow>", Messages.unparsed("act", actionLabel)),
                            lore
                    ), e -> player.sendMessage(m.formatForensicRecord(rec)));
                }
                setBackButton(inv, holder, 49, () -> openAdminControlCenter(player));
                player.openInventory(inv);
            });
        });
    }

    private void openReportsQueueGui(Player player) {
        Messages m = runtime.messages();
        List<LocalGovernanceStore.LocalReportEntry> entries = runtime.localStore().listReports(45);
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_REPORTS_QUEUE, player);
        Inventory inv = createMenu(holder, 54, m.tr("<yellow><bold>📋 举报与本地案件队列 (" + entries.size() + ")</bold></yellow>", "<yellow><bold>📋 Reports Queue (" + entries.size() + ")</bold></yellow>"));

        int slot = 0;
        for (LocalGovernanceStore.LocalReportEntry entry : entries) {
            if (slot >= 45) break;
            var rep = entry.report();
            Material icon = rep.targetIsPrivileged() ? Material.GOLDEN_APPLE
                    : (rep.status() == ReportStatus.CONFIRMED ? Material.LIME_WOOL
                    : (rep.status() == ReportStatus.REJECTED ? Material.RED_WOOL : Material.PAPER));
            List<Component> lore = new ArrayList<>();
            lore.add(mm(m.tr("<gray>目标:</gray> <white><target></white>", "<gray>Target:</gray> <white><target></white>"),
                    Messages.unparsed("target", rep.target() != null ? rep.target().username() : "?")));
            lore.add(mm(m.tr("<gray>类型 / 状态:</gray> <yellow><cat> / <st></yellow>", "<gray>Category / Status:</gray> <yellow><cat> / <st></yellow>"),
                    Messages.unparsed("cat", m.labelCategory(rep.category())),
                    Messages.unparsed("st", m.labelReportStatus(rep.status()))));
            lore.add(mm(m.tr("<gray>同步状态:</gray> <aqua><del></aqua>", "<gray>Delivery:</gray> <aqua><del></aqua>"),
                    Messages.unparsed("del", m.labelDeliveryStatus(entry.deliveryStatus()))));
            if (rep.targetIsPrivileged()) {
                lore.add(mm(m.tr("<gold>左键复核 · 特权目标不可本地驳回</gold>",
                        "<gold>Left-click to review · Privileged target: no local dismissal</gold>")));
            } else {
                lore.add(Component.empty());
                lore.add(mm(m.tr("<green>左键: 复核</green> <dark_gray>|</dark_gray> <red>右键: 本地驳回</red>",
                        "<green>Left-Click: Review</green> <dark_gray>|</dark_gray> <red>Right-Click: Dismiss</red>")));
            }

            setButton(inv, holder, slot++, makeItemComp(
                    icon,
                    mm("<aqua><id></aqua>", Messages.unparsed("id", rep.reportId())),
                    lore
            ), e -> {
                if (!player.hasPermission("yunqisentinel.admin")) {
                    player.sendMessage(m.noPermission());
                    return;
                }
                if (rep.targetIsPrivileged() && e.isRightClick()) {
                    player.sendMessage(m.warn(
                            "该案件目标为特权账号，已受独立治理员防压制保护，禁止本服管理员单方面驳回！",
                            "Privileged-target report is protected for independent Steward review and cannot be dismissed locally!"
                    ));
                    return;
                }
                if (e.getClick() == ClickType.RIGHT) {
                    updateReport(player, entry, ReportStatus.REJECTED);
                } else if (reviewable(player, entry)) {
                    openReviewConfirmation(player, entry, e.getRawSlot());
                } else {
                    player.sendMessage(m.warn("目标、原因或案件状态不符合确证条件。", "Check the target, reason and case status."));
                }
            });
        }
        setBackButton(inv, holder, 49, () -> openAdminControlCenter(player));
        openOnEntityScheduler(player, inv);
    }

    static boolean canConfirm(ReportStatus status, String reason, UUID viewer, PlayerIdentity target) {
        return (status == ReportStatus.OPEN || status == ReportStatus.UNDER_REVIEW
                || status == ReportStatus.ESCALATED_STEWARD)
                && YsCommand.validReason(reason) && YsCommand.otherPlayer(viewer, target);
    }

    private boolean reviewable(Player player, LocalGovernanceStore.LocalReportEntry entry) {
        var report = entry.report();
        return canConfirm(report.status(), report.reason(), player.getUniqueId(), report.target())
                && report.target().equals(YsCommand.knownTarget(runtime, report.target().uuid()));
    }

    private void openReviewConfirmation(Player player, LocalGovernanceStore.LocalReportEntry entry, int sourceSlot) {
        Messages m = runtime.messages();
        var rep = entry.report();
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_REVIEW_CONFIRM, player);
        Inventory inv = createMenu(holder, 27, m.tr("本地确证复核 · 30 秒", "Review local confirmation · 30s"));
        long started = System.nanoTime();
        int slot = sourceSlot == 15 ? 11 : 15;
        setButton(inv, holder, slot, makeItemComp(Material.PAPER,
                Component.text(m.tr("左键确证并记录本地事件", "Left-click to confirm and record a local incident")),
                List.of(Component.text(rep.reportId()), Component.text(rep.target().username()),
                        Component.text(rep.target().uuid()), Component.text(m.labelCategory(rep.category())),
                        Component.text(rep.reason()))), e -> {
            if (e.getClick() != ClickType.LEFT || holder.actions.remove(slot) == null) return;
            if (System.nanoTime() - started >= YsCommand.CONFIRM_NANOS || !reviewable(player, entry)) {
                player.sendMessage(m.warn("复核已过期或目标已变化。", "Review expired or target changed."));
                return;
            }
            updateReport(player, entry, ReportStatus.CONFIRMED);
        });
        setBackButton(inv, holder, 22, () -> openReportsQueueGui(player));
        openOnEntityScheduler(player, inv);
    }

    private void updateReport(Player player, LocalGovernanceStore.LocalReportEntry entry, ReportStatus next) {
        Messages m = runtime.messages();
        var rep = entry.report();
        if (!YsCommand.canModerate(player.hasPermission("yunqisentinel.staff"), player.hasPermission("yunqisentinel.admin"))) {
            player.sendMessage(m.noPermission());
            return;
        }
        var store = runtime.localStore();
        if (store.findReport(rep.reportId()).filter(entry::equals).isEmpty()
                || store.updateLocalReportStatus(rep.reportId(), next, runtime.serverKeyId(), runtime.config().operatorClusterId()).isEmpty()) {
            player.sendMessage(m.warn("案件已变化，请重新核对。", "Case changed. Review again."));
        } else {
            player.sendMessage(m.success("案件 <id> 状态已更新为 <st>", "Report <id> updated to <st>",
                    Messages.unparsed("id", rep.reportId()), Messages.unparsed("st", m.labelReportStatus(next))));
        }
        openReportsQueueGui(player);
    }

    private void openAnomalyShieldGui(Player player) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        List<AnomalyShieldService.AlertRecord> alerts = runtime.anomalyShield().recentAlerts(36);
        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_ANOMALY_SHIELD, player);
        Inventory inv = createMenu(holder, 54, m.tr("<red><bold>⚡ 行为异常盾与实验熔断</bold></red>", "<red><bold>⚡ Anomaly Shield</bold></red>"));

        int slot = 0;
        for (AnomalyShieldService.AlertRecord rec : alerts) {
            if (slot >= 36) break;
            var a = rec.alert();
            Material icon = a.brakeTriggered() ? Material.REDSTONE_BLOCK : (a.actorIsPrivileged() ? Material.GOLD_BLOCK : Material.TNT);
            String actorDisplay = (a.actor() != null ? a.actor().username() : "?")
                    + (a.actorIsPrivileged() ? m.tr(" [特权]", " [PRIV]") : "");
            List<Component> lore = List.of(
                    mm("<gray><ts></gray>", Messages.unparsed("ts", Messages.formatTime(a.detectedAtEpochSec()))),
                    mm(m.tr("<gray>行为人:</gray> <white><actor></white>", "<gray>Actor:</gray> <white><actor></white>"),
                            Messages.unparsed("actor", actorDisplay)),
                    mm(m.tr("<gray>分类 / 评分:</gray> <yellow><cat> (<sc>)</yellow>", "<gray>Category / Score:</gray> <yellow><cat> (<sc>)</yellow>"),
                            Messages.unparsed("cat", m.labelCategory(a.category())),
                            Messages.unparsed("sc", rec.assessment().abuseScore())),
                    mm(m.tr("<gray>紧急熔断:</gray> " + (a.brakeTriggered() ? "<red>已触发</red>" : "<green>仅告警</green>"),
                            "<gray>Brake:</gray> " + (a.brakeTriggered() ? "<red>TRIGGERED</red>" : "<green>Alert Only</green>"))),
                    mm("<gray>MSPT:</gray> <aqua><mspt> ms</aqua>", Messages.unparsed("mspt", a.serverMspt()))
            );
            setButton(inv, holder, slot++, makeItemComp(
                    icon,
                    mm("<gold><id></gold>", Messages.unparsed("id", a.alertId())),
                    lore
            ), e -> player.sendMessage(m.formatAnomalyAlert(a, rec.bundleSha256())));
        }

        // Bottom summary + Brake Toggle
        setButton(inv, holder, 46, makeItem(
                Material.CLOCK,
                m.tr("<aqua>当前服务器 MSPT: " + String.format(Locale.ROOT, "%.1f ms", runtime.scheduler().currentMspt()) + "</aqua>",
                     "<aqua>Live Server MSPT: " + String.format(Locale.ROOT, "%.1f ms", runtime.scheduler().currentMspt()) + "</aqua>"),
                List.of(m.tr("<gray>窗口阈值: TNT=" + cfg.anomalyMonitor().tntThreshold() + ", NPC=" + cfg.anomalyMonitor().npcEntityThreshold() + "</gray>",
                             "<gray>Thresholds: TNT=" + cfg.anomalyMonitor().tntThreshold() + ", NPC=" + cfg.anomalyMonitor().npcEntityThreshold() + "</gray>"))
        ), e -> {});

        boolean brakeOn = cfg.emergencyBrake().enabled();
        setButton(inv, holder, 52, makeItem(
                brakeOn ? Material.REDSTONE_TORCH : Material.LEVER,
                m.tr(brakeOn ? "<red><bold>实验性紧急熔断: 已开启 (点击关闭)</bold></red>" : "<green><bold>实验性紧急熔断: 已关闭 (点击开启)</bold></green>",
                     brakeOn ? "<red><bold>Emergency Brake: ON (Click OFF)</bold></red>" : "<green><bold>Emergency Brake: OFF (Click ON)</bold></green>"),
                List.of(m.tr("<gray>默认严格关闭，需 owner 权限切换</gray>", "<gray>Disabled by default; requires owner permission</gray>"))
        ), e -> {
            if (!player.hasPermission("yunqisentinel.owner")) {
                player.sendMessage(m.noPermission());
                return;
            }
            runtime.scheduler().runGlobal(() -> {
                SentinelConfig updated = SentinelConfig.setEmergencyBrakeEnabled(runtime.plugin(), !brakeOn);
                runtime.applyUpdatedConfig(updated);
                runtime.scheduler().runEntity(player, () -> {
                    if (!player.isOnline()) return;
                    player.sendMessage(m.warn(
                            "实验性紧急熔断已" + (!brakeOn ? "开启" : "关闭") + "并写入 config.yml。",
                            "Experimental Emergency Brake " + (!brakeOn ? "ENABLED" : "DISABLED") + " and saved to config.yml."
                    ));
                    openAnomalyShieldGui(player);
                });
            });
        });

        setBackButton(inv, holder, 49, () -> openAdminControlCenter(player));
        openOnEntityScheduler(player, inv);
    }

    private void openFederationIpdbGui(Player player) {
        Messages m = runtime.messages();
        SentinelConfig cfg = runtime.config();
        FederationClient fed = runtime.federationClient();
        IpIntelService ipSvc = runtime.ipIntelService();
        DualStackIpIndex idx = ipSvc != null ? ipSvc.currentIndex() : DualStackIpIndex.empty();
        var pinnedSth = fed != null ? fed.sthPinStore().getPinned().orElse(null) : null;

        SentinelMenuHolder holder = new SentinelMenuHolder(MenuType.ADMIN_FEDERATION_IPDB, player);
        Inventory inv = createMenu(holder, 36, m.tr("<green><bold>🌐 联邦与离线 IPDB 状态</bold></green>", "<green><bold>🌐 Federation & IPDB</bold></green>"));
        fillBorder(inv, Material.GRAY_STAINED_GLASS_PANE);

        setButton(inv, holder, 11, makeItemComp(
                Material.BEACON,
                mm(m.tr("<aqua><bold>联邦节点状态</bold></aqua>", "<aqua><bold>Federation Node</bold></aqua>")),
                List.of(
                        mm(m.tr("<gray>节点 KeyID:</gray> <aqua><key></aqua>", "<gray>Node KeyID:</gray> <aqua><key></aqua>"),
                                Messages.unparsed("key", runtime.serverKeyId())),
                        mm("<gray>Hub URL:</gray> <white><url></white>",
                                Messages.unparsed("url", cfg.federation().hubUrl())),
                        mm(m.tr("<gray>共享层级:</gray> <yellow><tier></yellow>", "<gray>Consent Tier:</gray> <yellow><tier></yellow>"),
                                Messages.unparsed("tier", m.labelConsentTier(cfg.federation().effectiveConsentTier()))),
                        mm(m.tr("<gray>STH 树大小:</gray> <green><sth></green>", "<gray>STH TreeSize:</gray> <green><sth></green>"),
                                Messages.unparsed("sth", pinnedSth != null ? String.valueOf(pinnedSth.treeSize()) : m.tr("未固定", "Unpinned"))),
                        mm(m.tr("<gray>离线补偿队列:</gray> <white><spool></white>", "<gray>Offline Spool:</gray> <white><spool></white>"),
                                Messages.unparsed("spool", fed != null ? fed.spoolQueue().size() : 0))
                )
        ), e -> {});

        setButton(inv, holder, 15, makeItem(
                Material.GLOBE_BANNER_PATTERN,
                m.tr("<gold><bold>离线 IP 情报库 (点击刷新)</bold></gold>", "<gold><bold>Offline IPDB (Click Refresh)</bold></gold>"),
                List.of(
                        m.tr("<gray>IPv4 CIDR 前缀:</gray> <aqua>" + idx.ipv4CidrCount() + "</aqua>", "<gray>IPv4 CIDRs:</gray> <aqua>" + idx.ipv4CidrCount() + "</aqua>"),
                        m.tr("<gray>IPv6 CIDR 前缀:</gray> <aqua>" + idx.ipv6CidrCount() + "</aqua>", "<gray>IPv6 CIDRs:</gray> <aqua>" + idx.ipv6CidrCount() + "</aqua>"),
                        m.tr("<gray>Spamhaus 恶意 ASN:</gray> <red>" + idx.droppedAsnCount() + "</red>", "<gray>Spamhaus Dropped ASNs:</gray> <red>" + idx.droppedAsnCount() + "</red>"),
                        "",
                        m.tr("<green>▶ 点击 1 键异步刷新开源情报源</green>", "<green>▶ Click for 1-click async feed refresh</green>")
                )
        ), e -> {
            if (!player.hasPermission("yunqisentinel.admin")) {
                player.sendMessage(m.noPermission());
                return;
            }
            if (ipSvc == null) {
                player.sendMessage(m.warn("IPDB 服务未启用。", "IPDB service is disabled."));
                return;
            }
            runtime.scheduler().runEntity(player, () -> {
                if (player.isOnline()) {
                    player.closeInventory();
                    player.sendMessage(m.info("正在后台刷新开源 IP 情报源...", "Refreshing open IP intelligence feeds in background..."));
                }
            });
            ipSvc.refreshFeedsAsync().thenAccept(rep -> runtime.scheduler().runEntity(player, () -> {
                if (player.isOnline()) {
                    DualStackIpIndex cur = ipSvc.currentIndex();
                    player.sendMessage(m.success(
                            "IPDB 刷新完成 (<ms>ms): v4=<v4>, v6=<v6>, droppedASNs=<asns>",
                            "IPDB refresh completed (<ms>ms): v4=<v4>, v6=<v6>, droppedASNs=<asns>",
                            Messages.unparsed("ms", rep.elapsedMillis()),
                            Messages.unparsed("v4", cur.ipv4CidrCount()),
                            Messages.unparsed("v6", cur.ipv6CidrCount()),
                            Messages.unparsed("asns", cur.droppedAsnCount())
                    ));
                }
            }));
        });

        setBackButton(inv, holder, 31, () -> openAdminControlCenter(player));
        openOnEntityScheduler(player, inv);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private void openOnEntityScheduler(Player player, Inventory inv) {
        runtime.scheduler().runEntity(player, () -> {
            if (player.isOnline()) {
                player.openInventory(inv);
            }
        });
    }

    private Inventory createMenu(SentinelMenuHolder holder, int size, String titleMiniMessage) {
        return createMenu(holder, size, Messages.MM.deserialize(titleMiniMessage));
    }

    private Inventory createMenu(SentinelMenuHolder holder, int size, Component title) {
        Inventory inv = Bukkit.createInventory(holder, size, title);
        holder.bindInventory(inv);
        return inv;
    }

    private void setButton(Inventory inv, SentinelMenuHolder holder, int slot, ItemStack item, Consumer<InventoryClickEvent> onClick) {
        inv.setItem(slot, item);
        holder.setAction(slot, onClick);
    }

    private void setBackButton(Inventory inv, SentinelMenuHolder holder, int slot, Runnable onBack) {
        Messages m = runtime.messages();
        setButton(inv, holder, slot, makeItem(
                Material.ARROW,
                m.tr("<yellow>◀ 返回上一级</yellow>", "<yellow>◀ Back</yellow>"),
                List.of()
        ), e -> onBack.run());
    }

    private static void fillBorder(Inventory inv, Material pane) {
        ItemStack glass = makeItem(pane, " ", List.of());
        int size = inv.getSize();
        for (int i = 0; i < size; i++) {
            int row = i / 9;
            int col = i % 9;
            if (row == 0 || row == (size / 9 - 1) || col == 0 || col == 8) {
                inv.setItem(i, glass);
            }
        }
    }

    private static Component mm(String template, TagResolver... resolvers) {
        if (template == null || template.isEmpty()) {
            return Component.empty();
        }
        return Messages.MM.deserialize(template, resolvers).decoration(TextDecoration.ITALIC, false);
    }

    private static ItemStack makeItem(Material material, String nameMiniMessage, List<String> loreMiniMessages) {
        List<Component> lore = null;
        if (loreMiniMessages != null && !loreMiniMessages.isEmpty()) {
            lore = new ArrayList<>(loreMiniMessages.size());
            for (String line : loreMiniMessages) {
                lore.add(mm(line));
            }
        }
        return makeItemComp(material, mm(nameMiniMessage), lore);
    }

    private static ItemStack makeItemComp(Material material, Component displayName, List<Component> lore) {
        ItemStack stack = new ItemStack(material);
        ItemMeta meta = stack.getItemMeta();
        if (meta != null) {
            meta.displayName(displayName);
            if (lore != null && !lore.isEmpty()) {
                meta.lore(lore);
            }
            stack.setItemMeta(meta);
        }
        return stack;
    }

    private static ItemStack makePlayerHeadComp(Player target, Component displayName, List<Component> lore) {
        ItemStack stack = makeItemComp(Material.PLAYER_HEAD, displayName, lore);
        ItemMeta meta = stack.getItemMeta();
        if (meta instanceof SkullMeta skull) {
            skull.setOwningPlayer(target);
            stack.setItemMeta(skull);
        }
        return stack;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
