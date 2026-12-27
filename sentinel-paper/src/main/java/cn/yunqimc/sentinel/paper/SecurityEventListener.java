package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.EnforcementAction;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.PunishmentSyncEvent;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.forensics.CausalTaintTracker;
import cn.yunqimc.sentinel.forensics.ForensicDictionary;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.ExplosionResult;
import org.bukkit.Location;
import org.bukkit.Material;
import org.bukkit.block.Block;
import org.bukkit.block.BlockFace;
import org.bukkit.block.Container;
import org.bukkit.block.DoubleChest;
import org.bukkit.block.data.Directional;
import org.bukkit.entity.Entity;
import org.bukkit.entity.EntityType;
import org.bukkit.entity.Player;
import org.bukkit.entity.Projectile;
import org.bukkit.entity.TNTPrimed;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockDispenseEvent;
import org.bukkit.event.block.BlockExplodeEvent;
import org.bukkit.event.block.BlockIgniteEvent;
import org.bukkit.event.block.BlockPistonExtendEvent;
import org.bukkit.event.block.BlockPistonRetractEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.block.SignChangeEvent;
import org.bukkit.event.block.TNTPrimeEvent;
import org.bukkit.event.entity.CreatureSpawnEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityExplodeEvent;
import org.bukkit.event.entity.EntityPlaceEvent;
import org.bukkit.event.entity.EntitySpawnEvent;
import org.bukkit.event.inventory.InventoryAction;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerBucketEmptyEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.server.ServerCommandEvent;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.InventoryHolder;
import org.bukkit.inventory.ItemStack;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Low-overhead Paper 1.21.x + Folia event listener feeding {@link ForensicEngine},
 * {@link AnomalyShieldService}, Soft Quarantine enforcement, and opt-in Experimental Emergency Brake.
 */
public final class SecurityEventListener implements Listener {
    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();
    private static final long COMMAND_ATTRIBUTION_WINDOW_MS = 2_500L;

    private static final Set<String> SPAWN_TRIGGER_COMMANDS = Set.of(
            "summon", "npc", "citizens", "mannequin", "execute"
    );

    private record RecentCommandActor(
            PlayerIdentity identity,
            boolean privileged,
            String world,
            int x,
            int y,
            int z,
            long epochMillis
    ) {}

    private final SentinelPluginRuntime runtime;
    private final ConcurrentHashMap<String, RecentCommandActor> recentSpawnCommandByWorld = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Long> lastQuarantineNoticeMillis = new ConcurrentHashMap<>();

    public SecurityEventListener(SentinelPluginRuntime runtime) {
        this.runtime = runtime;
    }

    // -------------------------------------------------------------------------
    // Pre-Login IP Intelligence & Federation Policy Gate
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH)
    public void onAsyncPreLogin(AsyncPlayerPreLoginEvent event) {
        UUID uuid = event.getUniqueId();
        String name = event.getName();
        InetAddress address = event.getAddress();
        SentinelConfig cfg = runtime.config();
        Messages msg = runtime.messages();
        PlayerIdentity identity = runtime.resolveIdentity(uuid, name);

        // 1. Sub-2us lock-free offline IP intelligence lookup
        IpRiskVerdict ipVerdict = null;
        IpIntelService ipService = runtime.ipIntelService();
        if (cfg.ipdb().enabled() && ipService != null && address != null) {
            ipVerdict = ipService.lookup(address);
            if (cfg.ipdb().blockSpamhausDrop() && ipVerdict.isHardMalicious() && !ipVerdict.isPrivateOrTrusted()) {
                boolean exempt = cfg.ipdb().exemptTrustedPlayers() && runtime.localStore().hasTrustedHistory(identity);
                if (!exempt) {
                    Component kick = msg.formatDenyJoinScreen(
                            cfg.serverName(),
                            WantedLevel.L4_WANTED,
                            msg.tr(
                                    "来源网络命中 Spamhaus DROP 恶意僵尸网段 (AS" + ipVerdict.asn() + " " + ipVerdict.asnOrg() + ")",
                                    "Network matched Spamhaus DROP malicious netblock (AS" + ipVerdict.asn() + " " + ipVerdict.asnOrg() + ")"
                            ),
                            ipVerdict.normalizedPrefix(),
                            "IPDB-DROP",
                            msg.tr(
                                    "如使用正常网络误触发，请联系服主并提供前缀 " + ipVerdict.normalizedPrefix() + " 申请白名单。",
                                    "Contact server staff with prefix " + ipVerdict.normalizedPrefix() + " for whitelist review."
                            )
                    );
                    event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_BANNED, kick);
                    return;
                }
            }
        }

        // 2. Check active LOCAL server's OWN punishment events ONLY (strictly matched on canonicalKey + serverKeyId).
        // NEVER auto-kick solely from another server's raw PunishmentSyncEvent — foreign punishments are surfaced
        // transparently in /ys risk & silent staff alerts while respecting local server autonomy & the L2 single-server cap!
        Optional<PunishmentSyncEvent> activePun = runtime.localStore()
                .findActiveDenyPunishment(identity.canonicalKey(), runtime.serverKeyId());
        if (activePun.isPresent()) {
            PunishmentSyncEvent pun = activePun.get();
            Component kick = msg.formatDenyJoinScreen(
                    cfg.serverName(),
                    WantedLevel.L4_WANTED,
                    pun.reason().isBlank() ? pun.action().name() : pun.reason(),
                    pun.bundleSha256(),
                    pun.eventId(),
                    msg.tr(
                            "请在社区或申诉通道提供案件编号 " + pun.eventId() + " 进行复核申诉。",
                            "Submit appeal referencing punishment ID " + pun.eventId() + "."
                    )
            );
            event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_BANNED, kick);
            return;
        }

        // 3. Evaluate local + federated RiskProfile (respects ConsentTier & IdentityNamespace)
        SentinelPluginRuntime.EvaluatedRiskResult riskRes = runtime.evaluatePlayerRisk(identity);
        RiskProfile profile = riskRes.profile();
        runtime.cachePreLoginVerdicts(uuid, profile, ipVerdict);

        EnforcementAction policyAction = riskRes.localPolicyAction();
        if (policyAction == EnforcementAction.DENY_JOIN || policyAction == EnforcementAction.TEMP_BAN) {
            String topExplanation = profile.explanations().isEmpty()
                    ? ("Risk=" + profile.dynamicRisk() + ", Strikes=" + profile.activeStrikeCount())
                    : profile.explanations().get(0);
            Component kick = msg.formatDenyJoinScreen(
                    cfg.serverName(),
                    profile.wantedLevel(),
                    topExplanation,
                    identity.canonicalKey(),
                    "RISK-" + profile.wantedLevel().name(),
                    msg.tr(
                            "可使用 /report appeal <案件号> <申诉凭证> <说明> 或联系联盟治理员提交申诉。",
                            "Appeal via /report appeal <reportId> <appealToken> <statement> or contact federation stewards."
                    )
            );
            event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_BANNED, kick);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        Location loc = player.getLocation();
        ForensicEngine engine = runtime.forensicEngine();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        if (engine != null && loc.getWorld() != null) {
            engine.recordEvent(
                    Instant.now().getEpochSecond(),
                    loc.getWorld().getName(),
                    loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                    id.canonicalKey(), player.getName(),
                    resolveActorKind(player),
                    null, null,
                    ForensicAction.PLAYER_JOIN, "player", 0, false, null
            );
        }
        InetAddress addr = player.getAddress() != null ? player.getAddress().getAddress() : null;
        runtime.handlePlayerJoinPostLogin(player, addr);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        Location loc = player.getLocation();
        ForensicEngine engine = runtime.forensicEngine();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        if (engine != null && loc.getWorld() != null) {
            engine.recordEvent(
                    Instant.now().getEpochSecond(),
                    loc.getWorld().getName(),
                    loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                    id.canonicalKey(), player.getName(),
                    resolveActorKind(player),
                    null, null,
                    ForensicAction.PLAYER_QUIT, "player", 0, false, null
            );
        }
        runtime.handlePlayerQuit(player);
        lastQuarantineNoticeMillis.remove(player.getUniqueId());
    }

    // -------------------------------------------------------------------------
    // Block Break / Place / Bucket (Quarantine + Emergency Brake + Forensics)
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onBlockBreakEnforce(BlockBreakEvent event) {
        Player player = event.getPlayer();
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        if (runtime.anomalyShield().isBrakeActiveFor(id.canonicalKey())) {
            event.setCancelled(true);
            notifyQuarantined(player);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBlockBreakRecord(BlockBreakEvent event) {
        Player player = event.getPlayer();
        Block block = event.getBlock();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        boolean privileged = runtime.isPrivileged(player);
        ActorKind kind = resolveActorKind(player);
        String world = block.getWorld().getName();
        String matKey = block.getType().getKey().toString();

        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            long now = Instant.now().getEpochSecond();
            ForensicDictionary.ActorEntry autoCause = resolveAutomationCause(engine, player, kind, world, now);
            engine.recordBlock(
                    now, world, block.getX(), block.getY(), block.getZ(),
                    id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                    autoCause != null ? autoCause.key() : null,
                    autoCause != null ? autoCause.displayName() : null,
                    ForensicAction.BLOCK_BREAK, matKey, 0, false, null
            );
        }
        if (!kind.isAutomation()) {
            runtime.anomalyShield().recordBlockBreak(id, privileged, world, block.getX(), block.getY(), block.getZ(), 1);
        }
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onBlockPlaceEnforce(BlockPlaceEvent event) {
        Player player = event.getPlayer();
        Block block = event.getBlockPlaced();
        Material type = block.getType();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());

        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }

        if (type == Material.TNT) {
            boolean privileged = runtime.isPrivileged(player);
            AnomalyShieldService.AnomalyOutcome out = runtime.anomalyShield().recordTntActivity(
                    id, privileged, block.getWorld().getName(), block.getX(), block.getY(), block.getZ(), 1
            );
            if (out.brakeTriggered() && runtime.config().emergencyBrake().cancelTntAndSpawns()) {
                event.setCancelled(true);
                notifyQuarantined(player);
            }
        } else if (runtime.anomalyShield().isBrakeActiveFor(id.canonicalKey())) {
            event.setCancelled(true);
            notifyQuarantined(player);
        }
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onBlockIgnite(BlockIgniteEvent event) {
        Player player = resolvePlayerOrShooter(event.getPlayer(), event.getIgnitingEntity());
        if (player == null) {
            return;
        }
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        if (runtime.anomalyShield().isBrakeActiveFor(id.canonicalKey())) {
            event.setCancelled(true);
            notifyQuarantined(player);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBlockIgniteRecord(BlockIgniteEvent event) {
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            return;
        }
        Block block = event.getBlock();
        String world = block.getWorld().getName();
        long now = Instant.now().getEpochSecond();
        int worldId = engine.dictionary().internWorld(world);

        Player player = resolvePlayerOrShooter(event.getPlayer(), event.getIgnitingEntity());
        if (player != null) {
            PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
            ActorKind kind = resolveActorKind(player);
            int actorId = engine.dictionary().internActor(kind, id.canonicalKey(), player.getName());
            if (!kind.isAutomation()) {
                engine.taintTracker().taintBlock(worldId, block.getX(), block.getY(), block.getZ(), actorId, now);
            }
            // Normal FLINT_AND_STEEL triggers BlockPlaceEvent(FIRE); record all other ignitions
            // (FIREBALL / ARROW / etc.) here so Flame Arrows & Fire Charges are never missed.
            if (event.getCause() != BlockIgniteEvent.IgniteCause.FLINT_AND_STEEL) {
                engine.recordBlock(
                        now, world, block.getX(), block.getY(), block.getZ(),
                        id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                        null, null, ForensicAction.FIRE_LAVA_PLACE,
                        "minecraft:fire", 0, false, event.getCause().name()
                );
            }
            return;
        }

        // Propagate causal taint across fire spread, dispenser fire charges, or player-poured lava
        int rootActorId = 0;
        if (event.getIgnitingEntity() != null) {
            rootActorId = engine.taintTracker().resolveEntityCause(event.getIgnitingEntity().getEntityId(), now);
        }
        if (rootActorId == 0 && event.getIgnitingBlock() != null) {
            Block src = event.getIgnitingBlock();
            rootActorId = engine.taintTracker().resolveBlockCause(worldId, src.getX(), src.getY(), src.getZ(), now);
        }
        if (rootActorId > 0) {
            engine.taintTracker().taintBlock(worldId, block.getX(), block.getY(), block.getZ(), rootActorId, now);
            ForensicDictionary.ActorEntry rootEntry = engine.dictionary().actor(rootActorId);
            if (event.getCause() != BlockIgniteEvent.IgniteCause.SPREAD) {
                engine.recordBlock(
                        now, world, block.getX(), block.getY(), block.getZ(),
                        "#fire", "#fire", ActorKind.SYSTEM, null,
                        rootEntry != null ? rootEntry.key() : null,
                        rootEntry != null ? rootEntry.displayName() : null,
                        ForensicAction.FIRE_LAVA_PLACE, "minecraft:fire", 0, false, event.getCause().name()
                );
            }
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBlockPlaceRecord(BlockPlaceEvent event) {
        Player player = event.getPlayer();
        Block block = event.getBlockPlaced();
        Material type = block.getType();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        ActorKind kind = resolveActorKind(player);
        String world = block.getWorld().getName();
        String matKey = type.getKey().toString();
        ForensicAction action = (type == Material.LAVA || type == Material.FIRE || type == Material.SOUL_FIRE)
                ? ForensicAction.FIRE_LAVA_PLACE
                : ForensicAction.BLOCK_PLACE;

        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            long now = Instant.now().getEpochSecond();
            ForensicDictionary.ActorEntry autoCause = resolveAutomationCause(engine, player, kind, world, now);
            engine.recordBlock(
                    now, world, block.getX(), block.getY(), block.getZ(),
                    id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                    autoCause != null ? autoCause.key() : null,
                    autoCause != null ? autoCause.displayName() : null,
                    action, matKey, 0, false, null
            );
            if (action == ForensicAction.FIRE_LAVA_PLACE && !kind.isAutomation()) {
                int worldId = engine.dictionary().internWorld(world);
                int actorId = engine.dictionary().internActor(kind, id.canonicalKey(), player.getName());
                engine.taintTracker().taintBlock(worldId, block.getX(), block.getY(), block.getZ(), actorId, now);
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onBucketEmpty(PlayerBucketEmptyEvent event) {
        Player player = event.getPlayer();
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        if (runtime.anomalyShield().isBrakeActiveFor(id.canonicalKey())) {
            event.setCancelled(true);
            notifyQuarantined(player);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBucketEmptyRecord(PlayerBucketEmptyEvent event) {
        if (event.getBucket() != Material.LAVA_BUCKET) {
            return;
        }
        Player player = event.getPlayer();
        Block b = event.getBlock();
        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            long now = Instant.now().getEpochSecond();
            String world = b.getWorld().getName();
            PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
            ActorKind kind = resolveActorKind(player);
            ForensicDictionary.ActorEntry autoCause = resolveAutomationCause(engine, player, kind, world, now);
            engine.recordBlock(
                    now, world, b.getX(), b.getY(), b.getZ(),
                    id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                    autoCause != null ? autoCause.key() : null,
                    autoCause != null ? autoCause.displayName() : null,
                    ForensicAction.FIRE_LAVA_PLACE, "minecraft:lava_bucket", 0, false, null
            );
            if (!kind.isAutomation()) {
                int worldId = engine.dictionary().internWorld(world);
                int actorId = engine.dictionary().internActor(kind, id.canonicalKey(), player.getName());
                engine.taintTracker().taintBlock(worldId, b.getX(), b.getY(), b.getZ(), actorId, now);
            }
        }
    }

    // -------------------------------------------------------------------------
    // TNT Prime & Explosions (ExplosionResult-safe, ignores Wind Charges!)
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onTntPrime(TNTPrimeEvent event) {
        Block block = event.getBlock();
        String world = block.getWorld().getName();
        Entity primer = event.getPrimingEntity();

        // Attribute direct player priming AND Flame Arrow / Fireball projectile shooters!
        Player primerPlayer = resolvePlayerOrShooter(null, primer);
        if (primerPlayer != null) {
            if (runtime.isQuarantined(primerPlayer)) {
                event.setCancelled(true);
                notifyQuarantined(primerPlayer);
                return;
            }
            PlayerIdentity id = runtime.resolveIdentity(primerPlayer.getUniqueId(), primerPlayer.getName());
            AnomalyShieldService.AnomalyOutcome out = runtime.anomalyShield().recordTntActivity(
                    id, runtime.isPrivileged(primerPlayer), world, block.getX(), block.getY(), block.getZ(), 1
            );
            if (out.brakeTriggered() && runtime.config().emergencyBrake().cancelTntAndSpawns()) {
                event.setCancelled(true);
                notifyQuarantined(primerPlayer);
                return;
            }
        }

        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            return;
        }

        long now = Instant.now().getEpochSecond();
        String causeDetail = event.getCause().name();
        if (primerPlayer != null) {
            PlayerIdentity id = runtime.resolveIdentity(primerPlayer.getUniqueId(), primerPlayer.getName());
            engine.recordTntPrime(
                    now, world, block.getX(), block.getY(), block.getZ(),
                    0, 0, id.canonicalKey(), primerPlayer.getName(), resolveActorKind(primerPlayer), causeDetail
            );
        } else if (primer != null) {
            // TNT chain ignition or non-player entity priming TNT
            engine.recordTntPrime(
                    now, world, block.getX(), block.getY(), block.getZ(),
                    0, primer.getEntityId(),
                    "entity:" + primer.getType().name().toLowerCase(Locale.ROOT),
                    primer.getType().name(), ActorKind.SYSTEM, causeDetail
            );
        } else {
            // Redstone / Fire / Dispenser block priming TNT
            Block primingBlock = event.getPrimingBlock();
            if (primingBlock != null) {
                int worldId = engine.dictionary().internWorld(world);
                int rootActor = engine.taintTracker().resolveBlockCause(
                        worldId, primingBlock.getX(), primingBlock.getY(), primingBlock.getZ(), now
                );
                if (rootActor > 0) {
                    engine.taintTracker().taintBlock(worldId, block.getX(), block.getY(), block.getZ(), rootActor, now);
                }
            }
            engine.recordTntPrime(
                    now, world, block.getX(), block.getY(), block.getZ(),
                    0, 0, null, "#tnt", ActorKind.SYSTEM, causeDetail
            );
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onEntityExplode(EntityExplodeEvent event) {
        ExplosionResult res = event.getExplosionResult();
        if (res != ExplosionResult.DESTROY && res != ExplosionResult.DESTROY_WITH_DECAY) {
            // Ignore Wind Charges (TRIGGER_BLOCK / KEEP)!
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null || event.blockList().isEmpty()) {
            return;
        }
        Entity entity = event.getEntity();
        String world = event.getLocation().getWorld() != null ? event.getLocation().getWorld().getName() : "world";
        long now = Instant.now().getEpochSecond();
        int sourceEntityId = entity.getEntityId();
        String actorKey = "entity:" + entity.getType().name().toLowerCase(Locale.ROOT);
        String actorName = "#" + entity.getType().name().toLowerCase(Locale.ROOT);

        // Seed entity taint if not already tracked via TNT chain:
        // covers direct TNTPrimed.getSource(), Projectiles (Fireball/WitherSkull), and EndCrystal/TNT Minecart detonators.
        if (engine.taintTracker().resolveEntityCause(sourceEntityId, now) == 0) {
            Player directResponsible = null;
            if (entity instanceof TNTPrimed tnt) {
                directResponsible = resolvePlayerOrShooter(null, tnt.getSource());
                if (directResponsible == null && tnt.getSource() != null) {
                    int chained = engine.taintTracker().resolveEntityCause(tnt.getSource().getEntityId(), now);
                    if (chained > 0) {
                        engine.taintTracker().taintEntity(sourceEntityId, chained, 1, now);
                    }
                }
            } else {
                directResponsible = resolvePlayerOrShooter(null, entity);
                if (directResponsible == null && entity.getLastDamageCause() instanceof EntityDamageByEntityEvent edbe) {
                    directResponsible = resolvePlayerOrShooter(null, edbe.getDamager());
                }
            }
            if (directResponsible != null) {
                PlayerIdentity pid = runtime.resolveIdentity(directResponsible.getUniqueId(), directResponsible.getName());
                int pActorId = engine.dictionary().internActor(resolveActorKind(directResponsible), pid.canonicalKey(), directResponsible.getName());
                engine.taintTracker().taintEntity(sourceEntityId, pActorId, 0, now);
            }
        }

        for (Block b : event.blockList()) {
            if (b.getType().isAir()) {
                continue;
            }
            engine.recordExplosion(
                    now, world, b.getX(), b.getY(), b.getZ(),
                    sourceEntityId, actorKey, actorName, b.getType().getKey().toString(), false
            );
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBlockExplode(BlockExplodeEvent event) {
        ExplosionResult res = event.getExplosionResult();
        if (res != ExplosionResult.DESTROY && res != ExplosionResult.DESTROY_WITH_DECAY) {
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null || event.blockList().isEmpty()) {
            return;
        }
        Block origin = event.getBlock();
        String world = origin.getWorld().getName();
        long now = Instant.now().getEpochSecond();
        int worldId = engine.dictionary().internWorld(world);
        int originCause = engine.taintTracker().resolveBlockCause(worldId, origin.getX(), origin.getY(), origin.getZ(), now);
        for (Block b : event.blockList()) {
            if (b.getType().isAir()) {
                continue;
            }
            if (originCause > 0) {
                engine.taintTracker().taintBlock(worldId, b.getX(), b.getY(), b.getZ(), originCause, now);
            }
            engine.recordExplosion(
                    now, world, b.getX(), b.getY(), b.getZ(),
                    0, "explosion:block", "#block_explosion", b.getType().getKey().toString(), false
            );
        }
    }

    // -------------------------------------------------------------------------
    // Entities, ArmorStands, Citizens NPCs, Paper 1.21.9+ Native MANNEQUIN
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onEntityPlace(EntityPlaceEvent event) {
        Player player = event.getPlayer();
        Entity entity = event.getEntity();
        EntityType type = event.getEntityType();
        if (player == null) {
            return;
        }
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }

        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        boolean privileged = runtime.isPrivileged(player);
        Location loc = entity.getLocation();
        String world = loc.getWorld() != null ? loc.getWorld().getName() : "world";

        if (isWatchedNpcOrLagEntity(entity, type)) {
            AnomalyShieldService.AnomalyOutcome out = type == EntityType.TNT_MINECART
                    ? runtime.anomalyShield().recordTntActivity(id, privileged, world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(), 1)
                    : runtime.anomalyShield().recordNpcOrEntitySpawn(id, privileged, world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(), 1);
            if (out.brakeTriggered() && runtime.config().emergencyBrake().cancelTntAndSpawns()) {
                event.setCancelled(true);
                notifyQuarantined(player);
                return;
            }
            ForensicEngine engine = runtime.forensicEngine();
            if (engine != null) {
                if (isNpcOrMannequin(entity, type)) {
                    engine.recordNpcSpawn(world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                            id.canonicalKey(), player.getName(), resolveActorKind(player),
                            type.getKey().toString(), "ENTITY_PLACE");
                } else {
                    engine.recordEntitySpawn(world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                            id.canonicalKey(), player.getName(), resolveActorKind(player),
                            type.getKey().toString(), entity.getEntityId());
                }
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onCreatureSpawn(CreatureSpawnEvent event) {
        Entity entity = event.getEntity();
        EntityType type = entity.getType();
        CreatureSpawnEvent.SpawnReason reason = event.getSpawnReason();

        boolean npcLike = isNpcOrMannequin(entity, type);
        boolean suspiciousReason = reason == CreatureSpawnEvent.SpawnReason.COMMAND
                || reason == CreatureSpawnEvent.SpawnReason.CUSTOM
                || reason == CreatureSpawnEvent.SpawnReason.SPAWNER_EGG
                || reason == CreatureSpawnEvent.SpawnReason.DISPENSE_EGG
                || reason == CreatureSpawnEvent.SpawnReason.DEFAULT;

        if (!npcLike && !(suspiciousReason && isWatchedNpcOrLagEntity(entity, type))) {
            return;
        }
        handleWatchedEntitySpawn(entity, type, reason.name(), () -> event.setCancelled(true));
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onEntitySpawn(EntitySpawnEvent event) {
        if (event instanceof CreatureSpawnEvent) {
            return; // Already handled by onCreatureSpawn without double counting
        }
        Entity entity = event.getEntity();
        EntityType type = entity.getType();
        Location loc = event.getLocation();
        String world = loc.getWorld() != null ? loc.getWorld().getName() : "world";

        // Propagate block/source taint into newly spawned TNTPrimed entity for TNT chain attribution
        if (entity instanceof TNTPrimed tnt) {
            ForensicEngine engine = runtime.forensicEngine();
            if (engine != null) {
                long now = Instant.now().getEpochSecond();
                int worldId = engine.dictionary().internWorld(world);
                int fallbackActor = 0;
                Player sourcePlayer = resolvePlayerOrShooter(null, tnt.getSource());
                if (sourcePlayer != null) {
                    PlayerIdentity pid = runtime.resolveIdentity(sourcePlayer.getUniqueId(), sourcePlayer.getName());
                    fallbackActor = engine.dictionary().internActor(resolveActorKind(sourcePlayer), pid.canonicalKey(), sourcePlayer.getName());
                } else if (tnt.getSource() != null) {
                    fallbackActor = engine.taintTracker().resolveEntityCause(tnt.getSource().getEntityId(), now);
                }
                engine.taintTracker().attachBlockTaintToSpawnedEntity(
                        worldId, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                        tnt.getEntityId(), fallbackActor, now
                );
            }
            return;
        }

        if (isWatchedNpcOrLagEntity(entity, type)) {
            handleWatchedEntitySpawn(entity, type, "ENTITY_SPAWN", () -> event.setCancelled(true));
        }
    }

    private void handleWatchedEntitySpawn(Entity entity, EntityType type, String detail, Runnable cancelAction) {
        Location loc = entity.getLocation();
        if (loc.getWorld() == null) {
            return;
        }
        String world = loc.getWorld().getName();
        RecentCommandActor cmdActor = findRecentSpawnCommandActor(world, loc);

        if (cmdActor != null) {
            AnomalyShieldService.AnomalyOutcome out = runtime.anomalyShield().recordNpcOrEntitySpawn(
                    cmdActor.identity(), cmdActor.privileged(), world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(), 1
            );
            if (out.brakeTriggered() && runtime.config().emergencyBrake().cancelTntAndSpawns()) {
                cancelAction.run();
                return;
            }
        }

        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            String actorKey = cmdActor != null ? cmdActor.identity().canonicalKey() : "system:spawn";
            String actorName = cmdActor != null ? cmdActor.identity().username() : "#spawn";
            ActorKind kind = cmdActor != null
                    ? (cmdActor.privileged() ? ActorKind.ADMIN : ActorKind.PLAYER)
                    : ActorKind.SYSTEM;
            if (isNpcOrMannequin(entity, type)) {
                engine.recordNpcSpawn(world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                        actorKey, actorName, kind, type.getKey().toString(), detail);
            } else {
                engine.recordEntitySpawn(world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                        actorKey, actorName, kind, type.getKey().toString(), entity.getEntityId());
            }
        }
    }

    private static boolean isNpcOrMannequin(Entity entity, EntityType type) {
        if (entity.hasMetadata("NPC")) {
            return true;
        }
        String name = type.name();
        return "MANNEQUIN".equals(name) || type == EntityType.ARMOR_STAND;
    }

    private static boolean isWatchedNpcOrLagEntity(Entity entity, EntityType type) {
        if (isNpcOrMannequin(entity, type)) {
            return true;
        }
        return type == EntityType.END_CRYSTAL
                || type == EntityType.TNT_MINECART
                || type == EntityType.VILLAGER
                || type == EntityType.WANDERING_TRADER;
    }

    // -------------------------------------------------------------------------
    // Containers (Chests / Barrels / Shulkers / Hoppers — ignores Sentinel GUIs)
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onInventoryOpen(InventoryOpenEvent event) {
        Inventory top = event.getInventory();
        InventoryHolder holder = top.getHolder();
        if (holder instanceof SentinelGuiManager.SentinelMenuHolder) {
            return;
        }
        if (!(event.getPlayer() instanceof Player player)) {
            return;
        }
        Location loc = resolveContainerLocation(holder);
        if (loc == null || loc.getWorld() == null) {
            return;
        }
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
            String containerType = loc.getBlock().getType().getKey().toString();
            engine.recordContainer(
                    loc.getWorld().getName(), loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                    id.canonicalKey(), player.getName(), resolveActorKind(player),
                    ForensicAction.CONTAINER_OPEN, containerType, 0, false, null
            );
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onInventoryClickContainer(InventoryClickEvent event) {
        Inventory top = event.getView().getTopInventory();
        InventoryHolder holder = top.getHolder();
        if (holder instanceof SentinelGuiManager.SentinelMenuHolder) {
            return;
        }
        if (!(event.getWhoClicked() instanceof Player player)) {
            return;
        }
        Location loc = resolveContainerLocation(holder);
        if (loc == null || loc.getWorld() == null) {
            return;
        }

        boolean clickedTop = event.getClickedInventory() != null && event.getClickedInventory().equals(top);
        InventoryAction act = event.getAction();
        ForensicAction forensicAction = null;
        ItemStack item = null;

        if (clickedTop && (act == InventoryAction.PICKUP_ALL || act == InventoryAction.PICKUP_HALF
                || act == InventoryAction.PICKUP_ONE || act == InventoryAction.PICKUP_SOME
                || act == InventoryAction.MOVE_TO_OTHER_INVENTORY || act == InventoryAction.HOTBAR_SWAP
                || act == InventoryAction.DROP_ALL_SLOT || act == InventoryAction.DROP_ONE_SLOT)) {
            forensicAction = ForensicAction.CONTAINER_TAKE;
            item = event.getCurrentItem();
        } else if (clickedTop && (act == InventoryAction.PLACE_ALL || act == InventoryAction.PLACE_ONE
                || act == InventoryAction.PLACE_SOME || act == InventoryAction.SWAP_WITH_CURSOR)) {
            forensicAction = ForensicAction.CONTAINER_PUT;
            item = event.getCursor();
        } else if (!clickedTop && act == InventoryAction.MOVE_TO_OTHER_INVENTORY) {
            forensicAction = ForensicAction.CONTAINER_PUT;
            item = event.getCurrentItem();
        }

        if (forensicAction == null || item == null || item.getType().isAir()) {
            return;
        }

        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        String world = loc.getWorld().getName();
        ForensicEngine engine = runtime.forensicEngine();
        if (engine != null) {
            engine.recordContainer(
                    world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ(),
                    id.canonicalKey(), player.getName(), resolveActorKind(player),
                    forensicAction, item.getType().getKey().toString(), item.getAmount(),
                    false, loc.getBlock().getType().getKey().toString()
            );
        }
        if (forensicAction == ForensicAction.CONTAINER_TAKE) {
            runtime.anomalyShield().recordContainerTake(
                    id, runtime.isPrivileged(player), world, loc.getBlockX(), loc.getBlockY(), loc.getBlockZ()
            );
        }
    }

    private static Location resolveContainerLocation(InventoryHolder holder) {
        if (holder instanceof Container container) {
            return container.getBlock().getLocation();
        }
        if (holder instanceof DoubleChest dc) {
            return dc.getLocation();
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Signs, Pistons, Dispensers
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onSignChange(SignChangeEvent event) {
        Player player = event.getPlayer();
        if (runtime.isQuarantined(player)) {
            event.setCancelled(true);
            notifyQuarantined(player);
            return;
        }
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            return;
        }
        Block block = event.getBlock();
        List<Component> lines = event.lines();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            String txt = PLAIN.serialize(lines.get(i)).trim();
            if (!txt.isEmpty()) {
                if (!sb.isEmpty()) sb.append(" | ");
                sb.append(txt);
            }
        }
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        engine.recordEvent(
                Instant.now().getEpochSecond(),
                block.getWorld().getName(), block.getX(), block.getY(), block.getZ(),
                id.canonicalKey(), player.getName(), resolveActorKind(player),
                null, null,
                ForensicAction.SIGN_EDIT, block.getType().getKey().toString(),
                0, false, sb.toString()
        );
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onPistonExtend(BlockPistonExtendEvent event) {
        propagatePistonTaint(event.getBlock(), event.getBlocks(), event.getDirection());
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onPistonRetract(BlockPistonRetractEvent event) {
        propagatePistonTaint(event.getBlock(), event.getBlocks(), event.getDirection());
    }

    private void propagatePistonTaint(Block piston, List<Block> movedBlocks, BlockFace dir) {
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null || movedBlocks.isEmpty()) {
            return;
        }
        long now = Instant.now().getEpochSecond();
        String world = piston.getWorld().getName();
        int worldId = engine.dictionary().internWorld(world);
        int pistonOwner = engine.taintTracker().resolveBlockCause(worldId, piston.getX(), piston.getY(), piston.getZ(), now);
        for (Block moved : movedBlocks) {
            int cause = engine.taintTracker().resolveBlockCause(worldId, moved.getX(), moved.getY(), moved.getZ(), now);
            int effective = cause > 0 ? cause : pistonOwner;
            if (effective > 0) {
                Block dest = moved.getRelative(dir);
                engine.taintTracker().taintBlock(worldId, dest.getX(), dest.getY(), dest.getZ(), effective, now);
            }
        }
        engine.recordBlock(
                now, world, piston.getX(), piston.getY(), piston.getZ(),
                ForensicDictionary.ACTOR_PISTON, ForensicDictionary.ACTOR_PISTON, ActorKind.SYSTEM, null,
                null, null, ForensicAction.PISTON_CYCLE, piston.getType().getKey().toString(),
                movedBlocks.size(), false, null
        );
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onBlockDispense(BlockDispenseEvent event) {
        ForensicEngine engine = runtime.forensicEngine();
        if (engine == null) {
            return;
        }
        Block dispenser = event.getBlock();
        String world = dispenser.getWorld().getName();
        long now = Instant.now().getEpochSecond();
        int worldId = engine.dictionary().internWorld(world);
        int owner = engine.taintTracker().resolveBlockCause(worldId, dispenser.getX(), dispenser.getY(), dispenser.getZ(), now);

        ItemStack item = event.getItem();
        if (owner > 0 && dispenser.getBlockData() instanceof Directional directional) {
            Block front = dispenser.getRelative(directional.getFacing());
            engine.taintTracker().taintBlock(worldId, front.getX(), front.getY(), front.getZ(), owner, now);
        }
        engine.recordBlock(
                now, world, dispenser.getX(), dispenser.getY(), dispenser.getZ(),
                ForensicDictionary.ACTOR_DISPENSER, ForensicDictionary.ACTOR_DISPENSER, ActorKind.SYSTEM, null,
                null, null, ForensicAction.DISPENSER_TRIGGER, item.getType().getKey().toString(),
                item.getAmount(), false, null
        );
    }

    // -------------------------------------------------------------------------
    // Commands (Strict Private-Chat Privacy Filter + Admin Abuse Audit)
    // -------------------------------------------------------------------------

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onPlayerCommand(PlayerCommandPreprocessEvent event) {
        CommandSanitizer.ParsedCommand parsed = CommandSanitizer.parse(event.getMessage());
        if (parsed.isPrivate()) {
            // STRICT PRIVACY: NEVER capture, log, or track private chat or login/password commands!
            return;
        }

        Player player = event.getPlayer();
        PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
        boolean privileged = runtime.isPrivileged(player);
        Location loc = player.getLocation();
        String world = loc.getWorld() != null ? loc.getWorld().getName() : "world";
        int x = loc.getBlockX();
        int y = loc.getBlockY();
        int z = loc.getBlockZ();

        if (SPAWN_TRIGGER_COMMANDS.contains(parsed.normalizedRoot())) {
            recentSpawnCommandByWorld.put(world, new RecentCommandActor(
                    id, privileged, world, x, y, z, System.currentTimeMillis()
            ));
        }

        if (parsed.commandClass() == CommandSanitizer.CommandClass.DANGEROUS) {
            if (runtime.isQuarantined(player)) {
                event.setCancelled(true);
                notifyQuarantined(player);
                return;
            }
            AnomalyShieldService.AnomalyOutcome out = runtime.anomalyShield().recordDangerousCommand(
                    id, privileged, world, x, y, z
            );
            if (out.brakeTriggered()) {
                event.setCancelled(true);
                notifyQuarantined(player);
                return;
            }
            ForensicEngine engine = runtime.forensicEngine();
            if (engine != null) {
                ActorKind kind = privileged ? ActorKind.ADMIN : ActorKind.PLAYER;
                if (parsed.isPermissionCommand()) {
                    engine.recordPermissionChange(world, x, y, z, id.canonicalKey(), player.getName(), kind, parsed.normalizedCommandLine());
                } else {
                    engine.recordAdminCommand(world, x, y, z, id.canonicalKey(), player.getName(), kind, parsed.normalizedCommandLine());
                    Optional<BulkEditBounds> bulk = parseVanillaBulkEditCommand(parsed.normalizedCommandLine(), x, y, z);
                    if (bulk.isPresent()) {
                        BulkEditBounds b = bulk.get();
                        engine.recordBulkEdit(
                                world, b.minX(), b.minY(), b.minZ(), b.maxX(), b.maxY(), b.maxZ(),
                                id.canonicalKey(), player.getName(), kind, b.subject(), b.volume(), parsed.normalizedCommandLine()
                        );
                    }
                }
            }
        } else if (parsed.commandClass() == CommandSanitizer.CommandClass.NORMAL_MODERATION) {
            runtime.anomalyShield().recordNormalModerationCommand(id, privileged, world, x, y, z);
            if (privileged && runtime.config().anomalyMonitor().auditPrivilegedActors()) {
                ForensicEngine engine = runtime.forensicEngine();
                if (engine != null) {
                    engine.recordAdminCommand(world, x, y, z, id.canonicalKey(), player.getName(), ActorKind.ADMIN, parsed.normalizedCommandLine());
                }
            }
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onServerCommand(ServerCommandEvent event) {
        CommandSanitizer.ParsedCommand parsed = CommandSanitizer.parse(event.getCommand());
        if (parsed.isPrivate()) {
            return;
        }
        if (parsed.commandClass() == CommandSanitizer.CommandClass.DANGEROUS) {
            ForensicEngine engine = runtime.forensicEngine();
            if (engine != null) {
                if (parsed.isPermissionCommand()) {
                    engine.recordPermissionChange("console", 0, 0, 0, "console", "CONSOLE", ActorKind.CONSOLE, parsed.normalizedCommandLine());
                } else {
                    engine.recordAdminCommand("console", 0, 0, 0, "console", "CONSOLE", ActorKind.CONSOLE, parsed.normalizedCommandLine());
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private RecentCommandActor findRecentSpawnCommandActor(String world, Location loc) {
        RecentCommandActor rec = recentSpawnCommandByWorld.get(world);
        if (rec == null) {
            return null;
        }
        if ((System.currentTimeMillis() - rec.epochMillis()) > COMMAND_ATTRIBUTION_WINDOW_MS) {
            return null;
        }
        long dx = (long) loc.getBlockX() - rec.x();
        long dz = (long) loc.getBlockZ() - rec.z();
        if (dx * dx + dz * dz > 96L * 96L) {
            return null;
        }
        return rec;
    }

    private ActorKind resolveActorKind(Player player) {
        if (player.hasMetadata("NPC")) {
            return ActorKind.FAKE_PLAYER;
        }
        Optional<ActorKind> auto = CausalTaintTracker.isFakeOrAutomationActor(
                player.getName(), player.getUniqueId().toString(), player.getClass().getName()
        );
        if (auto.isPresent()) {
            return auto.get();
        }
        return runtime.isPrivileged(player) ? ActorKind.ADMIN : ActorKind.PLAYER;
    }

    private static Player resolvePlayerOrShooter(Player directPlayer, Entity entity) {
        if (directPlayer != null) {
            return directPlayer;
        }
        if (entity instanceof Player p) {
            return p;
        }
        if (entity instanceof Projectile proj && proj.getShooter() instanceof Player shooter) {
            return shooter;
        }
        return null;
    }

    private static ForensicDictionary.ActorEntry resolveAutomationCause(
            ForensicEngine engine,
            Player player,
            ActorKind kind,
            String world,
            long nowEpochSec
    ) {
        if (!kind.isAutomation()) {
            return null;
        }
        Location pLoc = player.getLocation();
        if (pLoc.getWorld() == null || !world.equals(pLoc.getWorld().getName())) {
            return null;
        }
        int worldId = engine.dictionary().internWorld(world);
        int ownerId = engine.taintTracker().resolveBlockCause(
                worldId, pLoc.getBlockX(), pLoc.getBlockY(), pLoc.getBlockZ(), nowEpochSec
        );
        return ownerId > 0 ? engine.dictionary().actor(ownerId) : null;
    }

    record BulkEditBounds(int minX, int minY, int minZ, int maxX, int maxY, int maxZ, int volume, String subject) {}

    /**
     * Parses vanilla {@code /fill <x1> <y1> <z1> <x2> <y2> <z2> <block>} and
     * {@code /clone <x1> <y1> <z1> <x2> <y2> <z2> <dx> <dy> <dz>} AABB coordinates
     * (supporting absolute and {@code ~} relative integers) so remote bulk edits appear
     * in spatial {@code /report here} queries at the edited site.
     */
    static Optional<BulkEditBounds> parseVanillaBulkEditCommand(
            String normalizedCommandLine,
            int originX,
            int originY,
            int originZ
    ) {
        if (normalizedCommandLine == null || normalizedCommandLine.isBlank()) {
            return Optional.empty();
        }
        String[] parts = normalizedCommandLine.trim().split("\\s+");
        if (parts.length < 8) {
            return Optional.empty();
        }
        String cmd = parts[0];
        if ("fill".equals(cmd)) {
            Integer x1 = parseBlockCoord(parts[1], originX);
            Integer y1 = parseBlockCoord(parts[2], originY);
            Integer z1 = parseBlockCoord(parts[3], originZ);
            Integer x2 = parseBlockCoord(parts[4], originX);
            Integer y2 = parseBlockCoord(parts[5], originY);
            Integer z2 = parseBlockCoord(parts[6], originZ);
            if (x1 == null || y1 == null || z1 == null || x2 == null || y2 == null || z2 == null) {
                return Optional.empty();
            }
            int loX = Math.min(x1, x2), hiX = Math.max(x1, x2);
            int loY = Math.min(y1, y2), hiY = Math.max(y1, y2);
            int loZ = Math.min(z1, z2), hiZ = Math.max(z1, z2);
            int vol = clampedVolume(loX, loY, loZ, hiX, hiY, hiZ);
            String rawBlock = parts[7];
            int cut = rawBlock.length();
            int bracket = rawBlock.indexOf('[');
            int brace = rawBlock.indexOf('{');
            if (bracket >= 0 && bracket < cut) cut = bracket;
            if (brace >= 0 && brace < cut) cut = brace;
            String subject = cut > 0 ? rawBlock.substring(0, cut).toLowerCase(Locale.ROOT) : "minecraft:air";
            return Optional.of(new BulkEditBounds(loX, loY, loZ, hiX, hiY, hiZ, vol, subject));
        }
        if ("clone".equals(cmd) && parts.length >= 10) {
            Integer x1 = parseBlockCoord(parts[1], originX);
            Integer y1 = parseBlockCoord(parts[2], originY);
            Integer z1 = parseBlockCoord(parts[3], originZ);
            Integer x2 = parseBlockCoord(parts[4], originX);
            Integer y2 = parseBlockCoord(parts[5], originY);
            Integer z2 = parseBlockCoord(parts[6], originZ);
            Integer dx = parseBlockCoord(parts[7], originX);
            Integer dy = parseBlockCoord(parts[8], originY);
            Integer dz = parseBlockCoord(parts[9], originZ);
            if (x1 == null || y1 == null || z1 == null || x2 == null || y2 == null || z2 == null
                    || dx == null || dy == null || dz == null) {
                return Optional.empty();
            }
            int spanX = Math.abs(x2 - x1);
            int spanY = Math.abs(y2 - y1);
            int spanZ = Math.abs(z2 - z1);
            int hiX = dx + spanX;
            int hiY = dy + spanY;
            int hiZ = dz + spanZ;
            int vol = clampedVolume(dx, dy, dz, hiX, hiY, hiZ);
            return Optional.of(new BulkEditBounds(dx, dy, dz, hiX, hiY, hiZ, vol, "minecraft:clone"));
        }
        return Optional.empty();
    }

    private static Integer parseBlockCoord(String token, int origin) {
        if (token == null || token.isEmpty() || token.charAt(0) == '^') {
            return null;
        }
        try {
            if (token.charAt(0) == '~') {
                if (token.length() == 1) {
                    return origin;
                }
                return origin + (int) Math.floor(Double.parseDouble(token.substring(1)));
            }
            return (int) Math.floor(Double.parseDouble(token));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static int clampedVolume(int loX, int loY, int loZ, int hiX, int hiY, int hiZ) {
        long dx = (long) hiX - (long) loX + 1L;
        long dy = (long) hiY - (long) loY + 1L;
        long dz = (long) hiZ - (long) loZ + 1L;
        if (dx <= 0L || dy <= 0L || dz <= 0L) {
            return 1;
        }
        long xy = dx > 10_000_000L / dy ? 10_000_000L : dx * dy;
        long xyz = xy > 10_000_000L / dz ? 10_000_000L : xy * dz;
        return (int) Math.max(1L, Math.min(10_000_000L, xyz));
    }

    private void notifyQuarantined(Player player) {
        long now = System.currentTimeMillis();
        if (lastQuarantineNoticeMillis.size() > 1_024) {
            lastQuarantineNoticeMillis.entrySet().removeIf(e -> (now - e.getValue()) > 60_000L);
        }
        Long last = lastQuarantineNoticeMillis.get(player.getUniqueId());
        if (last != null && (now - last) < 3_000L) {
            return;
        }
        lastQuarantineNoticeMillis.put(player.getUniqueId(), now);
        player.sendMessage(runtime.messages().warn(
                "你当前处于安全软隔离状态（只读观察），破坏/放置/点火/容器/危险命令已被临时拦截。",
                "You are currently in Soft Quarantine (read-only); destructive actions, fire ignition, and containers are temporarily blocked."
        ));
    }
}
