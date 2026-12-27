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
            engine.recordBlock(
                    Instant.now().getEpochSecond(), world, block.getX(), block.getY(), block.getZ(),
                    id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                    null, null, ForensicAction.BLOCK_BREAK, matKey, 0, false, null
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
        Player player = event.getPlayer();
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
            engine.recordBlock(
                    Instant.now().getEpochSecond(), world, block.getX(), block.getY(), block.getZ(),
                    id.canonicalKey(), player.getName(), kind, player.getClass().getName(),
                    null, null, action, matKey, 0, false, null
            );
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
        if (event.getBucket() == Material.LAVA_BUCKET) {
            Block b = event.getBlock();
            ForensicEngine engine = runtime.forensicEngine();
            if (engine != null) {
                PlayerIdentity id = runtime.resolveIdentity(player.getUniqueId(), player.getName());
                engine.recordBlock(
                        Instant.now().getEpochSecond(), b.getWorld().getName(), b.getX(), b.getY(), b.getZ(),
                        id.canonicalKey(), player.getName(), resolveActorKind(player), player.getClass().getName(),
                        null, null, ForensicAction.FIRE_LAVA_PLACE, "minecraft:lava_bucket", 0, false, null
                );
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

        Player primerPlayer = (primer instanceof Player p) ? p : null;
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
            // TNT chain ignition or projectile/entity priming TNT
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

        // If TNTPrimed has a direct player source, seed entity taint before recording
        if (entity instanceof TNTPrimed tnt && tnt.getSource() instanceof Player p) {
            PlayerIdentity pid = runtime.resolveIdentity(p.getUniqueId(), p.getName());
            int pActorId = engine.dictionary().internActor(resolveActorKind(p), pid.canonicalKey(), p.getName());
            engine.taintTracker().taintEntity(sourceEntityId, pActorId, 0, now);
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
                if (tnt.getSource() instanceof Player p) {
                    PlayerIdentity pid = runtime.resolveIdentity(p.getUniqueId(), p.getName());
                    fallbackActor = engine.dictionary().internActor(resolveActorKind(p), pid.canonicalKey(), p.getName());
                } else if (tnt.getSource() != null) {
                    fallbackActor = engine.taintTracker().resolveEntityCause(tnt.getSource().getEntityId(), now);
                }
                engine.taintTracker().propagateBlockToEntity(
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
                "system:piston", "#piston", ActorKind.SYSTEM, null,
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
                "system:dispenser", "#dispenser", ActorKind.SYSTEM, null,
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
        Optional<ActorKind> auto = CausalTaintTracker.isFakeOrAutomationActor(
                player.getName(), player.getUniqueId().toString(), player.getClass().getName()
        );
        if (auto.isPresent()) {
            return auto.get();
        }
        return runtime.isPrivileged(player) ? ActorKind.ADMIN : ActorKind.PLAYER;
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
