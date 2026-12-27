# Platform Adapters & Extension SPI Guide

YunqiSentinel separates all cryptographic, forensic, IP intelligence, risk governance, and federation client engines into pure-Java-21 core modules (`sentinel-api`, `sentinel-crypto`, `sentinel-ipdb`, `sentinel-forensics`, `sentinel-risk`, `sentinel-client`).

Any Minecraft server or proxy platform—**Paper, Folia, Fabric 1.21.x, NeoForge 1.21.x, Forge, or Velocity**—can integrate the entire YunqiSentinel stack by implementing `PlatformAdapter` and forwarding lightweight lifecycle/game events to `ForensicEngine`, `AdminAbuseDetector`, `IpIntelService`, and `FederationClient`.

---

## 1. The `PlatformAdapter` SPI (`sentinel-api`)

Defined in `cn.yunqimc.sentinel.api.platform.PlatformAdapter`:

```java
package cn.yunqimc.sentinel.api.platform;

import java.nio.file.Path;

public interface PlatformAdapter {
    String platformName();
    String platformVersion();
    String pluginVersion();
    Path dataDirectory();
    boolean isOnlineMode();
    double currentMspt();
    void runAsync(Runnable task);
    void runAsyncRepeating(Runnable task, long initialDelayMs, long periodMs);
    void broadcastStaff(String miniMessage);
    void logInfo(String message);
    void logWarn(String message);
}
```

### Shared Core Bootstrap Pattern (Identical Across All Platforms)

Every platform adapter bootstraps the same core services using `PlatformAdapter`:

```java
Path dataDir = adapter.dataDirectory();

// 1. Encrypted Ed25519 server identity (PBKDF2-HMAC-SHA256 + AES-256-GCM)
Ed25519KeyManager.LoadedKeyPair identity = Ed25519KeyManager.loadOrGenerate(
        dataDir.resolve("server-identity.key.json"),
        "srv",
        passphraseChars
);

// 2. Ultra-lightweight .yqseg forensic engine (32B lock-free ring buffer + worker)
ForensicEngine forensics = new ForensicEngine(dataDir.resolve("forensics"), ForensicConfig.defaults());

// 3. Offline dual-stack IPv4/IPv6 threat & CN accelerator intelligence
IpIntelService ipIntel = new IpIntelService(dataDir.resolve("ipdb-cache"));
ipIntel.loadFromCacheAndSeed();
adapter.runAsync(ipIntel::refreshFeedsAsync);

// 4. Sliding-window admin/griefer anomaly detector
AdminAbuseDetector abuseDetector = new AdminAbuseDetector();

// 5. Zero-trust Federation Hub client (fails closed to TIER_0_LOCAL_ONLY)
FederationClientConfig fedConfig = FederationClientConfig.builder()
        .hubUrl(configuredHubUrl)
        .consentTier(configuredConsentTier)
        .serverKeyId(identity.keyId())
        .serverName(configuredServerName)
        .operatorClusterId(configuredClusterId)
        .egressAuditEnabled(configuredEgressAudit)
        .build();
FederationClient fedClient = new FederationClient(fedConfig, identity, dataDir);
```

Always derive player identities with `adapter.isOnlineMode()`:
```java
PlayerIdentity toIdentity(UUID uuid, String name, PlatformAdapter adapter, String localServerId) {
    return adapter.isOnlineMode()
            ? PlayerIdentity.online(uuid.toString(), name)
            : PlayerIdentity.offline(localServerId, uuid.toString(), name);
}
```

---

## 2. Folia (Paper 1.21.x Regionized Multithreading)

`sentinel-paper` declares `folia-supported: true` in `plugin.yml` and avoids legacy `BukkitScheduler` assumptions.

### Scheduler & Concurrency Mapping

| Task Category | Folia / Paper API | Why |
| :--- | :--- | :--- |
| Hub HTTP, IPDB refresh, forensic queries | `Bukkit.getAsyncScheduler().runNow(plugin, task)` / `runAtFixedRate(...)` | Offloads all network & `.yqseg` disk reads off region threads |
| Global state / staff broadcasts | `Bukkit.getGlobalRegionScheduler().execute(plugin, task)` | Safe without holding a chunk region lock |
| Block / chunk-local checks | `Bukkit.getRegionScheduler().execute(plugin, location, task)` | Respects Folia region thread ownership |
| Per-player enforcement / quarantine | `player.getScheduler().execute(plugin, task, retiredCallback, 0L)` | Follows player across region transfers safely |
| Forensic event ingestion | Direct `forensics.recordBlock(...)` / `recordTntPrime(...)` | `ForensicRingBuffer` uses Vyukov lock-free MPSC `AtomicLongArray` slots — concurrent calls from multiple region threads require **zero world-thread locks** |

### Safe MSPT Reading Across Paper & Folia
- On standard Paper 1.21.x, `Bukkit.getAverageTickTime()` returns recent MSPT directly.
- On Folia (where no single global tick thread exists), guard `getAverageTickTime()` defensively and fall back to a per-region tick-duration EMA or `0.0` if unsupported so `AdminAbuseDetector` never throws on Folia builds.

---

## 3. Fabric 1.21.x Blueprint (`sentinel-fabric`)

### 3.1 Gradle Setup (`sentinel-fabric/build.gradle.kts`)

```kotlin
plugins {
    id("fabric-loom") version "1.10-SNAPSHOT"
}

dependencies {
    minecraft("com.mojang:minecraft:1.21.4")
    mappings(loom.officialMojangMappings())
    modImplementation("net.fabricmc:fabric-loader:0.16.10")
    modImplementation("net.fabricmc.fabric-api:fabric-api:0.115.0+1.21.4")

    // Bundle pure-Java YunqiSentinel core modules via Jar-in-Jar (include)
    listOf(
        ":sentinel-api",
        ":sentinel-crypto",
        ":sentinel-ipdb",
        ":sentinel-forensics",
        ":sentinel-risk",
        ":sentinel-client"
    ).forEach { mod ->
        implementation(project(mod))
        include(project(mod))
    }
}
```

### 3.2 `FabricPlatformAdapter` Implementation

```java
package cn.yunqimc.sentinel.fabric;

import cn.yunqimc.sentinel.api.platform.PlatformAdapter;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class FabricPlatformAdapter implements PlatformAdapter, AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger("YunqiSentinel-Fabric");

    private final MinecraftServer server;
    private final String modVersion;
    private final Path dataDir;
    private final ScheduledExecutorService asyncPool;

    public FabricPlatformAdapter(MinecraftServer server, String modVersion) {
        this.server = server;
        this.modVersion = modVersion;
        this.dataDir = FabricLoader.getInstance().getConfigDir().resolve("yunqisentinel");
        this.asyncPool = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "ys-fabric-async");
            t.setDaemon(true);
            return t;
        });
    }

    @Override public String platformName()    { return "Fabric"; }
    @Override public String platformVersion() { return server.getServerVersion(); }
    @Override public String pluginVersion()   { return modVersion; }
    @Override public Path dataDirectory()     { return dataDir; }
    @Override public boolean isOnlineMode()   { return server.usesAuthentication(); }

    @Override
    public double currentMspt() {
        return server.getCurrentSmoothedTickTime();
    }

    @Override
    public void runAsync(Runnable task) {
        asyncPool.execute(task);
    }

    @Override
    public void runAsyncRepeating(Runnable task, long initialDelayMs, long periodMs) {
        asyncPool.scheduleAtFixedRate(task, initialDelayMs, periodMs, TimeUnit.MILLISECONDS);
    }

    @Override
    public void broadcastStaff(String plainOrFormattedText) {
        // Strip or parse MiniMessage via adventure-platform-fabric if bundled; fall back to literal Component
        Component msg = Component.literal(plainOrFormattedText);
        server.execute(() -> {
            for (ServerPlayer p : server.getPlayerList().getPlayers()) {
                if (p.hasPermissions(2)) {
                    p.sendSystemMessage(msg);
                }
            }
        });
    }

    @Override public void logInfo(String message) { LOG.info(message); }
    @Override public void logWarn(String message) { LOG.warn(message); }

    @Override
    public void close() {
        asyncPool.shutdownNow();
    }
}
```

### 3.3 Fabric Event Hooks (`DedicatedServerModInitializer`)

```java
// Lifecycle: initialize engines on SERVER_STARTED; flush & seal cleanly on SERVER_STOPPING
ServerLifecycleEvents.SERVER_STARTED.register(server -> {
    adapter = new FabricPlatformAdapter(server, "1.0.0");
    forensics = new ForensicEngine(adapter.dataDirectory().resolve("forensics"));
});

ServerLifecycleEvents.SERVER_STOPPING.register(server -> {
    if (forensics != null) forensics.close(); // drains ring buffer, flushes WAL & seals
    if (fedClient != null) fedClient.close();
    if (ipIntel != null) ipIntel.close();
    if (adapter != null) adapter.close();
});

// Block breaks (non-blocking hot path -> 32B ring buffer)
PlayerBlockBreakEvents.AFTER.register((world, player, pos, state, blockEntity) -> {
    ActorKind kind = player.hasPermissions(2) ? ActorKind.ADMIN : ActorKind.PLAYER;
    String material = BuiltInRegistries.BLOCK.getKey(state.getBlock()).toString();
    forensics.recordBlock(
            world.dimension().location().toString(),
            pos.getX(), pos.getY(), pos.getZ(),
            player.getUUID().toString(), player.getGameProfile().getName(),
            kind, ForensicAction.BLOCK_BREAK, material, false
    );
});

// Join risk & IPDB check (async off main thread!)
ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
    ServerPlayer player = handler.getPlayer();
    String ip = player.getIpAddress();
    PlayerIdentity id = adapter.isOnlineMode()
            ? PlayerIdentity.online(player.getUUID().toString(), player.getGameProfile().getName())
            : PlayerIdentity.offline("local", player.getUUID().toString(), player.getGameProfile().getName());

    adapter.runAsync(() -> {
        ipIntel.tryLookup(ip);
        fedClient.lookupPlayerRisk(id).ifPresent(profile -> {
            if (profile.wantedLevel().isAtLeast(WantedLevel.L1_ADVISORY)) {
                adapter.broadcastStaff("[YunqiSentinel] " + id.username()
                        + " risk=" + profile.dynamicRisk() + " (" + profile.wantedLevel().labelEn() + ")");
            }
        });
    });
});
```

- **Commands (`/report`, `/ys`):** Register via `CommandRegistrationCallback.EVENT` (Brigadier).
- **TNT / Explosion / Entity Spawn Hooks:** Use Fabric Mixins or `ServerEntityEvents.ENTITY_LOAD` (calling `forensics.recordTntPrime(...)`, `forensics.recordExplosion(...)`, and `forensics.recordNpcSpawn(...)` for ArmorStands / Mannequins / NPC entities).
- **Privacy Guardrail:** Do **NOT** hook `ServerMessageEvents.CHAT_MESSAGE` or private `/msg` commands.

---

## 4. NeoForge 1.21.x Blueprint (`sentinel-neoforge`)

NeoForge excels in modded survival / Create modpacks where `FakePlayer` and contraption attribution are critical.

### 4.1 Gradle Setup (`sentinel-neoforge/build.gradle.kts`)

```kotlin
plugins {
    id("net.neoforged.moddev") version "2.0.78"
}

neoForge {
    version = "21.4.120-beta" // or 21.1.x for MC 1.21.1
}

dependencies {
    listOf(
        ":sentinel-api",
        ":sentinel-crypto",
        ":sentinel-ipdb",
        ":sentinel-forensics",
        ":sentinel-risk",
        ":sentinel-client"
    ).forEach { mod ->
        implementation(project(mod))
        jarJar(project(mod))
    }
}
```

### 4.2 `NeoForgePlatformAdapter` & Modded FakePlayer/Create Attribution

```java
package cn.yunqimc.sentinel.neoforge;

import cn.yunqimc.sentinel.api.model.ActorKind;
import cn.yunqimc.sentinel.api.model.ForensicAction;
import cn.yunqimc.sentinel.api.platform.PlatformAdapter;
import cn.yunqimc.sentinel.forensics.ForensicEngine;
import net.minecraft.core.registries.BuiltInRegistries;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.util.FakePlayer;
import net.neoforged.neoforge.event.CommandEvent;
import net.neoforged.neoforge.event.entity.EntityJoinLevelEvent;
import net.neoforged.neoforge.event.level.BlockEvent;
import net.neoforged.neoforge.event.level.ExplosionEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class NeoForgePlatformAdapter implements PlatformAdapter, AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger("YunqiSentinel-NeoForge");

    private final MinecraftServer server;
    private final String modVersion;
    private final Path dataDir;
    private final ScheduledExecutorService asyncPool;

    public NeoForgePlatformAdapter(MinecraftServer server, String modVersion) {
        this.server = server;
        this.modVersion = modVersion;
        this.dataDir = FMLPaths.CONFIGDIR.get().resolve("yunqisentinel");
        this.asyncPool = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "ys-neoforge-async");
            t.setDaemon(true);
            return t;
        });
    }

    @Override public String platformName()    { return "NeoForge"; }
    @Override public String platformVersion() { return server.getServerVersion(); }
    @Override public String pluginVersion()   { return modVersion; }
    @Override public Path dataDirectory()     { return dataDir; }
    @Override public boolean isOnlineMode()   { return server.usesAuthentication(); }
    @Override public double currentMspt()     { return server.getCurrentSmoothedTickTime(); }
    @Override public void runAsync(Runnable task) { asyncPool.execute(task); }
    @Override public void runAsyncRepeating(Runnable task, long initialDelayMs, long periodMs) {
        asyncPool.scheduleAtFixedRate(task, initialDelayMs, periodMs, TimeUnit.MILLISECONDS);
    }

    @Override
    public void broadcastStaff(String text) {
        Component msg = Component.literal(text);
        server.execute(() -> {
            for (ServerPlayer p : server.getPlayerList().getPlayers()) {
                if (p.hasPermissions(2)) {
                    p.sendSystemMessage(msg);
                }
            }
        });
    }

    @Override public void logInfo(String message) { LOG.info(message); }
    @Override public void logWarn(String message) { LOG.warn(message); }
    @Override public void close()                 { asyncPool.shutdownNow(); }
}
```

**NeoForge Event Listeners (with automatic Create/FakePlayer classification):**

```java
public final class NeoForgeForensicListener {
    private final ForensicEngine forensics;

    public NeoForgeForensicListener(ForensicEngine forensics) {
        this.forensics = forensics;
    }

    private static ActorKind classifyPlayer(net.minecraft.world.entity.player.Player p) {
        if (p instanceof FakePlayer) {
            return ActorKind.FAKE_PLAYER; // Create Deployers, Mechanical Harvesters, Modular Routers
        }
        return p.hasPermissions(2) ? ActorKind.ADMIN : ActorKind.PLAYER;
    }

    @SubscribeEvent
    public void onBlockBreak(BlockEvent.BreakEvent event) {
        if (event.getLevel().isClientSide()) return;
        var player = event.getPlayer();
        var pos = event.getPos();
        String world = ((net.minecraft.server.level.ServerLevel) event.getLevel())
                .dimension().location().toString();
        String material = BuiltInRegistries.BLOCK.getKey(event.getState().getBlock()).toString();
        // Passing player.getClass().getName() lets ForensicEngine + CausalTaintTracker
        // resolve FakePlayer & Create Deployer/Contraption ownership automatically!
        forensics.recordBlock(
                System.currentTimeMillis() / 1000L, world,
                pos.getX(), pos.getY(), pos.getZ(),
                player.getUUID().toString(), player.getGameProfile().getName(),
                classifyPlayer(player), player.getClass().getName(),
                null, null,
                ForensicAction.BLOCK_BREAK, material, 0, false, null
        );
    }

    @SubscribeEvent
    public void onBlockPlace(BlockEvent.EntityPlaceEvent event) {
        if (event.getLevel().isClientSide() || !(event.getEntity() instanceof net.minecraft.world.entity.player.Player player)) {
            return;
        }
        var pos = event.getPos();
        String world = ((net.minecraft.server.level.ServerLevel) event.getLevel())
                .dimension().location().toString();
        String material = BuiltInRegistries.BLOCK.getKey(event.getPlacedBlock().getBlock()).toString();
        // Placing TNT, Pistons, Dispensers, or Create Deployer/Bearing/CartAssembler blocks
        // automatically registers a causal taint anchor inside ForensicEngine!
        forensics.recordBlock(
                world, pos.getX(), pos.getY(), pos.getZ(),
                player.getUUID().toString(), player.getGameProfile().getName(),
                classifyPlayer(player), ForensicAction.BLOCK_PLACE, material, false
        );
    }

    @SubscribeEvent
    public void onExplosionDetonate(ExplosionEvent.Detonate event) {
        if (event.getLevel().isClientSide()) return;
        // Ignore non-destructive Wind Charge impulses
        var exp = event.getExplosion();
        if (exp.getBlockInteraction() == net.minecraft.world.level.Explosion.BlockInteraction.KEEP
                || exp.getBlockInteraction() == net.minecraft.world.level.Explosion.BlockInteraction.TRIGGER_BLOCK) {
            return;
        }
        String world = event.getLevel().dimension().location().toString();
        int sourceEntityId = exp.getDirectSourceEntity() != null ? exp.getDirectSourceEntity().getId() : 0;
        for (var pos : event.getAffectedBlocks()) {
            String material = BuiltInRegistries.BLOCK.getKey(event.getLevel().getBlockState(pos).getBlock()).toString();
            forensics.recordExplosion(world, pos.getX(), pos.getY(), pos.getZ(),
                    sourceEntityId, "", "explosion", material, false);
        }
    }

    @SubscribeEvent
    public void onAdminCommand(CommandEvent event) {
        var source = event.getParseResults().getContext().getSource();
        if (!source.hasPermission(2)) return; // Never log ordinary player chat/commands
        String raw = event.getParseResults().getReader().getString();
        if (raw.startsWith("msg ") || raw.startsWith("tell ") || raw.startsWith("w ") || raw.startsWith("r ")) {
            return; // Hard zero-collection guarantee: never log private messages
        }
        var pos = source.getPosition();
        String world = source.getLevel().dimension().location().toString();
        String actorKey = source.getPlayer() != null ? source.getPlayer().getUUID().toString() : "console";
        String actorName = source.getTextName();
        ActorKind kind = source.getPlayer() != null ? ActorKind.ADMIN : ActorKind.CONSOLE;
        forensics.recordAdminCommand(world, (int) pos.x, (int) pos.y, (int) pos.z, actorKey, actorName, kind, raw);
    }
}
```

---

## 5. Minecraft Forge Blueprint (1.20.1 / 1.21.x)

Implementing `sentinel-forge` mirrors the NeoForge adapter with only package/bus namespace differences:

| Concern | NeoForge 1.21.x | Minecraft Forge |
| :--- | :--- | :--- |
| Event Bus | `NeoForge.EVENT_BUS` | `MinecraftForge.EVENT_BUS` |
| FakePlayer Class | `net.neoforged.neoforge.common.util.FakePlayer` | `net.minecraftforge.common.util.FakePlayer` |
| Config Dir | `FMLPaths.CONFIGDIR.get().resolve("yunqisentinel")` | `FMLPaths.CONFIGDIR.get().resolve("yunqisentinel")` |
| Lifecycle Events | `ServerStartingEvent` / `ServerStoppingEvent` | `ServerStartingEvent` / `ServerStoppingEvent` |
| Dependency Bundling | `jarJar(project(":sentinel-..."))` | `jarJar` or Shadow JAR (never relocate `org.sqlite` or `com.github.luben.zstd`) |

> **Hybrid Servers (Arclight / Mohist / Banner):** Prefer running the native **NeoForge/Forge** adapter OR the **Paper** plugin—never both simultaneously on the same JVM, or forensic events will be double-recorded.

---

## 6. Velocity 3.4+ Proxy Edge Architecture (`sentinel-velocity`)

Velocity runs ahead of backend game servers (`Paper`, `Folia`, `Fabric`, `NeoForge`), making it ideal for low-latency **pre-login network screening** without running a local block forensic engine (`sentinel-velocity` omits `sentinel-forensics`):

1. **Dependencies:** `sentinel-api`, `sentinel-crypto`, `sentinel-ipdb`, `sentinel-risk`, `sentinel-client` (no SQLite/Zstd needed).
2. **Pre-Login & Login Gate:**
   - On `LoginEvent` (async by default in Velocity), resolve the authenticated `PlayerIdentity` (`MOJANG_ONLINE` when `proxyServer.getConfiguration().isOnlineMode()` is `true`, otherwise `OFFLINE_LOCAL` which skips federation lookups).
   - Run local sub-microsecond `IpIntelService.tryLookup(remoteAddress)` + cached `FederationClient.lookupPlayerRisk(identity)`.
   - Enforce local operator policy per `WantedLevel` (`L0`–`L5`)—never blindly banning shared CGNAT/CN game-accelerator IPs (`IpRiskVerdict.sharedNetwork()`), and always surfacing the player's `appealToken` / Hub appeal URL if `DENY_JOIN` is configured.
3. **IP Forwarding Hygiene:** Configure `player-info-forwarding-mode = "modern"` in `velocity.toml` and enable Velocity secret forwarding on backend Paper/Fabric/NeoForge nodes so backend `IpIntelService` and `IpPseudonymizer` observe the true client IP rather than `127.0.0.1`.

---

## 7. Third-Party Adapter Verification Checklist

Before releasing any community `PlatformAdapter`:

- [ ] **Zero-Egress Tier 0 Test:** Start with `ConsentTier.TIER_0_LOCAL_ONLY` and verify zero outbound packets leave the JVM.
- [ ] **Offline Namespace Isolation:** When `isOnlineMode() == false`, verify all players map to `IdentityNamespace.OFFLINE_LOCAL` and never trigger Hub risk lookups or report uploads.
- [ ] **Hard Zero-Collection Compliance:** Confirm private messages (`/msg`, `/tell`, `/w`, `/r`), mod/plugin lists, and server config files are never captured.
- [ ] **Tick-Thread Budget:** Confirm block/entity listeners perform zero synchronous SQLite/file/HTTP I/O (only `ForensicEngine.record*` calls into the 32B ring buffer).
- [ ] **Clean Shutdown:** Call `forensics.close()`, `fedClient.close()`, and `ipIntel.close()` during server stop so unsealed WAL records flush cleanly to `.yqseg`.
- [ ] **FakePlayer / Contraption Attribution:** Map modded `FakePlayer` subclasses to `ActorKind.FAKE_PLAYER` and pass class names so `CausalTaintTracker` links automated griefing back to the placing player.
