package cn.yunqimc.sentinel.paper;

import cn.yunqimc.sentinel.api.platform.PlatformAdapter;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.Location;
import org.bukkit.Server;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.nio.file.Path;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Paper 1.21.x + Folia native scheduler facade and {@link PlatformAdapter} implementation.
 *
 * <p>Uses EXCLUSIVELY Paper's Folia-compatible schedulers:
 * {@code AsyncScheduler}, {@code GlobalRegionScheduler}, {@code EntityScheduler}, and
 * {@code RegionScheduler}. NEVER touches legacy {@code Bukkit.getScheduler()}.
 */
public final class FoliaScheduler implements PlatformAdapter {
    private static final boolean FOLIA_DETECTED = detectFolia();

    private final Plugin plugin;
    private final Server server;
    private final boolean proxyOnlineMode;

    public FoliaScheduler(Plugin plugin, boolean proxyOnlineMode) {
        this.plugin = Objects.requireNonNull(plugin, "plugin");
        this.server = plugin.getServer();
        this.proxyOnlineMode = proxyOnlineMode;
    }

    private static boolean detectFolia() {
        try {
            Class.forName("io.papermc.paper.threadedregions.RegionizedServer");
            return true;
        } catch (ClassNotFoundException ignored) {
            return false;
        }
    }

    public boolean isFolia() {
        return FOLIA_DETECTED;
    }

    @Override
    public String platformName() {
        return FOLIA_DETECTED ? "Folia" : "Paper";
    }

    @Override
    public String platformVersion() {
        return server.getMinecraftVersion() + " (" + server.getVersion() + ")";
    }

    @Override
    public String pluginVersion() {
        return plugin.getPluginMeta().getVersion();
    }

    @Override
    public Path dataDirectory() {
        return plugin.getDataFolder().toPath();
    }

    @Override
    public boolean isOnlineMode() {
        return server.getOnlineMode() || proxyOnlineMode;
    }

    @Override
    public double currentMspt() {
        try {
            double mspt = server.getAverageTickTime();
            if (!Double.isFinite(mspt) || mspt < 0.0) {
                return 0.0;
            }
            return mspt;
        } catch (UnsupportedOperationException ignored) {
            // Folia may not expose a single global tick average in some builds.
            return 0.0;
        }
    }

    @Override
    public void runAsync(Runnable task) {
        Objects.requireNonNull(task, "task");
        server.getAsyncScheduler().runNow(plugin, scheduled -> safeRun(task));
    }

    public void runAsyncDelayed(Runnable task, long delayMs) {
        Objects.requireNonNull(task, "task");
        long clampedDelay = Math.max(1L, delayMs);
        server.getAsyncScheduler().runDelayed(plugin, scheduled -> safeRun(task), clampedDelay, TimeUnit.MILLISECONDS);
    }

    @Override
    public void runAsyncRepeating(Runnable task, long initialDelayMs, long periodMs) {
        Objects.requireNonNull(task, "task");
        long clampedInitial = Math.max(50L, initialDelayMs);
        long clampedPeriod = Math.max(50L, periodMs);
        server.getAsyncScheduler().runAtFixedRate(
                plugin,
                scheduled -> safeRun(task),
                clampedInitial,
                clampedPeriod,
                TimeUnit.MILLISECONDS
        );
    }

    public void runGlobal(Runnable task) {
        Objects.requireNonNull(task, "task");
        server.getGlobalRegionScheduler().run(plugin, scheduled -> safeRun(task));
    }

    public void runEntity(Entity entity, Runnable task) {
        Objects.requireNonNull(entity, "entity");
        Objects.requireNonNull(task, "task");
        entity.getScheduler().run(plugin, scheduled -> safeRun(task), null);
    }

    public void runAtLocation(Location location, Runnable task) {
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(task, "task");
        server.getRegionScheduler().run(plugin, location, scheduled -> safeRun(task));
    }

    public void broadcastStaffComponent(Component component) {
        Objects.requireNonNull(component, "component");
        runGlobal(() -> server.getConsoleSender().sendMessage(component));
        for (Player player : server.getOnlinePlayers()) {
            if (player.hasPermission("yunqisentinel.staff") || player.isOp()) {
                runEntity(player, () -> {
                    if (player.isOnline()) {
                        player.sendMessage(component);
                    }
                });
            }
        }
    }

    @Override
    public void broadcastStaff(String miniMessage) {
        if (miniMessage == null || miniMessage.isBlank()) {
            return;
        }
        Component component = MiniMessage.miniMessage().deserialize(miniMessage);
        broadcastStaffComponent(component);
    }

    @Override
    public void logInfo(String message) {
        plugin.getLogger().info(message);
    }

    @Override
    public void logWarn(String message) {
        plugin.getLogger().warning(message);
    }

    public void cancelAll() {
        server.getAsyncScheduler().cancelTasks(plugin);
        server.getGlobalRegionScheduler().cancelTasks(plugin);
    }

    private void safeRun(Runnable task) {
        try {
            task.run();
        } catch (Throwable t) {
            plugin.getLogger().warning("Scheduled task threw exception: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }
}
