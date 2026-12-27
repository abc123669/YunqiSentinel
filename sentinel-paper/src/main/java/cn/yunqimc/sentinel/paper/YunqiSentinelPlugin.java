package cn.yunqimc.sentinel.paper;

import org.bukkit.command.PluginCommand;
import org.bukkit.plugin.PluginManager;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Flagship single-JAR Paper 1.21.x + Folia plugin entry point for YunqiSentinel.
 *
 * <p>Drop directly into {@code plugins/}: zero external database dependencies, starts offline-first
 * at {@code TIER_0_LOCAL_ONLY} with experimental emergency brake OFF by default, and joins any
 * Federation Hub in one command ({@code /ys join <hubUrl> <enrollmentToken>}).
 */
public final class YunqiSentinelPlugin extends JavaPlugin {
    private SentinelPluginRuntime runtime;

    @Override
    public void onEnable() {
        this.runtime = new SentinelPluginRuntime(this);
        this.runtime.start();

        PluginManager pm = getServer().getPluginManager();
        pm.registerEvents(new SecurityEventListener(runtime), this);
        pm.registerEvents(runtime.guiManager(), this);

        PluginCommand ysCmd = getCommand("ys");
        if (ysCmd != null) {
            YsCommand executor = new YsCommand(runtime);
            ysCmd.setExecutor(executor);
            ysCmd.setTabCompleter(executor);
        }

        PluginCommand reportCmd = getCommand("report");
        if (reportCmd != null) {
            ReportCommand executor = new ReportCommand(runtime);
            reportCmd.setExecutor(executor);
            reportCmd.setTabCompleter(executor);
        }
    }

    @Override
    public void onDisable() {
        if (runtime != null) {
            runtime.shutdown();
            runtime = null;
        }
    }

    public SentinelPluginRuntime runtime() {
        return runtime;
    }
}
