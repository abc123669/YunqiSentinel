package cn.yunqimc.sentinel.api.platform;

import java.nio.file.Path;

/**
 * Platform-agnostic SPI allowing YunqiSentinel core engines to run across
 * Paper, Folia, Velocity, Fabric, and NeoForge without platform dependencies in core modules.
 */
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
