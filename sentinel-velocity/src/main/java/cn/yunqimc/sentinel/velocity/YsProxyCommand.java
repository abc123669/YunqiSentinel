package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.ipdb.IpAddressUtil;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import net.kyori.adventure.text.Component;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Administrative Velocity proxy command registered as {@code /ysproxy} (alias {@code /ysv}).
 *
 * <p>Requires {@value #ADMIN_PERMISSION} and uses Adventure MiniMessage with {@code Placeholder.unparsed(...)}
 * for all dynamic output.
 */
public final class YsProxyCommand implements SimpleCommand {

    public static final String ADMIN_PERMISSION = "yunqisentinel.admin";
    public static final String ALERT_PERMISSION = "yunqisentinel.alerts";

    private static final List<String> ROOT_SUBCOMMANDS = List.of(
            "status", "intel", "doctor", "ip", "join", "reload", "help"
    );

    private final YunqiSentinelVelocityPlugin plugin;

    public YsProxyCommand(YunqiSentinelVelocityPlugin plugin) {
        this.plugin = Objects.requireNonNull(plugin, "plugin");
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return invocation.source().hasPermission(ADMIN_PERMISSION);
    }

    @Override
    public void execute(Invocation invocation) {
        CommandSource source = invocation.source();
        VelocityConfig config = plugin.config();

        if (!hasPermission(invocation)) {
            source.sendMessage(VelocityMessages.noPermission(config));
            return;
        }

        String[] args = invocation.arguments();
        if (args.length == 0) {
            source.sendMessage(VelocityMessages.usage(config));
            return;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "help" -> source.sendMessage(VelocityMessages.usage(config));
            case "status" -> handleStatus(source);
            case "intel" -> handleIntel(source, args);
            case "doctor" -> handleDoctor(source);
            case "ip" -> handleIp(source, args);
            case "join" -> handleJoin(source, args);
            case "reload" -> handleReload(source);
            default -> source.sendMessage(VelocityMessages.usage(config));
        }
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        if (!hasPermission(invocation)) {
            return List.of();
        }
        return suggestForArgs(invocation.arguments());
    }

    static List<String> suggestForArgs(String[] args) {
        if (args == null || args.length == 0) {
            return ROOT_SUBCOMMANDS;
        }
        if (args.length == 1) {
            String prefix = args[0].toLowerCase(Locale.ROOT);
            return ROOT_SUBCOMMANDS.stream()
                    .filter(cmd -> cmd.startsWith(prefix))
                    .toList();
        }
        if (args.length == 2 && "ip".equalsIgnoreCase(args[0])) {
            String prefix = args[1].toLowerCase(Locale.ROOT);
            return List.of("refresh", "1.1.1.1").stream()
                    .filter(s -> s.startsWith(prefix))
                    .toList();
        }
        if (args.length == 2 && "intel".equalsIgnoreCase(args[0])) {
            String prefix = args[1].toLowerCase(Locale.ROOT);
            return List.of("status", "refresh", "on", "off", "reset-pin").stream()
                    .filter(s -> s.startsWith(prefix))
                    .toList();
        }
        return List.of();
    }

    private void handleIntel(CommandSource source, String[] args) {
        VelocityConfig cfg = plugin.config();
        String sub = args.length >= 2 ? args[1].toLowerCase(Locale.ROOT) : "status";
        switch (sub) {
            case "status" -> {
                var intel = plugin.officialIntelClient();
                source.sendMessage(VelocityMessages.intelStatus(cfg, intel != null ? intel.status() : null));
            }
            case "refresh" -> {
                plugin.refreshOfficialIntelAsync().thenAccept(res ->
                        source.sendMessage(VelocityMessages.intelSyncResult(plugin.config(), res))
                );
            }
            case "on", "enable" -> {
                try {
                    VelocityConfig updated = plugin.setOfficialIntelEnabled(true);
                    source.sendMessage(VelocityMessages.intelToggled(updated, true));
                } catch (Exception e) {
                    source.sendMessage(VelocityMessages.reloadFailed(e.getMessage(), cfg));
                }
            }
            case "off", "disable" -> {
                try {
                    VelocityConfig updated = plugin.setOfficialIntelEnabled(false);
                    source.sendMessage(VelocityMessages.intelToggled(updated, false));
                } catch (Exception e) {
                    source.sendMessage(VelocityMessages.reloadFailed(e.getMessage(), cfg));
                }
            }
            case "reset-pin" -> {
                try {
                    plugin.resetOfficialIntelPin();
                    source.sendMessage(VelocityMessages.intelPinReset(cfg));
                } catch (Exception e) {
                    source.sendMessage(VelocityMessages.reloadFailed(e.getMessage(), cfg));
                }
            }
            default -> source.sendMessage(VelocityMessages.usage(cfg));
        }
    }

    private void handleStatus(CommandSource source) {
        source.sendMessage(plugin.buildStatusComponent());
    }

    private void handleDoctor(CommandSource source) {
        VelocityConfig config = plugin.config();
        source.sendMessage(VelocityMessages.doctorStarted(config));
        plugin.runDoctorAsync().thenAccept(source::sendMessage);
    }

    private void handleIp(CommandSource source, String[] args) {
        VelocityConfig config = plugin.config();
        if (args.length < 2 || args[1].isBlank()) {
            source.sendMessage(VelocityMessages.usage(config));
            return;
        }
        String target = args[1].trim();
        if ("refresh".equalsIgnoreCase(target)) {
            source.sendMessage(VelocityMessages.ipRefreshStarted(config));
            plugin.refreshIpFeedsAsync().thenAccept(report ->
                    source.sendMessage(VelocityMessages.ipRefreshCompleted(report, plugin.config()))
            );
            return;
        }

        Optional<InetAddress> parsedOpt = IpAddressUtil.tryParse(target);
        if (parsedOpt.isEmpty()) {
            source.sendMessage(VelocityMessages.invalidIp(target, config));
            return;
        }

        IpIntelService ipdb = plugin.ipIntelService();
        if (ipdb == null) {
            source.sendMessage(VelocityMessages.reloadFailed("IPDB service is not initialized", config));
            return;
        }
        long startNanos = System.nanoTime();
        IpRiskVerdict verdict = ipdb.lookup(parsedOpt.get());
        long elapsedMicros = Math.max(0L, (System.nanoTime() - startNanos) / 1_000L);
        EdgePolicyEvaluator.IpPolicyDecision decision = EdgePolicyEvaluator.evaluatePreLoginIp(verdict, config);
        source.sendMessage(VelocityMessages.ipLookupResult(target, verdict, decision, elapsedMicros, config));
    }

    private void handleJoin(CommandSource source, String[] args) {
        VelocityConfig config = plugin.config();
        if (args.length < 3 || args[1].isBlank() || args[2].isBlank()) {
            source.sendMessage(VelocityMessages.joinUsage(config));
            return;
        }
        String hubUrl = args[1].trim();
        String enrollmentToken = args[2].trim();
        String lowerUrl = hubUrl.toLowerCase(Locale.ROOT);
        if (!lowerUrl.startsWith("http://") && !lowerUrl.startsWith("https://")) {
            source.sendMessage(VelocityMessages.invalidHubUrl(hubUrl, config));
            return;
        }
        source.sendMessage(VelocityMessages.joinStarted(hubUrl, config));
        plugin.joinHubAsync(hubUrl, enrollmentToken).thenAccept(res -> {
            Component msg = VelocityMessages.joinResult(hubUrl, res, plugin.config());
            source.sendMessage(msg);
        });
    }

    private void handleReload(CommandSource source) {
        try {
            VelocityConfig reloaded = plugin.reloadAll();
            source.sendMessage(VelocityMessages.reloadSuccess(reloaded));
        } catch (Exception e) {
            source.sendMessage(VelocityMessages.reloadFailed(e.getMessage(), plugin.config()));
        }
    }
}
