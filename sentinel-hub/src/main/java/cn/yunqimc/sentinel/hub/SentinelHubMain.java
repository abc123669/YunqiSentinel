package cn.yunqimc.sentinel.hub;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.CountDownLatch;

/**
 * Executable entrypoint for {@code java -jar YunqiSentinel-Hub-1.0.0.jar}.
 *
 * <p>CLI flags:
 * <ul>
 *   <li>{@code --init} — Initialize config, encrypted Ed25519 Hub keypair, SQLite/Postgres schema, and bootstrap credentials, then exit.</li>
 *   <li>{@code --port <N>} — Override listening HTTP port (default {@code 18080}).</li>
 *   <li>{@code --host <addr>} — Override bind address (default {@code 0.0.0.0}).</li>
 *   <li>{@code --data-dir <path>} — Hub state directory (default {@code ./hub-data}).</li>
 *   <li>{@code --hub-name <name>} — Display name for this Federation Hub.</li>
 *   <li>{@code --public-url <url>} — External URL embedded into 1-line {@code /ys join} commands.</li>
 *   <li>{@code --no-ip-refresh} — Skip outbound open-feed IPDB downloads (offline seed + local cache only).</li>
 * </ul>
 */
public final class SentinelHubMain {
    private static final Logger LOG = LoggerFactory.getLogger(SentinelHubMain.class);

    private SentinelHubMain() {}

    public static void main(String[] args) {
        try {
            HubConfig.CliOptions opts = HubConfig.fromCliArgs(args);
            if (opts.showHelp()) {
                printUsage();
                return;
            }

            HubConfig config = opts.config();
            if (opts.initOnly()) {
                try (HubGovernanceService service = new HubGovernanceService(config)) {
                    LOG.info("Initialized YunqiSentinel Federation Hub at {} (hubKeyId={})",
                            config.dataDir().toAbsolutePath(),
                            service.hubIdentity().keyId());
                }
                return;
            }

            SentinelHubServer server = new SentinelHubServer(config);
            CountDownLatch shutdownLatch = new CountDownLatch(1);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                LOG.info("Shutting down YunqiSentinel Federation Hub...");
                try {
                    server.stop();
                } finally {
                    shutdownLatch.countDown();
                }
            }, "yunqisentinel-hub-shutdown"));

            server.start();
            System.out.println("YunqiSentinel Federation Hub ready -> " + server.config().publicUrl()
                    + " (WebUI: http://localhost:" + server.port() + "/)");
            shutdownLatch.await();
        } catch (IllegalArgumentException e) {
            System.err.println("Configuration error: " + e.getMessage());
            printUsage();
            System.exit(2);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            LOG.error("Fatal error starting YunqiSentinel Federation Hub: {}", e.getMessage(), e);
            System.exit(1);
        }
    }

    private static void printUsage() {
        System.out.println("""
                YunqiSentinel Federation Hub v%s
                Usage: java -jar YunqiSentinel-Hub-%s.jar [options]

                Options:
                  --init                 Initialize hub.properties, Ed25519 keypair, DB & bootstrap tokens, then exit
                  --data-dir <path>      Data directory (default: ./hub-data)
                  --host <addr>          Bind address (default: 0.0.0.0)
                  --port <N>             HTTP listen port (default: 18080)
                  --hub-name <name>      Human-readable Federation Hub name
                  --public-url <url>     Public Hub base URL for /ys join commands
                  --no-ip-refresh        Disable background open-feed IPDB downloads (seed/cache only)
                  -h, --help             Print this help message
                """.formatted(HubConfig.HUB_VERSION, HubConfig.HUB_VERSION));
    }
}
