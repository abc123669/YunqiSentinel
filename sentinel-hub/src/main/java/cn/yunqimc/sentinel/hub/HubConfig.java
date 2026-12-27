package cn.yunqimc.sentinel.hub;

import cn.yunqimc.sentinel.crypto.CryptoUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

/**
 * Self-contained configuration for the YunqiSentinel Federation Hub.
 *
 * <p>Loads or generates {@code <dataDir>/hub.properties}, supports both zero-ops SQLite WAL and
 * external PostgreSQL JDBC URLs, and auto-generates a restricted-permission key passphrase when omitted.
 */
public record HubConfig(
        Path dataDir,
        String host,
        int port,
        String hubName,
        String publicUrl,
        String dbUrl,
        String dbUser,
        String dbPassword,
        String keyPassphrase,
        boolean autoRefreshIpFeeds,
        int ipFeedRefreshMinutes,
        String corsAllowOrigin,
        String githubMirrorPrefix,
        boolean enableLargeAsnFeed,
        int reviewQuorum
) {
    public static final String DEFAULT_HOST = "0.0.0.0";
    public static final int DEFAULT_PORT = 18080;
    public static final String DEFAULT_HUB_NAME = "YunqiSentinel Federation Hub";
    public static final String DEFAULT_CORS_ALLOW_ORIGIN = "*";
    public static final int DEFAULT_IP_REFRESH_MINUTES = 360;
    public static final int DEFAULT_REVIEW_QUORUM = 1;
    public static final String HUB_VERSION = "1.0.0";

    private static final String CONFIG_FILENAME = "hub.properties";
    private static final String PASSPHRASE_FILENAME = ".hub-key-passphrase";
    private static final String KEY_FILENAME = "hub-identity.key.json";
    private static final String BOOTSTRAP_FILENAME = "bootstrap-credentials.txt";

    public record CliOptions(HubConfig config, boolean initOnly, boolean showHelp) {}

    public HubConfig {
        Objects.requireNonNull(dataDir, "dataDir");
        host = (host == null || host.isBlank()) ? DEFAULT_HOST : host.trim();
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid port: " + port);
        }
        hubName = (hubName == null || hubName.isBlank()) ? DEFAULT_HUB_NAME : hubName.trim();
        publicUrl = normalizePublicUrl(publicUrl, port);
        if (dbUrl == null || dbUrl.isBlank()) {
            dbUrl = defaultSqliteUrl(dataDir);
        } else {
            dbUrl = dbUrl.trim();
        }
        dbUser = dbUser == null ? "" : dbUser.trim();
        dbPassword = dbPassword == null ? "" : dbPassword;
        if (keyPassphrase == null || keyPassphrase.isBlank()) {
            throw new IllegalArgumentException("keyPassphrase must not be blank");
        }
        ipFeedRefreshMinutes = Math.max(5, ipFeedRefreshMinutes);
        corsAllowOrigin = (corsAllowOrigin == null || corsAllowOrigin.isBlank())
                ? DEFAULT_CORS_ALLOW_ORIGIN
                : corsAllowOrigin.trim();
        githubMirrorPrefix = githubMirrorPrefix == null ? "" : githubMirrorPrefix.trim();
        reviewQuorum = Math.max(1, reviewQuorum);
    }

    public Path keyFile() {
        return dataDir.resolve(KEY_FILENAME);
    }

    public Path ipdbCacheDir() {
        return dataDir.resolve("ipdb-cache");
    }

    public Path bootstrapCredentialsFile() {
        return dataDir.resolve(BOOTSTRAP_FILENAME);
    }

    public Path propertiesFile() {
        return dataDir.resolve(CONFIG_FILENAME);
    }

    public boolean isPostgres() {
        return dbUrl.toLowerCase(java.util.Locale.ROOT).startsWith("jdbc:postgresql:");
    }

    public boolean isSqlite() {
        return dbUrl.toLowerCase(java.util.Locale.ROOT).startsWith("jdbc:sqlite:");
    }

    public HubConfig withEffectivePort(int boundPort) {
        String updatedUrl = publicUrl;
        if (port == 0 && boundPort > 0 && (updatedUrl.endsWith(":0") || updatedUrl.equals("http://localhost:0"))) {
            updatedUrl = "http://localhost:" + boundPort;
        }
        return new HubConfig(
                dataDir,
                host,
                boundPort,
                hubName,
                updatedUrl,
                dbUrl,
                dbUser,
                dbPassword,
                keyPassphrase,
                autoRefreshIpFeeds,
                ipFeedRefreshMinutes,
                corsAllowOrigin,
                githubMirrorPrefix,
                enableLargeAsnFeed,
                reviewQuorum
        );
    }

    /**
     * Convenience configuration builder for fast, isolated JUnit integration tests (port 0, offline seed IPDB).
     */
    public static HubConfig forTest(Path tempDir) throws IOException {
        Files.createDirectories(tempDir);
        String pass = resolveOrGeneratePassphrase(tempDir, "");
        return new HubConfig(
                tempDir,
                "127.0.0.1",
                0,
                "YunqiSentinel Test Hub",
                "http://127.0.0.1:0",
                defaultSqliteUrl(tempDir),
                "",
                "",
                pass,
                false,
                DEFAULT_IP_REFRESH_MINUTES,
                "*",
                "",
                false,
                DEFAULT_REVIEW_QUORUM
        );
    }

    /**
     * Parses CLI arguments, loads or creates {@code <dataDir>/hub.properties}, and applies CLI overrides.
     */
    public static CliOptions fromCliArgs(String[] args) throws IOException {
        Path dataDir = Path.of("hub-data");
        String cliHost = null;
        Integer cliPort = null;
        String cliHubName = null;
        String cliPublicUrl = null;
        Boolean cliAutoRefreshIpFeeds = null;
        boolean initOnly = false;
        boolean showHelp = false;

        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "--init" -> initOnly = true;
                    case "--no-ip-refresh" -> cliAutoRefreshIpFeeds = Boolean.FALSE;
                    case "--help", "-h" -> showHelp = true;
                    case "--port" -> {
                        String val = requireArgValue(args, ++i, "--port");
                        cliPort = Integer.parseInt(val);
                    }
                    case "--host" -> cliHost = requireArgValue(args, ++i, "--host");
                    case "--data-dir" -> dataDir = Path.of(requireArgValue(args, ++i, "--data-dir"));
                    case "--hub-name" -> cliHubName = requireArgValue(args, ++i, "--hub-name");
                    case "--public-url" -> cliPublicUrl = requireArgValue(args, ++i, "--public-url");
                    default -> {
                        if (arg.startsWith("--port=")) {
                            cliPort = Integer.parseInt(arg.substring("--port=".length()));
                        } else if (arg.startsWith("--host=")) {
                            cliHost = arg.substring("--host=".length());
                        } else if (arg.startsWith("--data-dir=")) {
                            dataDir = Path.of(arg.substring("--data-dir=".length()));
                        } else if (arg.startsWith("--hub-name=")) {
                            cliHubName = arg.substring("--hub-name=".length());
                        } else if (arg.startsWith("--public-url=")) {
                            cliPublicUrl = arg.substring("--public-url=".length());
                        } else {
                            throw new IllegalArgumentException("Unknown CLI flag: " + arg);
                        }
                    }
                }
            }
        }

        if (showHelp) {
            return new CliOptions(null, false, true);
        }

        HubConfig base = loadOrCreate(dataDir);
        String host = cliHost != null ? cliHost : base.host();
        int port = cliPort != null ? cliPort : base.port();
        String hubName = cliHubName != null ? cliHubName : base.hubName();
        String publicUrl = cliPublicUrl != null
                ? cliPublicUrl
                : (cliPort != null ? "http://localhost:" + port : base.publicUrl());
        boolean autoRefresh = cliAutoRefreshIpFeeds != null ? cliAutoRefreshIpFeeds : base.autoRefreshIpFeeds();

        HubConfig effective = new HubConfig(
                base.dataDir(),
                host,
                port,
                hubName,
                publicUrl,
                base.dbUrl(),
                base.dbUser(),
                base.dbPassword(),
                base.keyPassphrase(),
                autoRefresh,
                base.ipFeedRefreshMinutes(),
                base.corsAllowOrigin(),
                base.githubMirrorPrefix(),
                base.enableLargeAsnFeed(),
                base.reviewQuorum()
        );
        return new CliOptions(effective, initOnly, false);
    }

    /**
     * Loads {@code <dataDir>/hub.properties} or generates a clean default configuration file on first run.
     */
    public static HubConfig loadOrCreate(Path dataDir) throws IOException {
        Path absDir = Objects.requireNonNull(dataDir, "dataDir").toAbsolutePath().normalize();
        Files.createDirectories(absDir);
        Path propsFile = absDir.resolve(CONFIG_FILENAME);

        Properties props = new Properties();
        if (Files.isRegularFile(propsFile)) {
            try (InputStream in = Files.newInputStream(propsFile)) {
                props.load(in);
            }
        } else {
            props.setProperty("host", DEFAULT_HOST);
            props.setProperty("port", Integer.toString(DEFAULT_PORT));
            props.setProperty("hubName", DEFAULT_HUB_NAME);
            props.setProperty("publicUrl", "http://localhost:" + DEFAULT_PORT);
            props.setProperty("dbUrl", defaultSqliteUrl(absDir));
            props.setProperty("dbUser", "");
            props.setProperty("dbPassword", "");
            props.setProperty("keyPassphrase", "");
            props.setProperty("autoRefreshIpFeeds", "true");
            props.setProperty("ipFeedRefreshMinutes", Integer.toString(DEFAULT_IP_REFRESH_MINUTES));
            props.setProperty("corsAllowOrigin", DEFAULT_CORS_ALLOW_ORIGIN);
            props.setProperty("githubMirrorPrefix", "");
            props.setProperty("enableLargeAsnFeed", "false");
            props.setProperty("reviewQuorum", Integer.toString(DEFAULT_REVIEW_QUORUM));
            try (OutputStream out = Files.newOutputStream(propsFile)) {
                props.store(out, "YunqiSentinel Federation Hub Configuration (supports SQLite WAL & PostgreSQL)");
            }
        }

        String host = propOrEnv(props, "host", "YS_HUB_HOST", DEFAULT_HOST);
        int port = parseIntOrDefault(propOrEnv(props, "port", "YS_HUB_PORT", Integer.toString(DEFAULT_PORT)), DEFAULT_PORT);
        String hubName = propOrEnv(props, "hubName", "YS_HUB_NAME", DEFAULT_HUB_NAME);
        String publicUrl = propOrEnv(props, "publicUrl", "YS_PUBLIC_URL", "http://localhost:" + port);
        String dbUrl = propOrEnv(props, "dbUrl", "YS_DB_URL", defaultSqliteUrl(absDir));
        String dbUser = propOrEnv(props, "dbUser", "YS_DB_USER", "");
        String dbPassword = propOrEnv(props, "dbPassword", "YS_DB_PASSWORD", "");
        String configuredPass = propOrEnv(props, "keyPassphrase", "YS_KEY_PASSPHRASE", "");
        String keyPassphrase = resolveOrGeneratePassphrase(absDir, configuredPass);
        boolean autoRefresh = Boolean.parseBoolean(propOrEnv(props, "autoRefreshIpFeeds", "YS_AUTO_REFRESH_IP_FEEDS", "true"));
        int refreshMin = parseIntOrDefault(
                propOrEnv(props, "ipFeedRefreshMinutes", "YS_IP_REFRESH_MINUTES", Integer.toString(DEFAULT_IP_REFRESH_MINUTES)),
                DEFAULT_IP_REFRESH_MINUTES
        );
        String cors = propOrEnv(props, "corsAllowOrigin", "YS_CORS_ALLOW_ORIGIN", DEFAULT_CORS_ALLOW_ORIGIN);
        String ghMirror = propOrEnv(props, "githubMirrorPrefix", "YS_GITHUB_MIRROR_PREFIX", "");
        boolean largeAsn = Boolean.parseBoolean(propOrEnv(props, "enableLargeAsnFeed", "YS_ENABLE_LARGE_ASN_FEED", "false"));
        int quorum = parseIntOrDefault(
                propOrEnv(props, "reviewQuorum", "YS_REVIEW_QUORUM", Integer.toString(DEFAULT_REVIEW_QUORUM)),
                DEFAULT_REVIEW_QUORUM
        );

        return new HubConfig(
                absDir,
                host,
                port,
                hubName,
                publicUrl,
                dbUrl,
                dbUser,
                dbPassword,
                keyPassphrase,
                autoRefresh,
                refreshMin,
                cors,
                ghMirror,
                largeAsn,
                quorum
        );
    }

    public static String defaultSqliteUrl(Path dataDir) {
        return "jdbc:sqlite:" + dataDir.toAbsolutePath().normalize().resolve("hub.db").toString().replace('\\', '/');
    }

    static void setOwnerOnlyPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            ));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystems (Windows) ignore POSIX mode bits.
        }
    }

    private static String resolveOrGeneratePassphrase(Path dataDir, String explicit) throws IOException {
        if (explicit != null && !explicit.isBlank()) {
            return explicit.trim();
        }
        Path passFile = dataDir.resolve(PASSPHRASE_FILENAME);
        if (Files.isRegularFile(passFile)) {
            String stored = Files.readString(passFile, StandardCharsets.UTF_8).trim();
            if (!stored.isBlank()) {
                return stored;
            }
        }
        String generated = CryptoUtils.randomNonceBase64Url(32);
        Files.writeString(passFile, generated + "\n", StandardCharsets.UTF_8);
        setOwnerOnlyPermissions(passFile);
        return generated;
    }

    private static String propOrEnv(Properties props, String propKey, String envKey, String fallback) {
        String p = props.getProperty(propKey);
        if (p != null && !p.isBlank()) {
            return p.trim();
        }
        String e = System.getenv(envKey);
        if (e != null && !e.isBlank()) {
            return e.trim();
        }
        return fallback;
    }

    private static int parseIntOrDefault(String raw, int fallback) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private static String normalizePublicUrl(String url, int port) {
        String base = (url == null || url.isBlank()) ? ("http://localhost:" + port) : url.trim();
        while (base.endsWith("/") && base.length() > 1) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    private static String requireArgValue(String[] args, int index, String flag) {
        if (index >= args.length || args[index] == null || args[index].isBlank()) {
            throw new IllegalArgumentException("Missing value for CLI flag " + flag);
        }
        return args[index];
    }
}
