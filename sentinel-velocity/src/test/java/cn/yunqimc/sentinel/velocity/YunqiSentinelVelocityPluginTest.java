package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IdentityNamespace;
import cn.yunqimc.sentinel.api.model.PlayerIdentity;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.ServerNodeInfo;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.client.RegistrationResult;
import com.sun.net.httpserver.HttpServer;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.Continuation;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.config.ProxyConfig;
import com.velocitypowered.api.scheduler.ScheduledTask;
import com.velocitypowered.api.scheduler.Scheduler;
import com.velocitypowered.api.util.ProxyVersion;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.helpers.NOPLogger;

import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class YunqiSentinelVelocityPluginTest {

    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();

    @Test
    void resolvePlayerIdentityDetectsFloodgateBedrockXuidOnlineAndOffline() {
        UUID bedrockUuid = new UUID(0L, 0x000901f123456789L);
        PlayerIdentity bedrockOfflineFlag = YunqiSentinelVelocityPlugin.resolvePlayerIdentity(
                bedrockUuid, ".BedrockSteve", false, "vel_edge1"
        );
        assertEquals(IdentityNamespace.BEDROCK_XUID, bedrockOfflineFlag.namespace());
        assertTrue(bedrockOfflineFlag.isFederatable());
        assertEquals("xuid:" + bedrockUuid.toString().toLowerCase(), bedrockOfflineFlag.canonicalKey());

        PlayerIdentity bedrockOnlineFlag = YunqiSentinelVelocityPlugin.resolvePlayerIdentity(
                bedrockUuid, ".BedrockSteve", true, "vel_edge1"
        );
        assertEquals(IdentityNamespace.BEDROCK_XUID, bedrockOnlineFlag.namespace());

        UUID mojangUuid = UUID.randomUUID();
        PlayerIdentity mojangId = YunqiSentinelVelocityPlugin.resolvePlayerIdentity(
                mojangUuid, "JavaPlayer", true, "vel_edge1"
        );
        assertEquals(IdentityNamespace.MOJANG_ONLINE, mojangId.namespace());
        assertTrue(mojangId.isFederatable());

        UUID crackedUuid = UUID.nameUUIDFromBytes("OfflinePlayer:CrackedBob".getBytes(StandardCharsets.UTF_8));
        PlayerIdentity offlineId = YunqiSentinelVelocityPlugin.resolvePlayerIdentity(
                crackedUuid, "CrackedBob", false, "vel_edge1"
        );
        assertEquals(IdentityNamespace.OFFLINE_LOCAL, offlineId.namespace());
        assertFalse(offlineId.isFederatable());
    }

    @Test
    void onLoginReturnsAsyncEventTaskHandlesBedrockXuidAndIncludesHashAppealUrl(@TempDir Path tempDir) throws Exception {
        AtomicInteger hubRequests = new AtomicInteger();
        AtomicReference<String> lastPathAndQuery = new AtomicReference<>();

        HttpServer hub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hub.createContext("/api/v1/players/", exchange -> {
            int request = hubRequests.incrementAndGet();
            if (request == 3) {
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
                return;
            }
            String rawUri = exchange.getRequestURI().toString();
            lastPathAndQuery.set(rawUri);

            String path = exchange.getRequestURI().getPath();
            String uuidStr = path.substring("/api/v1/players/".length(), path.length() - "/risk".length());
            String query = exchange.getRequestURI().getRawQuery();
            IdentityNamespace ns = (query != null && query.contains("BEDROCK_XUID"))
                    ? IdentityNamespace.BEDROCK_XUID
                    : IdentityNamespace.MOJANG_ONLINE;

            PlayerIdentity id = new PlayerIdentity(ns, uuidStr, "QueriedPlayer", "");
            RiskProfile profile = new RiskProfile(
                    id,
                    15.0,
                    88.5,
                    88.5,
                    0.0,
                    0.0,
                    0.0,
                    WantedLevel.L4_WANTED,
                    3,
                    2,
                    java.time.Instant.now().getEpochSecond() - (request == 4 ? 3600L : 0L),
                    List.of("Corroborated griefing across clusters")
            );
            byte[] body = SentinelGson.compact().toJson(profile).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        hub.start();

        String hubUrl = "http://127.0.0.1:" + hub.getAddress().getPort();
        VelocityConfig cfg = new VelocityConfig(
                "edge-test",
                "cluster-a",
                "en_US",
                true,
                hubUrl,
                ConsentTier.TIER_1_READ_ONLY,
                "",
                "",
                false,
                true,
                4,
                false,
                ""
        );
        cfg.save(tempDir);

        YunqiSentinelVelocityPlugin plugin = new YunqiSentinelVelocityPlugin(
                stubProxyServer(), NOPLogger.NOP_LOGGER, tempDir
        );
        try {
            plugin.onProxyInitialize(new ProxyInitializeEvent());

            // 1. Offline cracked Java player -> returns null immediately and makes ZERO Hub requests
            UUID crackedUuid = UUID.nameUUIDFromBytes("OfflinePlayer:CrackedUser".getBytes(StandardCharsets.UTF_8));
            LoginEvent offlineEvent = new LoginEvent(stubPlayer(crackedUuid, "CrackedUser", false));
            EventTask offlineTask = plugin.onLogin(offlineEvent);
            assertNull(offlineTask, "Offline-mode Java player must not schedule federated Hub lookup");
            assertEquals(0, hubRequests.get());
            assertTrue(offlineEvent.getResult().isAllowed());

            // 2. Floodgate Bedrock player (MSB == 0L, isOnlineMode() == false) -> returns async EventTask,
            //    does NOT block synchronously, queries Hub with namespace=BEDROCK_XUID, denies with /#/appeals!
            UUID bedrockUuid = new UUID(0L, 0x000901f987654321L);
            LoginEvent bedrockEvent = new LoginEvent(stubPlayer(bedrockUuid, ".BedrockGriefer", false));
            EventTask bedrockTask = plugin.onLogin(bedrockEvent);
            assertNotNull(bedrockTask, "Floodgate Bedrock player must return an async EventTask");
            assertTrue(bedrockTask.requiresAsync(), "onLogin EventTask must require async execution");
            assertEquals(0, hubRequests.get(), "Hub HTTP request must NOT execute synchronously during onLogin()");

            AtomicBoolean resumed = new AtomicBoolean(false);
            bedrockTask.execute(new Continuation() {
                @Override
                public void resume() {
                    resumed.set(true);
                }

                @Override
                public void resumeWithException(Throwable exception) {
                    throw new AssertionError("Unexpected continuation failure", exception);
                }
            });

            assertTrue(resumed.get(), "EventTask must resume continuation");
            assertEquals(1, hubRequests.get());
            assertEquals(
                    "/api/v1/players/" + bedrockUuid.toString().toLowerCase() + "/risk?namespace=BEDROCK_XUID",
                    lastPathAndQuery.get()
            );
            assertFalse(bedrockEvent.getResult().isAllowed(), "L4 Bedrock player must be denied");
            Component reason = bedrockEvent.getResult().getReasonComponent().orElseThrow();
            String plainReason = PLAIN.serialize(reason);
            assertTrue(plainReason.contains(hubUrl + "/#/appeals"),
                    "Kick screen must include hash-routed appeal URL: " + plainReason);

            // 3. Standard online-mode Java player -> async EventTask with namespace=MOJANG_ONLINE
            UUID javaUuid = UUID.randomUUID();
            LoginEvent javaEvent = new LoginEvent(stubPlayer(javaUuid, "OnlineGriefer", true));
            EventTask javaTask = plugin.onLogin(javaEvent);
            assertNotNull(javaTask);
            assertTrue(javaTask.requiresAsync());
            assertEquals(1, hubRequests.get(), "Second lookup must also be deferred until EventTask executes");

            AtomicBoolean javaResumed = new AtomicBoolean(false);
            javaTask.execute(new Continuation() {
                @Override
                public void resume() {
                    javaResumed.set(true);
                }

                @Override
                public void resumeWithException(Throwable exception) {
                    throw new AssertionError("Unexpected continuation failure", exception);
                }
            });
            assertTrue(javaResumed.get());
            assertEquals(2, hubRequests.get());
            assertEquals(
                    "/api/v1/players/" + javaUuid.toString().toLowerCase() + "/risk?namespace=MOJANG_ONLINE",
                    lastPathAndQuery.get()
            );
            assertFalse(javaEvent.getResult().isAllowed());

            // Reconnect: outage, outdated response, then fresh L4 again.
            for (int attempt = 3; attempt <= 5; attempt++) {
                LoginEvent retry = new LoginEvent(stubPlayer(javaUuid, "OnlineGriefer", true));
                plugin.onLogin(retry).execute(new Continuation() {
                    public void resume() {}
                    public void resumeWithException(Throwable error) { throw new AssertionError(error); }
                });
                assertEquals(attempt, hubRequests.get());
                assertEquals(attempt != 5, retry.getResult().isAllowed());
            }
        } finally {
            plugin.onProxyShutdown(new ProxyShutdownEvent());
            hub.stop(0);
        }
    }

    @Test
    void joinHubAsyncPersistsOperatorClusterIdAndAdoptsServerNameOnlyWhenDefault(@TempDir Path tempDir) throws Exception {
        HttpServer hub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hub.createContext("/api/v1/servers/register", exchange -> {
            ServerNodeInfo node = new ServerNodeInfo(
                    "vel_registered",
                    "hub-named-edge",
                    "yunqi-alliance-cluster",
                    "NODE_PUB",
                    "Velocity",
                    "3.4.0",
                    "1.0.0",
                    1.0,
                    1.0,
                    false,
                    false,
                    1_750_000_000L,
                    1_750_000_000L
            );
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("server", node);
            payload.put("hubKeyId", "hub_main");
            payload.put("hubPublicKeyBase64", "HUB_PUB_KEY_B64");
            payload.put("message", "Registered");

            byte[] body = SentinelGson.compact().toJson(payload).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(201, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        hub.start();

        String hubUrl = "http://127.0.0.1:" + hub.getAddress().getPort();

        // Case 1: Default config ("velocity-edge", "default-cluster") -> persists BOTH operatorClusterId and serverName
        Path defaultDir = tempDir.resolve("default-node");
        VelocityConfig defaultInit = new VelocityConfig(
                VelocityConfig.DEFAULT_SERVER_NAME,
                VelocityConfig.DEFAULT_OPERATOR_CLUSTER_ID,
                "zh_CN",
                false,
                "",
                ConsentTier.TIER_0_LOCAL_ONLY,
                "",
                "",
                false,
                true,
                4,
                false,
                ""
        );
        defaultInit.save(defaultDir);

        YunqiSentinelVelocityPlugin defaultPlugin = new YunqiSentinelVelocityPlugin(
                stubProxyServer(), NOPLogger.NOP_LOGGER, defaultDir
        );
        try {
            defaultPlugin.onProxyInitialize(new ProxyInitializeEvent());
            RegistrationResult res = defaultPlugin.joinHubAsync(hubUrl, "ys_enroll_token_1")
                    .get(10, TimeUnit.SECONDS);

            assertTrue(res.success(), "Enrollment should succeed: " + res.message());
            assertEquals("yunqi-alliance-cluster", defaultPlugin.config().operatorClusterId());
            assertEquals("hub-named-edge", defaultPlugin.config().serverName());
            assertEquals(hubUrl + "/#/appeals", defaultPlugin.config().appealUrl());

            VelocityConfig persisted = VelocityConfig.loadOrCreate(defaultDir);
            assertEquals("yunqi-alliance-cluster", persisted.operatorClusterId());
            assertEquals("hub-named-edge", persisted.serverName());
            assertEquals("HUB_PUB_KEY_B64", persisted.hubPublicKeyBase64());
            assertEquals("", persisted.enrollmentToken());
            assertTrue(persisted.federationEnabled());
        } finally {
            defaultPlugin.onProxyShutdown(new ProxyShutdownEvent());
        }

        // Case 2: Custom serverName -> persists operatorClusterId, preserves custom serverName
        Path customDir = tempDir.resolve("custom-node");
        VelocityConfig customInit = new VelocityConfig(
                "custom-hk-proxy",
                VelocityConfig.DEFAULT_OPERATOR_CLUSTER_ID,
                "zh_CN",
                false,
                "",
                ConsentTier.TIER_0_LOCAL_ONLY,
                "",
                "",
                false,
                true,
                4,
                false,
                ""
        );
        customInit.save(customDir);

        YunqiSentinelVelocityPlugin customPlugin = new YunqiSentinelVelocityPlugin(
                stubProxyServer(), NOPLogger.NOP_LOGGER, customDir
        );
        try {
            customPlugin.onProxyInitialize(new ProxyInitializeEvent());
            RegistrationResult res = customPlugin.joinHubAsync(hubUrl, "ys_enroll_token_2")
                    .get(10, TimeUnit.SECONDS);

            assertTrue(res.success(), "Enrollment should succeed: " + res.message());
            assertEquals("yunqi-alliance-cluster", customPlugin.config().operatorClusterId());
            assertEquals("custom-hk-proxy", customPlugin.config().serverName());

            VelocityConfig persisted = VelocityConfig.loadOrCreate(customDir);
            assertEquals("yunqi-alliance-cluster", persisted.operatorClusterId());
            assertEquals("custom-hk-proxy", persisted.serverName());
        } finally {
            customPlugin.onProxyShutdown(new ProxyShutdownEvent());
            hub.stop(0);
        }
    }

    @Test
    void officialIntelScreensWantedPlayerInRamWithZeroLoginEgressAndStrictlyOfflineMakesZeroRequests(@TempDir Path tempDir) throws Exception {
        java.security.KeyPair hubKp = cn.yunqimc.sentinel.crypto.Ed25519KeyManager.generateKeyPair();
        String hubKeyId = cn.yunqimc.sentinel.crypto.Ed25519KeyManager.deriveKeyId(hubKp.getPublic(), "hub");
        UUID grieferUuid = UUID.randomUUID();
        PlayerIdentity griefer = PlayerIdentity.online(grieferUuid.toString(), "OfficialFeedGriefer");
        long now = java.time.Instant.now().getEpochSecond();

        cn.yunqimc.sentinel.api.model.SignedIntelFeed signedFeed = cn.yunqimc.sentinel.crypto.IntelFeedCrypto.signFeed(
                hubKp.getPrivate(),
                hubKp.getPublic(),
                "sentinel.yunqimc.cn",
                hubKeyId,
                "YunqiSentinel Official Hub",
                now,
                now + 86_400L,
                2L,
                "b".repeat(64),
                List.of(new cn.yunqimc.sentinel.api.model.IntelFeedEntry(
                        griefer, 20.0, 86.0, 86.0, 0.0,
                        WantedLevel.L4_WANTED, 3, 2, now,
                        List.of("Verified official feed entry"),
                        "rep_off_1"
                ))
        );

        AtomicInteger feedRequests = new AtomicInteger();
        HttpServer intelHub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        com.sun.net.httpserver.HttpHandler feedHandler = exchange -> {
            feedRequests.incrementAndGet();
            assertNull(exchange.getRequestHeaders().getFirst("X-YS-KeyId"));
            assertNull(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = SentinelGson.compact().toJson(signedFeed).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        };
        intelHub.createContext("/api/v1/intel/feed", feedHandler);
        intelHub.createContext("/sentinel/api/v1/intel/feed", feedHandler);
        intelHub.start();

        String intelUrl = "http://127.0.0.1:" + intelHub.getAddress().getPort();
        Path intelDir = tempDir.resolve("official-intel-node");
        VelocityConfig cfg = new VelocityConfig(
                "fresh-edge", "default-cluster", "zh_CN",
                false, "", ConsentTier.TIER_0_LOCAL_ONLY, "", "",
                true, true, 4, false, "",
                true, intelUrl, "", 300, false, false, false
        );
        cfg.save(intelDir);

        YunqiSentinelVelocityPlugin plugin = new YunqiSentinelVelocityPlugin(
                stubProxyServer(), NOPLogger.NOP_LOGGER, intelDir
        );
        try {
            plugin.onProxyInitialize(new ProxyInitializeEvent());

            // Sync official signed intel once (no invite code, no secrets!)
            var syncRes = plugin.refreshOfficialIntelAsync().get(10, TimeUnit.SECONDS);
            assertEquals(cn.yunqimc.sentinel.client.OfficialIntelClient.SyncStatus.UPDATED, syncRes.status());
            assertEquals(1, feedRequests.get());

            // Online griefer login -> denied synchronously from verified RAM cache with ZERO login HTTP requests!
            LoginEvent grieferLogin = new LoginEvent(stubPlayer(grieferUuid, "OfficialFeedGriefer", true));
            EventTask task = plugin.onLogin(grieferLogin);
            assertNull(task, "Official intel screening must complete synchronously in RAM with zero login HTTP task");
            assertEquals(1, feedRequests.get(), "Player login must make ZERO outbound HTTP calls");
            assertFalse(grieferLogin.getResult().isAllowed(), "L4 player from official signed intel must be denied");

            // Offline player with SAME UUID -> allowed!
            LoginEvent offlineLogin = new LoginEvent(stubPlayer(grieferUuid, "OfficialFeedGriefer", false));
            assertNull(plugin.onLogin(offlineLogin));
            assertTrue(offlineLogin.getResult().isAllowed());
        } finally {
            plugin.onProxyShutdown(new ProxyShutdownEvent());
            intelHub.stop(0);
        }

        // Strictly offline config -> zero network requests and no update checker started
        Path offlineDir = tempDir.resolve("offline-node");
        VelocityConfig.strictlyOffline().save(offlineDir);
        YunqiSentinelVelocityPlugin offlinePlugin = new YunqiSentinelVelocityPlugin(
                stubProxyServer(), NOPLogger.NOP_LOGGER, offlineDir
        );
        try {
            offlinePlugin.onProxyInitialize(new ProxyInitializeEvent());
            assertTrue(offlinePlugin.config().isStrictlyOffline());
            assertFalse(offlinePlugin.config().effectiveOfficialIntelEnabled());
            assertFalse(offlinePlugin.config().isFederationActive());
            assertEquals(cn.yunqimc.sentinel.client.OfficialIntelClient.SyncStatus.DISABLED,
                    offlinePlugin.refreshOfficialIntelAsync().get(5, TimeUnit.SECONDS).status());
        } finally {
            offlinePlugin.onProxyShutdown(new ProxyShutdownEvent());
        }
    }

    private static Player stubPlayer(UUID uuid, String username, boolean onlineMode) {
        return (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getUniqueId" -> uuid;
                    case "getUsername" -> username;
                    case "isOnlineMode" -> onlineMode;
                    case "hasPermission" -> false;
                    case "toString" -> "StubPlayer(" + username + "," + uuid + ")";
                    case "hashCode" -> uuid.hashCode();
                    case "equals" -> proxy == args[0];
                    default -> defaultReturnValue(method.getReturnType());
                }
        );
    }

    private static ProxyServer stubProxyServer() {
        ScheduledTask scheduledTask = (ScheduledTask) Proxy.newProxyInstance(
                ScheduledTask.class.getClassLoader(),
                new Class<?>[]{ScheduledTask.class},
                (p, m, a) -> defaultReturnValue(m.getReturnType())
        );

        Scheduler.TaskBuilder taskBuilder = (Scheduler.TaskBuilder) Proxy.newProxyInstance(
                Scheduler.TaskBuilder.class.getClassLoader(),
                new Class<?>[]{Scheduler.TaskBuilder.class},
                (p, m, a) -> {
                    if ("schedule".equals(m.getName())) {
                        return scheduledTask;
                    }
                    if (Scheduler.TaskBuilder.class.isAssignableFrom(m.getReturnType())) {
                        return p;
                    }
                    return defaultReturnValue(m.getReturnType());
                }
        );

        Scheduler scheduler = (Scheduler) Proxy.newProxyInstance(
                Scheduler.class.getClassLoader(),
                new Class<?>[]{Scheduler.class},
                (p, m, a) -> {
                    if ("buildTask".equals(m.getName())) {
                        return taskBuilder;
                    }
                    if ("tasksByPlugin".equals(m.getName())) {
                        return List.of();
                    }
                    return defaultReturnValue(m.getReturnType());
                }
        );

        CommandMeta commandMeta = (CommandMeta) Proxy.newProxyInstance(
                CommandMeta.class.getClassLoader(),
                new Class<?>[]{CommandMeta.class},
                (p, m, a) -> defaultReturnValue(m.getReturnType())
        );

        CommandMeta.Builder metaBuilder = (CommandMeta.Builder) Proxy.newProxyInstance(
                CommandMeta.Builder.class.getClassLoader(),
                new Class<?>[]{CommandMeta.Builder.class},
                (p, m, a) -> {
                    if ("build".equals(m.getName())) {
                        return commandMeta;
                    }
                    if (CommandMeta.Builder.class.isAssignableFrom(m.getReturnType())) {
                        return p;
                    }
                    return defaultReturnValue(m.getReturnType());
                }
        );

        CommandManager commandManager = (CommandManager) Proxy.newProxyInstance(
                CommandManager.class.getClassLoader(),
                new Class<?>[]{CommandManager.class},
                (p, m, a) -> {
                    if ("metaBuilder".equals(m.getName())) {
                        return metaBuilder;
                    }
                    return defaultReturnValue(m.getReturnType());
                }
        );

        ProxyConfig proxyConfig = (ProxyConfig) Proxy.newProxyInstance(
                ProxyConfig.class.getClassLoader(),
                new Class<?>[]{ProxyConfig.class},
                (p, m, a) -> {
                    if ("isOnlineMode".equals(m.getName())) {
                        return true;
                    }
                    return defaultReturnValue(m.getReturnType());
                }
        );

        ProxyVersion proxyVersion = new ProxyVersion("Velocity", "PaperMC", "3.4.0-TEST");

        return (ProxyServer) Proxy.newProxyInstance(
                ProxyServer.class.getClassLoader(),
                new Class<?>[]{ProxyServer.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getScheduler" -> scheduler;
                    case "getCommandManager" -> commandManager;
                    case "getConfiguration" -> proxyConfig;
                    case "getVersion" -> proxyVersion;
                    case "getAllPlayers" -> List.of();
                    default -> defaultReturnValue(m.getReturnType());
                }
        );
    }

    private static Object defaultReturnValue(Class<?> type) {
        if (type == boolean.class) {
            return false;
        }
        if (type == int.class) {
            return 0;
        }
        if (type == long.class) {
            return 0L;
        }
        if (type == double.class) {
            return 0.0;
        }
        if (type == float.class) {
            return 0.0f;
        }
        if (type == short.class) {
            return (short) 0;
        }
        if (type == byte.class) {
            return (byte) 0;
        }
        if (type == char.class) {
            return '\0';
        }
        return null;
    }
}
