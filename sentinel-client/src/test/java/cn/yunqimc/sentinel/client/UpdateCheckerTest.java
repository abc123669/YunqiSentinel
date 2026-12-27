package cn.yunqimc.sentinel.client;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class UpdateCheckerTest {

    @Test
    void semanticVersionComparisonHandlesStablePreReleaseAndBuildMetadata() {
        // Basic patch/minor/major upgrades
        assertTrue(UpdateChecker.isNewer("1.0.0", "1.0.1"));
        assertTrue(UpdateChecker.isNewer("1.0.0", "1.2.0"));
        assertTrue(UpdateChecker.isNewer("1.2.0", "1.10.0"));
        assertTrue(UpdateChecker.isNewer("1.9.9", "2.0.0"));
        assertTrue(UpdateChecker.isNewer("1.0.0", "v1.0.1"));

        // Equal or older versions
        assertFalse(UpdateChecker.isNewer("1.0.0", "1.0.0"));
        assertFalse(UpdateChecker.isNewer("1.0.1", "1.0.0"));
        assertFalse(UpdateChecker.isNewer("1.2.0", "1.0.9"));
        assertFalse(UpdateChecker.isNewer("1.0.0", "v1.0.0+build.42"));

        // Pre-release / SNAPSHOT precedence per SemVer 2.0.0
        assertTrue(UpdateChecker.isNewer("1.0.0-SNAPSHOT", "1.0.0"));
        assertTrue(UpdateChecker.isNewer("1.0.0-SNAPSHOT", "1.0.1"));
        assertFalse(UpdateChecker.isNewer("1.0.0", "1.0.0-SNAPSHOT"));
        assertFalse(UpdateChecker.isNewer("1.0.0-SNAPSHOT", "1.0.0-SNAPSHOT"));
        assertTrue(UpdateChecker.isNewer("1.0.0-alpha.1", "1.0.0-alpha.2"));
        assertTrue(UpdateChecker.isNewer("1.0.0-alpha.2", "1.0.0-alpha.10"));
        assertTrue(UpdateChecker.isNewer("1.0.0-alpha", "1.0.0-beta"));
        assertTrue(UpdateChecker.isNewer("1.0.0-beta.1", "1.0.0-rc.1"));
        assertTrue(UpdateChecker.isNewer("1.0.0-rc.1", "1.0.0"));

        // Invalid inputs fail safely without throwing
        assertFalse(UpdateChecker.isNewer(null, "1.0.1"));
        assertFalse(UpdateChecker.isNewer("1.0.0", null));
        assertFalse(UpdateChecker.isNewer("not-a-version", "1.0.1"));
        assertFalse(UpdateChecker.isNewer("1.0.0", "bad"));
    }

    @Test
    void asyncCheckDetectsNewerReleaseAndSendsCorrectUserAgent() throws Exception {
        AtomicReference<String> capturedUserAgent = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/releases/latest", exchange -> {
            capturedUserAgent.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            byte[] body = """
                    {
                      "tag_name": "v1.2.0",
                      "html_url": "https://github.com/YunqiMC/YunqiSentinel/releases/tag/v1.2.0",
                      "body": "Security & performance release"
                    }
                    """.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/releases/latest");
            try (UpdateChecker checker = new UpdateChecker("1.0.0", uri, Duration.ofSeconds(3))) {
                UpdateChecker.UpdateCheckResult res = checker.checkAsync().get(5, TimeUnit.SECONDS);
                assertEquals(UpdateChecker.UpdateCheckResult.Status.UPDATE_AVAILABLE, res.status());
                assertTrue(res.updateAvailable());
                assertEquals("1.0.0", res.currentVersion());
                assertEquals("1.2.0", res.latestVersion());
                assertEquals("https://github.com/YunqiMC/YunqiSentinel/releases/tag/v1.2.0", res.releaseUrl());
                assertEquals("YunqiSentinel/1.0.0", capturedUserAgent.get());
            }

            try (UpdateChecker upToDateChecker = new UpdateChecker("1.2.0", uri, Duration.ofSeconds(3))) {
                UpdateChecker.UpdateCheckResult res = upToDateChecker.checkAsync().get(5, TimeUnit.SECONDS);
                assertEquals(UpdateChecker.UpdateCheckResult.Status.UP_TO_DATE, res.status());
                assertFalse(res.updateAvailable());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void asyncCheckFailsGracefullyWithoutBlockingWhenEndpointIsDown() throws Exception {
        // Reserve and immediately release an ephemeral port so connection is refused immediately
        HttpServer temp = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int closedPort = temp.getAddress().getPort();
        temp.stop(0);

        URI deadUri = URI.create("http://127.0.0.1:" + closedPort + "/releases/latest");
        try (UpdateChecker checker = new UpdateChecker("1.0.0", deadUri, Duration.ofSeconds(2))) {
            UpdateChecker.UpdateCheckResult res = checker.checkAsync().get(5, TimeUnit.SECONDS);
            assertEquals(UpdateChecker.UpdateCheckResult.Status.CHECK_FAILED, res.status());
            assertFalse(res.updateAvailable());
            assertFalse(res.errorMessage().isBlank());
        }
    }

    @Test
    void asyncCheckTimesOutCleanlyAgainstHangingEndpoint() throws Exception {
        HttpServer slowServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        slowServer.createContext("/slow", exchange -> {
            try {
                Thread.sleep(2_000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        slowServer.start();
        try {
            URI slowUri = URI.create("http://127.0.0.1:" + slowServer.getAddress().getPort() + "/slow");
            try (UpdateChecker checker = new UpdateChecker("1.0.0", slowUri, Duration.ofMillis(250))) {
                UpdateChecker.UpdateCheckResult res = checker.checkAsync().get(3, TimeUnit.SECONDS);
                assertEquals(UpdateChecker.UpdateCheckResult.Status.CHECK_FAILED, res.status());
                assertFalse(res.updateAvailable());
            }
        } finally {
            slowServer.stop(0);
        }
    }

    @Test
    void asyncCheckRejectsOversizedResponsesExceeding2MiB() throws Exception {
        HttpServer hugeServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        hugeServer.createContext("/huge-fixed", exchange -> {
            byte[] payload = new byte[UpdateChecker.MAX_RESPONSE_BYTES + 32 * 1024];
            java.util.Arrays.fill(payload, (byte) 'x');
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, payload.length);
            try {
                exchange.getResponseBody().write(payload);
            } catch (java.io.IOException ignored) {
                // Expected abort
            } finally {
                exchange.close();
            }
        });
        hugeServer.createContext("/huge-chunked", exchange -> {
            byte[] chunk = new byte[64 * 1024];
            java.util.Arrays.fill(chunk, (byte) 'y');
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0);
            try {
                int count = (UpdateChecker.MAX_RESPONSE_BYTES / chunk.length) + 4;
                for (int i = 0; i < count; i++) {
                    exchange.getResponseBody().write(chunk);
                }
            } catch (java.io.IOException ignored) {
                // Expected abort
            } finally {
                exchange.close();
            }
        });
        hugeServer.start();
        try {
            int port = hugeServer.getAddress().getPort();
            try (UpdateChecker fixedChecker = new UpdateChecker("1.0.0",
                    URI.create("http://127.0.0.1:" + port + "/huge-fixed"), Duration.ofSeconds(3))) {
                UpdateChecker.UpdateCheckResult res = fixedChecker.checkAsync().get(5, TimeUnit.SECONDS);
                assertEquals(UpdateChecker.UpdateCheckResult.Status.CHECK_FAILED, res.status());
                assertFalse(res.updateAvailable());
            }
            try (UpdateChecker chunkedChecker = new UpdateChecker("1.0.0",
                    URI.create("http://127.0.0.1:" + port + "/huge-chunked"), Duration.ofSeconds(3))) {
                UpdateChecker.UpdateCheckResult res = chunkedChecker.checkAsync().get(5, TimeUnit.SECONDS);
                assertEquals(UpdateChecker.UpdateCheckResult.Status.CHECK_FAILED, res.status());
                assertFalse(res.updateAvailable());
            }
        } finally {
            hugeServer.stop(0);
        }
    }
}
