package cn.yunqimc.sentinel.client;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lightweight, non-blocking asynchronous release checker targeting GitHub Releases
 * ({@code GET https://api.github.com/repos/<owner>/<repo>/releases/latest}) or a custom JSON endpoint.
 *
 * <p>Enforces a strict 5-second timeout by default, sends {@code User-Agent: YunqiSentinel/<version>},
 * compares versions per SemVer 2.0.0 ({@link #isNewer(String, String)}), and NEVER blocks or fails
 * startup if the network or endpoint is unavailable.
 */
public final class UpdateChecker implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(UpdateChecker.class);

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);
    public static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
    private static final String GITHUB_API_TEMPLATE = "https://api.github.com/repos/%s/releases/latest";

    public record UpdateCheckResult(
            Status status,
            String currentVersion,
            String latestVersion,
            boolean updateAvailable,
            String releaseUrl,
            String releaseNotes,
            String errorMessage
    ) {
        public enum Status {
            UP_TO_DATE,
            UPDATE_AVAILABLE,
            CHECK_FAILED
        }

        public static UpdateCheckResult upToDate(String currentVersion, String latestVersion, String releaseUrl) {
            return new UpdateCheckResult(
                    Status.UP_TO_DATE,
                    currentVersion,
                    latestVersion,
                    false,
                    releaseUrl == null ? "" : releaseUrl,
                    "",
                    ""
            );
        }

        public static UpdateCheckResult available(
                String currentVersion,
                String latestVersion,
                String releaseUrl,
                String releaseNotes
        ) {
            return new UpdateCheckResult(
                    Status.UPDATE_AVAILABLE,
                    currentVersion,
                    latestVersion,
                    true,
                    releaseUrl == null ? "" : releaseUrl,
                    releaseNotes == null ? "" : releaseNotes,
                    ""
            );
        }

        public static UpdateCheckResult failed(String currentVersion, String errorMessage) {
            return new UpdateCheckResult(
                    Status.CHECK_FAILED,
                    currentVersion,
                    "",
                    false,
                    "",
                    "",
                    errorMessage == null ? "Update check failed" : errorMessage
            );
        }
    }

    private final String currentVersion;
    private final URI endpointUri;
    private final Duration timeout;
    private final HttpClient httpClient;
    private final ExecutorService executor;
    private final boolean ownsClient;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public UpdateChecker(String currentVersion, String githubRepo) {
        this(currentVersion, buildGithubReleasesUri(githubRepo), DEFAULT_TIMEOUT);
    }

    public UpdateChecker(String currentVersion, URI endpointUri) {
        this(currentVersion, endpointUri, DEFAULT_TIMEOUT);
    }

    public UpdateChecker(String currentVersion, URI endpointUri, Duration timeout) {
        if (currentVersion == null || currentVersion.isBlank()) {
            throw new IllegalArgumentException("currentVersion must not be blank");
        }
        this.currentVersion = currentVersion.trim();
        this.endpointUri = Objects.requireNonNull(endpointUri, "endpointUri");
        this.timeout = (timeout == null || timeout.isNegative() || timeout.isZero()) ? DEFAULT_TIMEOUT : timeout;
        this.executor = Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("ys-update-check-", 0).factory()
        );
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(this.timeout)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .version("https".equalsIgnoreCase(endpointUri.getScheme())
                        ? HttpClient.Version.HTTP_2
                        : HttpClient.Version.HTTP_1_1)
                .executor(this.executor)
                .build();
        this.ownsClient = true;
    }

    public String currentVersion() {
        return currentVersion;
    }

    public URI endpointUri() {
        return endpointUri;
    }

    public Duration timeout() {
        return timeout;
    }

    /**
     * Performs a non-blocking asynchronous update check. Always completes normally with an
     * {@link UpdateCheckResult} (never completes exceptionally).
     */
    public CompletableFuture<UpdateCheckResult> checkAsync() {
        if (closed.get()) {
            return CompletableFuture.completedFuture(
                    UpdateCheckResult.failed(currentVersion, "UpdateChecker is closed")
            );
        }

        HttpRequest request = HttpRequest.newBuilder(endpointUri)
                .GET()
                .timeout(timeout)
                .header("User-Agent", "YunqiSentinel/" + currentVersion)
                .header("Accept", "application/vnd.github+json, application/json")
                .build();

        try {
            return httpClient.sendAsync(request, FederationClient.boundedUtf8BodyHandler(MAX_RESPONSE_BYTES))
                    .orTimeout(timeout.toMillis() + 500L, TimeUnit.MILLISECONDS)
                    .thenApply(this::parseResponse)
                    .exceptionally(ex -> {
                        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                        if (cause.getCause() != null) {
                            cause = cause.getCause();
                        }
                        LOG.debug("Update check failed for {}: {}", endpointUri, cause.getMessage());
                        return UpdateCheckResult.failed(currentVersion, cause.getMessage());
                    });
        } catch (RuntimeException ex) {
            LOG.debug("Failed to initiate update check for {}: {}", endpointUri, ex.getMessage());
            return CompletableFuture.completedFuture(UpdateCheckResult.failed(currentVersion, ex.getMessage()));
        }
    }

    private UpdateCheckResult parseResponse(HttpResponse<String> response) {
        int code = response.statusCode();
        if (code < 200 || code >= 300) {
            return UpdateCheckResult.failed(currentVersion, "HTTP " + code);
        }
        String body = response.body();
        if (body == null || body.isBlank()) {
            return UpdateCheckResult.failed(currentVersion, "Empty response body");
        }
        try {
            JsonElement root = JsonParser.parseString(body);
            if (!root.isJsonObject()) {
                return UpdateCheckResult.failed(currentVersion, "Expected JSON object response");
            }
            JsonObject obj = root.getAsJsonObject();
            String latest = firstNonBlankString(obj, "tag_name", "version", "name");
            if (latest == null) {
                return UpdateCheckResult.failed(currentVersion, "Missing tag_name/version in release response");
            }
            String releaseUrl = firstNonBlankString(obj, "html_url", "url");
            String notes = firstNonBlankString(obj, "body", "notes");

            String normalizedLatest = stripLeadingV(latest);
            if (isNewer(currentVersion, normalizedLatest)) {
                return UpdateCheckResult.available(currentVersion, normalizedLatest, releaseUrl, notes);
            }
            return UpdateCheckResult.upToDate(currentVersion, normalizedLatest, releaseUrl);
        } catch (JsonSyntaxException ex) {
            return UpdateCheckResult.failed(currentVersion, "Invalid JSON in update response");
        }
    }

    /**
     * Returns {@code true} if {@code latest} represents a strictly newer semantic version than {@code current}.
     *
     * <p>Implements SemVer 2.0.0 precedence:
     * <ul>
     *   <li>Strips optional leading {@code v}/{@code V} and ignores {@code +build} metadata.</li>
     *   <li>Compares numeric core segments ({@code major.minor.patch...}) numerically.</li>
     *   <li>A stable release has higher precedence than a pre-release with the same core version
     *       (e.g. {@code 1.0.0 > 1.0.0-SNAPSHOT}).</li>
     *   <li>Pre-release identifiers are compared dot-by-dot per SemVer 2.0.0 §11.4.</li>
     * </ul>
     */
    public static boolean isNewer(String current, String latest) {
        ParsedVersion cur = ParsedVersion.parse(current);
        ParsedVersion lat = ParsedVersion.parse(latest);
        if (cur == null || lat == null) {
            return false;
        }
        return lat.compareTo(cur) > 0;
    }

    /**
     * Compares two semantic version strings ({@code < 0} if {@code v1 < v2}, {@code 0} if equal,
     * {@code > 0} if {@code v1 > v2}).
     *
     * @throws IllegalArgumentException if either input is not a parseable semantic version
     */
    public static int compareVersions(String v1, String v2) {
        ParsedVersion p1 = ParsedVersion.parse(v1);
        ParsedVersion p2 = ParsedVersion.parse(v2);
        if (p1 == null) {
            throw new IllegalArgumentException("Invalid semantic version: " + v1);
        }
        if (p2 == null) {
            throw new IllegalArgumentException("Invalid semantic version: " + v2);
        }
        return p1.compareTo(p2);
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true) && ownsClient) {
            httpClient.close();
            executor.shutdownNow();
        }
    }

    private static URI buildGithubReleasesUri(String repo) {
        if (repo == null || repo.isBlank()) {
            throw new IllegalArgumentException("GitHub repo must not be blank (expected owner/repo)");
        }
        String trimmed = repo.trim();
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1);
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (!trimmed.contains("/") || trimmed.contains("..")) {
            throw new IllegalArgumentException("Invalid GitHub repository slug: " + repo);
        }
        return URI.create(String.format(GITHUB_API_TEMPLATE, trimmed));
    }

    private static String firstNonBlankString(JsonObject obj, String... keys) {
        for (String key : keys) {
            JsonElement el = obj.get(key);
            if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString()) {
                String val = el.getAsString().trim();
                if (!val.isEmpty()) {
                    return val;
                }
            }
        }
        return null;
    }

    private static String stripLeadingV(String version) {
        String s = version.trim();
        if (s.length() > 1 && (s.charAt(0) == 'v' || s.charAt(0) == 'V') && Character.isDigit(s.charAt(1))) {
            return s.substring(1);
        }
        return s;
    }

    private record ParsedVersion(int[] core, String[] preRelease) implements Comparable<ParsedVersion> {
        static ParsedVersion parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return null;
            }
            String s = stripLeadingV(raw);
            // Strip build metadata (+...)
            int plusIdx = s.indexOf('+');
            if (plusIdx >= 0) {
                s = s.substring(0, plusIdx);
            }
            if (s.isEmpty()) {
                return null;
            }

            String corePart;
            String[] preParts = null;
            int dashIdx = s.indexOf('-');
            if (dashIdx >= 0) {
                corePart = s.substring(0, dashIdx);
                String preRaw = s.substring(dashIdx + 1);
                if (preRaw.isEmpty()) {
                    return null;
                }
                preParts = preRaw.split("\\.", -1);
                for (String p : preParts) {
                    if (p.isEmpty()) {
                        return null;
                    }
                }
            } else {
                corePart = s;
            }

            String[] numSegments = corePart.split("\\.", -1);
            if (numSegments.length == 0) {
                return null;
            }
            int[] nums = new int[Math.max(3, numSegments.length)];
            for (int i = 0; i < numSegments.length; i++) {
                String seg = numSegments[i];
                if (seg.isEmpty() || !isAllDigits(seg)) {
                    return null;
                }
                try {
                    nums[i] = Integer.parseInt(seg);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return new ParsedVersion(nums, preParts);
        }

        @Override
        public int compareTo(ParsedVersion other) {
            int maxLen = Math.max(this.core.length, other.core.length);
            for (int i = 0; i < maxLen; i++) {
                int a = (i < this.core.length) ? this.core[i] : 0;
                int b = (i < other.core.length) ? other.core[i] : 0;
                if (a != b) {
                    return Integer.compare(a, b);
                }
            }

            // Equal core versions: stable > pre-release
            boolean aHasPre = (this.preRelease != null);
            boolean bHasPre = (other.preRelease != null);
            if (!aHasPre && !bHasPre) {
                return 0;
            }
            if (!aHasPre) {
                return 1;
            }
            if (!bHasPre) {
                return -1;
            }

            int preMin = Math.min(this.preRelease.length, other.preRelease.length);
            for (int i = 0; i < preMin; i++) {
                String aId = this.preRelease[i];
                String bId = other.preRelease[i];
                if (aId.equals(bId)) {
                    continue;
                }
                boolean aNum = isAllDigits(aId);
                boolean bNum = isAllDigits(bId);
                if (aNum && bNum) {
                    int cmp = compareUnsignedDecimal(aId, bId);
                    if (cmp != 0) {
                        return cmp;
                    }
                } else if (aNum) {
                    return -1; // Numeric identifiers always have lower precedence than non-numeric (SemVer §11.4.3)
                } else if (bNum) {
                    return 1;
                } else {
                    int cmp = aId.compareTo(bId);
                    if (cmp != 0) {
                        return cmp;
                    }
                }
            }
            return Integer.compare(this.preRelease.length, other.preRelease.length);
        }

        private static boolean isAllDigits(String s) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            return !s.isEmpty();
        }

        private static int compareUnsignedDecimal(String a, String b) {
            String na = stripLeadingZeros(a);
            String nb = stripLeadingZeros(b);
            if (na.length() != nb.length()) {
                return Integer.compare(na.length(), nb.length());
            }
            return na.compareTo(nb);
        }

        private static String stripLeadingZeros(String s) {
            int i = 0;
            while (i < s.length() - 1 && s.charAt(i) == '0') {
                i++;
            }
            return s.substring(i);
        }
    }
}
