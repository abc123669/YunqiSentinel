# syntax=docker/dockerfile:1.7
# ==============================================================================
# YunqiSentinel Federation Hub — Multi-Stage Production Dockerfile
# Stage 1: Node 24 + pnpm 10 builds embedded React/TS/Vite WebUI (webui/dist)
# Stage 2: Eclipse Temurin 21 JDK builds :sentinel-hub:shadowJar
# Stage 3: Minimal eclipse-temurin:21-jre-alpine non-root runtime image
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Build WebUI
# ------------------------------------------------------------------------------
FROM node:24-alpine AS webui-builder

WORKDIR /workspace/webui

RUN corepack enable && corepack prepare pnpm@10 --activate

COPY webui/package.json webui/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY webui/ ./
RUN pnpm build

# ------------------------------------------------------------------------------
# Stage 2: Build Federation Hub Shadow JAR (with embedded WebUI)
# ------------------------------------------------------------------------------
FROM eclipse-temurin:21-jdk-alpine AS hub-builder

WORKDIR /workspace

# Copy Gradle wrapper & root build configuration first for optimal layer caching
COPY gradlew gradle.properties settings.gradle.kts build.gradle.kts ./
COPY gradle/ ./gradle/

# Copy all subproject build descriptors required by settings.gradle.kts
COPY sentinel-api/build.gradle.kts ./sentinel-api/
COPY sentinel-crypto/build.gradle.kts ./sentinel-crypto/
COPY sentinel-ipdb/build.gradle.kts ./sentinel-ipdb/
COPY sentinel-forensics/build.gradle.kts ./sentinel-forensics/
COPY sentinel-risk/build.gradle.kts ./sentinel-risk/
COPY sentinel-client/build.gradle.kts ./sentinel-client/
COPY sentinel-hub/build.gradle.kts ./sentinel-hub/
COPY sentinel-paper/build.gradle.kts ./sentinel-paper/
COPY sentinel-velocity/build.gradle.kts ./sentinel-velocity/

# Copy sources for :sentinel-hub and its transitive module dependencies
COPY sentinel-api/src ./sentinel-api/src
COPY sentinel-crypto/src ./sentinel-crypto/src
COPY sentinel-ipdb/src ./sentinel-ipdb/src
COPY sentinel-risk/src ./sentinel-risk/src
COPY sentinel-hub/src ./sentinel-hub/src

# Inject freshly built WebUI assets so :sentinel-hub:processResources embeds /webui
COPY --from=webui-builder /workspace/webui/dist ./webui/dist

# Normalize CRLF (for Windows Docker hosts) and build shaded Hub JAR
RUN sed -i 's/\r$//' gradlew \
    && chmod +x gradlew \
    && ./gradlew :sentinel-hub:shadowJar --no-daemon -x test \
    && mkdir -p /out \
    && cp sentinel-hub/build/libs/YunqiSentinel-Hub-*.jar /out/yunqisentinel-hub.jar

# ------------------------------------------------------------------------------
# Stage 3: Minimal Non-Root Runtime Image
# ------------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine AS runtime

LABEL org.opencontainers.image.title="YunqiSentinel Federation Hub" \
      org.opencontainers.image.description="Zero-trust Minecraft cross-server security, forensics, IP intelligence & federated governance hub" \
      org.opencontainers.image.source="https://github.com/abc123669/YunqiSentinel" \
      org.opencontainers.image.licenses="MPL-2.0"

RUN apk add --no-cache curl ca-certificates tzdata \
    && addgroup -S -g 10001 sentinel \
    && adduser -S -u 10001 -G sentinel -h /app -s /sbin/nologin sentinel \
    && mkdir -p /app /data \
    && chown -R sentinel:sentinel /app /data \
    && chmod 0750 /data

WORKDIR /app

COPY --from=hub-builder --chown=sentinel:sentinel /out/yunqisentinel-hub.jar /app/yunqisentinel-hub.jar

# Create an env-friendly entrypoint:
# - Ensures /data/hub.properties exists as an env-delegating file on first boot so
#   YS_* container env vars (including YS_DB_URL for --profile postgres) apply cleanly
#   while still respecting explicit key=value overrides if an operator edits hub.properties.
# - Execs Java as PID 1 so SIGTERM triggers SentinelHubMain's graceful shutdown hook.
RUN cat <<'EOF' > /app/docker-entrypoint.sh
#!/bin/sh
set -eu

DATA_DIR="${YS_DATA_DIR:-/data}"
mkdir -p "${DATA_DIR}"

PROPS_FILE="${DATA_DIR}/hub.properties"
if [ ! -f "${PROPS_FILE}" ]; then
    cat <<'PROPS' > "${PROPS_FILE}"
# YunqiSentinel Federation Hub — Container Configuration
# Leave keys unset here to inherit YS_* container environment variables
# (YS_HUB_HOST, YS_HUB_PORT, YS_HUB_NAME, YS_PUBLIC_URL, YS_DB_URL,
#  YS_DB_USER, YS_DB_PASSWORD, YS_KEY_PASSPHRASE, YS_AUTO_REFRESH_IP_FEEDS,
#  YS_IP_REFRESH_MINUTES, YS_CORS_ALLOW_ORIGIN, YS_GITHUB_MIRROR_PREFIX,
#  YS_ENABLE_LARGE_ASN_FEED, YS_REVIEW_QUORUM).
# Any non-blank key=value added below takes precedence over environment variables.
PROPS
fi

# shellcheck disable=SC2086
exec java ${JAVA_OPTS:--Xms64m -Xmx256m} \
    -jar /app/yunqisentinel-hub.jar \
    --data-dir "${DATA_DIR}" \
    "$@"
EOF
RUN chmod 0755 /app/docker-entrypoint.sh && chown sentinel:sentinel /app/docker-entrypoint.sh

ENV JAVA_OPTS="-Xms64m -Xmx256m" \
    YS_DATA_DIR="/data" \
    YS_HUB_HOST="0.0.0.0" \
    YS_HUB_PORT="18080"

VOLUME ["/data"]
EXPOSE 18080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${YS_HUB_PORT:-18080}/api/v1/health" > /dev/null || exit 1

USER sentinel

ENTRYPOINT ["/app/docker-entrypoint.sh"]
