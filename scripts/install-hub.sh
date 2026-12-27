#!/usr/bin/env bash
# ==============================================================================
# YunqiSentinel Federation Hub — One-Command Self-Hosted Bootstrapper (Linux/macOS)
#
# Usage:
#   ./scripts/install-hub.sh [options]
#   curl -fsSL https://raw.githubusercontent.com/abc123669/YunqiSentinel/main/scripts/install-hub.sh | bash
#
# Options:
#   --dir <path>         Target install directory (default: ./yunqisentinel-hub)
#   --host <addr>        HTTP bind address (default: 0.0.0.0)
#   --port <N>           HTTP listen port (default: 18080)
#   --hub-name <name>    Display name for this Federation Hub
#   --public-url <url>   External Hub URL embedded in /ys join commands
#   --jar <path>         Use an explicit local YunqiSentinel-Hub-*.jar
#   --version <tag>      GitHub release tag to download (default: latest)
#   --repo <owner/repo>  GitHub repository (default: abc123669/YunqiSentinel)
#   --java-opts <opts>   JVM options (default: "-Xms64m -Xmx256m")
#   --no-ip-refresh      Disable outbound open-feed IPDB downloads during init
#   --install-systemd    Install & print enable instructions for systemd unit (Linux root/sudo)
#   -h, --help           Show this help message
# ==============================================================================
set -euo pipefail

INSTALL_DIR="./yunqisentinel-hub"
HUB_HOST="0.0.0.0"
HUB_PORT="18080"
HUB_NAME="YunqiSentinel Federation Hub"
PUBLIC_URL=""
EXPLICIT_JAR=""
RELEASE_VERSION="latest"
GITHUB_REPO="abc123669/YunqiSentinel"
JAVA_OPTS="-Xms64m -Xmx256m"
NO_IP_REFRESH="false"
INSTALL_SYSTEMD="false"

usage() {
    sed -n '3,21p' "$0" | sed 's/^# \{0,1\}//'
}

log_info()  { printf '\033[1;32m[YunqiSentinel]\033[0m %s\n' "$*"; }
log_warn()  { printf '\033[1;33m[YunqiSentinel]\033[0m %s\n' "$*" >&2; }
log_error() { printf '\033[1;31m[YunqiSentinel]\033[0m %s\n' "$*" >&2; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)             INSTALL_DIR="$2"; shift 2 ;;
        --dir=*)           INSTALL_DIR="${1#*=}"; shift ;;
        --host)            HUB_HOST="$2"; shift 2 ;;
        --host=*)          HUB_HOST="${1#*=}"; shift ;;
        --port)            HUB_PORT="$2"; shift 2 ;;
        --port=*)          HUB_PORT="${1#*=}"; shift ;;
        --hub-name)        HUB_NAME="$2"; shift 2 ;;
        --hub-name=*)      HUB_NAME="${1#*=}"; shift ;;
        --public-url)      PUBLIC_URL="$2"; shift 2 ;;
        --public-url=*)    PUBLIC_URL="${1#*=}"; shift ;;
        --jar)             EXPLICIT_JAR="$2"; shift 2 ;;
        --jar=*)           EXPLICIT_JAR="${1#*=}"; shift ;;
        --version)         RELEASE_VERSION="$2"; shift 2 ;;
        --version=*)       RELEASE_VERSION="${1#*=}"; shift ;;
        --repo)            GITHUB_REPO="$2"; shift 2 ;;
        --repo=*)          GITHUB_REPO="${1#*=}"; shift ;;
        --java-opts)       JAVA_OPTS="$2"; shift 2 ;;
        --java-opts=*)     JAVA_OPTS="${1#*=}"; shift ;;
        --no-ip-refresh)   NO_IP_REFRESH="true"; shift ;;
        --install-systemd) INSTALL_SYSTEMD="true"; shift ;;
        -h|--help)         usage; exit 0 ;;
        *)
            log_error "Unknown option: $1"
            usage
            exit 2
            ;;
    esac
done

if [ -z "${PUBLIC_URL}" ]; then
    PUBLIC_URL="http://localhost:${HUB_PORT}"
fi

# ------------------------------------------------------------------------------
# 1. Verify Java 21+
# ------------------------------------------------------------------------------
check_java21() {
    if ! command -v java >/dev/null 2>&1; then
        log_error "Java 21+ is required, but 'java' was not found in PATH."
        log_error "Install Eclipse Temurin 21 JRE: https://adoptium.net/temurin/releases/?version=21"
        exit 1
    fi

    local ver_line major
    ver_line="$(java -version 2>&1 | head -n 1)"
    major="$(printf '%s\n' "${ver_line}" | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p')"
    if [ -z "${major}" ] || [ "${major}" -lt 21 ]; then
        log_error "Java 21+ is required (detected: ${ver_line})."
        log_error "Install Eclipse Temurin 21 JRE: https://adoptium.net/temurin/releases/?version=21"
        exit 1
    fi
    log_info "Verified Java runtime: ${ver_line}"
}

check_java21

# ------------------------------------------------------------------------------
# 2. Prepare installation & data directories
# ------------------------------------------------------------------------------
mkdir -p "${INSTALL_DIR}"
ABS_INSTALL_DIR="$(cd "${INSTALL_DIR}" && pwd)"
DATA_DIR="${ABS_INSTALL_DIR}/data"
mkdir -p "${DATA_DIR}"
chmod 0750 "${DATA_DIR}" 2>/dev/null || true

TARGET_JAR="${ABS_INSTALL_DIR}/YunqiSentinel-Hub.jar"

# ------------------------------------------------------------------------------
# 3. Acquire Hub JAR (explicit -> local dist/ -> local build/ -> existing -> GitHub Release)
# ------------------------------------------------------------------------------
find_local_jar() {
    local candidate=""
    local script_dir repo_root
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
    repo_root="$(cd "${script_dir}/.." 2>/dev/null && pwd || pwd)"

    for pattern in \
        "./dist/YunqiSentinel-Hub-*.jar" \
        "${repo_root}/dist/YunqiSentinel-Hub-*.jar" \
        "./sentinel-hub/build/libs/YunqiSentinel-Hub-*.jar" \
        "${repo_root}/sentinel-hub/build/libs/YunqiSentinel-Hub-*.jar"; do
        # shellcheck disable=SC2086
        for f in ${pattern}; do
            if [ -f "${f}" ]; then
                candidate="${f}"
            fi
        done
        if [ -n "${candidate}" ]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    return 1
}

download_release_jar() {
    if ! command -v curl >/dev/null 2>&1; then
        log_error "curl is required to download the latest Hub release JAR."
        exit 1
    fi

    local api_url
    if [ "${RELEASE_VERSION}" = "latest" ]; then
        api_url="https://api.github.com/repos/${GITHUB_REPO}/releases/latest"
    else
        api_url="https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${RELEASE_VERSION}"
    fi

    log_info "Querying GitHub Releases (${GITHUB_REPO} @ ${RELEASE_VERSION})..."
    local release_json download_url
    release_json="$(curl -fsSL -H "Accept: application/vnd.github+json" "${api_url}")"
    download_url="$(printf '%s\n' "${release_json}" \
        | grep -Eo 'https://[^"]+YunqiSentinel-Hub-[^"]+\.jar' \
        | head -n 1 || true)"

    if [ -z "${download_url}" ]; then
        log_error "Could not locate a YunqiSentinel-Hub-*.jar asset in ${api_url}."
        log_error "Build locally with './gradlew packageRelease' or pass '--jar /path/to/YunqiSentinel-Hub.jar'."
        exit 1
    fi

    log_info "Downloading ${download_url} ..."
    local tmp_jar="${TARGET_JAR}.download"
    curl -fL --retry 3 --retry-delay 2 -o "${tmp_jar}" "${download_url}"
    mv -f "${tmp_jar}" "${TARGET_JAR}"
    log_info "Downloaded Hub JAR to ${TARGET_JAR}"
}

if [ -n "${EXPLICIT_JAR}" ]; then
    if [ ! -f "${EXPLICIT_JAR}" ]; then
        log_error "Specified JAR does not exist: ${EXPLICIT_JAR}"
        exit 1
    fi
    cp -f "${EXPLICIT_JAR}" "${TARGET_JAR}"
    log_info "Copied explicit Hub JAR from ${EXPLICIT_JAR}"
elif LOCAL_JAR="$(find_local_jar)"; then
    cp -f "${LOCAL_JAR}" "${TARGET_JAR}"
    log_info "Using local build artifact: ${LOCAL_JAR}"
elif [ -f "${TARGET_JAR}" ]; then
    log_info "Using existing Hub JAR at ${TARGET_JAR}"
else
    download_release_jar
fi

# ------------------------------------------------------------------------------
# 4. Run `--init` to generate encrypted Ed25519 keypair, SQLite DB & bootstrap tokens
# ------------------------------------------------------------------------------
INIT_ARGS=(
    --init
    --data-dir "${DATA_DIR}"
    --host "${HUB_HOST}"
    --port "${HUB_PORT}"
    --hub-name "${HUB_NAME}"
    --public-url "${PUBLIC_URL}"
)
if [ "${NO_IP_REFRESH}" = "true" ]; then
    INIT_ARGS+=(--no-ip-refresh)
fi

log_info "Initializing YunqiSentinel Federation Hub in ${DATA_DIR}..."
# shellcheck disable=SC2086
java ${JAVA_OPTS} -jar "${TARGET_JAR}" "${INIT_ARGS[@]}"

# Sync custom host/port/hubName/publicUrl into hub.properties if first-run generated defaults
PROPS_FILE="${DATA_DIR}/hub.properties"
if [ -f "${PROPS_FILE}" ]; then
    update_prop() {
        local key="$1" val="$2" file="$3"
        local escaped_val
        escaped_val="$(printf '%s' "${val}" | sed 's/\\/\\\\/g; s/:/\\:/g; s/=/\\=/g')"
        if grep -q "^${key}=" "${file}"; then
            YS_KEY="${key}" YS_VAL="${escaped_val}" awk 'BEGIN{FS="="} $1==ENVIRON["YS_KEY"]{$0=ENVIRON["YS_KEY"]"="ENVIRON["YS_VAL"]} {print}' "${file}" > "${file}.tmp"
            mv -f "${file}.tmp" "${file}"
        else
            printf '%s=%s\n' "${key}" "${escaped_val}" >> "${file}"
        fi
    }
    update_prop "host" "${HUB_HOST}" "${PROPS_FILE}"
    update_prop "port" "${HUB_PORT}" "${PROPS_FILE}"
    update_prop "hubName" "${HUB_NAME}" "${PROPS_FILE}"
    update_prop "publicUrl" "${PUBLIC_URL}" "${PROPS_FILE}"
    if [ "${NO_IP_REFRESH}" = "true" ]; then
        update_prop "autoRefreshIpFeeds" "false" "${PROPS_FILE}"
    fi
fi

# ------------------------------------------------------------------------------
# 5. Generate convenience launcher script
# ------------------------------------------------------------------------------
START_SCRIPT="${ABS_INSTALL_DIR}/start-hub.sh"
cat <<EOF > "${START_SCRIPT}"
#!/usr/bin/env bash
set -euo pipefail
cd "${ABS_INSTALL_DIR}"
exec java \${JAVA_OPTS:-${JAVA_OPTS}} -jar "${TARGET_JAR}" \\
    --data-dir "${DATA_DIR}" \\
    --host "${HUB_HOST}" \\
    --port "${HUB_PORT}" \\
    "\$@"
EOF
chmod 0755 "${START_SCRIPT}"

# ------------------------------------------------------------------------------
# 6. Extract bootstrap summary (WebUI URL, credentials path, exact /ys join command)
# ------------------------------------------------------------------------------
CREDS_FILE="${DATA_DIR}/bootstrap-credentials.txt"
JOIN_CMD=""
if [ -f "${CREDS_FILE}" ]; then
    JOIN_CMD="$(grep -E '^Command[[:space:]]*:' "${CREDS_FILE}" | head -n 1 | sed 's/^Command[[:space:]]*:[[:space:]]*//' || true)"
fi

printf '\n'
printf '======================================================================\n'
printf '  YunqiSentinel Federation Hub — Bootstrap Complete\n'
printf '======================================================================\n'
printf '  Install Dir   : %s\n' "${ABS_INSTALL_DIR}"
printf '  Data Dir      : %s\n' "${DATA_DIR}"
printf '  WebUI URL     : http://localhost:%s/  (Public: %s/)\n' "${HUB_PORT}" "${PUBLIC_URL}"
printf '  Credentials   : %s\n' "${CREDS_FILE}"
if [ -n "${JOIN_CMD}" ]; then
    printf '  Join Command  : %s\n' "${JOIN_CMD}"
else
    printf '  Join Command  : (Hub was already initialized; mint new invites in WebUI -> Nodes)\n'
fi
printf '\n'
printf '  Start the Hub now:\n'
printf '    %s\n' "${START_SCRIPT}"
printf '======================================================================\n'

# ------------------------------------------------------------------------------
# 7. Linux systemd unit hint (or optional automatic installation)
# ------------------------------------------------------------------------------
OS_NAME="$(uname -s 2>/dev/null || printf 'unknown')"
if [ "${OS_NAME}" = "Linux" ]; then
    JAVA_BIN="$(command -v java)"
    UNIT_CONTENT="[Unit]
Description=YunqiSentinel Federation Hub
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SUDO_USER:-$(id -un)}
WorkingDirectory=${ABS_INSTALL_DIR}
ExecStart=${JAVA_BIN} ${JAVA_OPTS} -jar ${TARGET_JAR} --data-dir ${DATA_DIR}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"
    UNIT_HINT_FILE="${ABS_INSTALL_DIR}/yunqisentinel-hub.service"
    printf '%s' "${UNIT_CONTENT}" > "${UNIT_HINT_FILE}"

    if [ "${INSTALL_SYSTEMD}" = "true" ]; then
        if [ "$(id -u)" -ne 0 ]; then
            log_warn "--install-systemd requires root privileges. Unit template saved to: ${UNIT_HINT_FILE}"
            log_warn "Run: sudo cp \"${UNIT_HINT_FILE}\" /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now yunqisentinel-hub"
        else
            cp -f "${UNIT_HINT_FILE}" /etc/systemd/system/yunqisentinel-hub.service
            systemctl daemon-reload
            log_info "Installed /etc/systemd/system/yunqisentinel-hub.service"
            log_info "Enable & start with: systemctl enable --now yunqisentinel-hub"
        fi
    else
        printf '\nLinux systemd service template written to: %s\n' "${UNIT_HINT_FILE}"
        printf 'To run as a background service:\n'
        printf '  sudo cp "%s" /etc/systemd/system/yunqisentinel-hub.service\n' "${UNIT_HINT_FILE}"
        printf '  sudo systemctl daemon-reload && sudo systemctl enable --now yunqisentinel-hub\n\n'
    fi
fi
