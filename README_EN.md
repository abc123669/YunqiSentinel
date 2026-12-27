# YunqiSentinel

English | [简体中文](README.md)

A lightweight Minecraft security, local forensics, offline dual-stack IP intelligence, and federated governance platform written in pure Java 21. Every core engine runs standalone in a single plugin JAR with zero external database dependencies, and optionally connects to a self-hosted Federation Hub with an embedded SQLite WAL store and React operations workbench.

- Runtime: Java 21+, Paper 1.21.x / Purpur / Folia, Velocity 3.4+
- License: [MPL-2.0](LICENSE) (file-level copyleft; compatible with commercial servers and proprietary plugins)

## Why YunqiSentinel exists

Minecraft server networks run into five recurring failure modes when dealing with griefing and cross-server abuse:

1. **Rogue admin and compromised OP abuse**: Privileged staff or hijacked OP accounts prime TNT waves, spawn NPC / Mannequin / ArmorStand storms to stall server TPS, or abuse world-editing commands and wipe logs afterward.
2. **Ban evasion across accounts and servers**: Griefers rotate alternate accounts or jump to neighboring servers after a local ban.
3. **False global bans**: Centralized blacklists often enforce network-wide bans based on screenshots or unverified single-server claims with no independent review or appeal path.
4. **Shared-IP collateral damage**: Blind IP auto-bans lock out innocent players behind carrier-grade NAT (CGNAT), campus Wi-Fi, shared households, and Chinese game accelerators (such as NetEase UU and XunYou).
5. **Server-owner abuse**: Dishonest operators can forge evidence, flood fake reports against rivals, or rewrite local history after the fact.

YunqiSentinel addresses each failure mode with explicit technical boundaries:

- **Equal auditing for privileged actors**: `anomaly-monitor.audit-privileged-actors` defaults to `true`, so OP, staff, and owner actions enter the same forensic chain as regular players. Reports targeting privileged accounts or affiliated clusters automatically escalate to `ESCALATED_STEWARD`, and reviewers from the issuing operator cluster are blocked from voting or resolving appeals (HTTP 403).
- **Full local server autonomy**: The Federation Hub supplies signed evidence bundles, risk profiles, and an auditable ledger; it never force-bans players on member servers. Each server maps Wanted Levels `L0` through `L5` to its own local policy (`NONE`, `STAFF_ALERT`, `ELEVATED_MONITOR`, `SOFT_QUARANTINE`, `TEMP_BAN`, `DENY_JOIN`). Synced punishments from other servers appear as transparent advisories rather than automatic kicks.
- **Per-cluster risk cap**: Federated risk collapses by operator cluster (`M_cap = 26`, `tau = 45`) instead of summing per server key. One server or any number of servers controlled by the same operator can push a player no higher than `L2_CAUTION` (`R_fed <= 43.9`). Reaching `L3` or above requires independent cross-cluster corroboration and peer verification.
- **Zero blind IP auto-bans**: Ban-evasion correlation caps network similarity at `S_net <= 35` and dampens shared networks by account cardinality and ASN class (CGNAT, CN game accelerators, campus networks, residential ISPs). Automated IP bans are hard-disabled (`autoBanAllowed == false`); high correlation scores (`>= 70`) route to human review or temporary Soft Quarantine.
- **Fail-closed privacy with local egress verification**: Outbound traffic defaults to `TIER_0_LOCAL_ONLY` (zero network egress). Raw IP addresses are never written to disk or sent to a Hub. Local evasion correlation and explicit Tier 3 telemetry use 30-day rotating HMAC-SHA256 tokens whose retired keys are zeroized in RAM. With `egress-audit-enabled: true`, every outbound HTTP request is recorded (with secrets redacted) in `egress-audit.jsonl`.
- **Cryptographic tamper detection and circuit breakers**: All cryptographic checks use pure Java 21 JCA primitives: Ed25519 (RFC 8032), RFC 8785 JCS canonical JSON, a 4-stage `ReplayGuard`, and an append-only RFC 9162 Merkle audit log with Signed Tree Heads (STH) and consistency proofs. Tampered bundles immediately revoke the submitting node (`slashFactor = 0.0`). An appeal overturn rate above 20% across at least 10 adjudicated cases trips the Rogue-Owner Circuit Breaker and downgrades the server to `READONLY`.
- **Safe-by-default experimental Emergency Brake**: `emergency-brake.enabled` starts as `false` so normal administrative commands are unaffected. Operators who want live cancellation of TNT/NPC storms and automatic Soft Quarantine can enable it explicitly in `config.yml` or via `/ys brake on`.

## 1-minute quick start

### 1. Drop-in Paper 1.21.x / Purpur / Folia plugin

1. Download `YunqiSentinel-Paper-1.0.0.jar` from Releases (or build locally into `dist/` with `./gradlew packageRelease`) and place it in `plugins/`.
2. Start the server on Java 21+. It starts in `TIER_0_LOCAL_ONLY` with local `.yqseg` forensics, offline dual-stack IPDB seed + cache, `/report` GUI, `/report here`, and `/ys` without needing MySQL, Redis, or external API keys.
3. Run `/ys doctor` in-game or from console to verify the forensic engine, offline IP index, and node identity.

### 2. Self-hosted Federation Hub (optional, embedded WebUI + SQLite WAL)

Run a self-hosted Hub when you want cross-server evidence verification, peer review, public player appeals, and live monitoring. On first run, the Hub generates an AES-256-GCM encrypted Ed25519 keypair, initializes SQLite WAL storage, and writes one-time bootstrap tokens to `bootstrap-credentials.txt`.

**Option A: Direct single JAR (`--init` then run)**

```bash
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --data-dir ./hub-data --port 18080
```

**Option B: One-command bootstrap scripts (Linux / macOS / Windows)**

```bash
# Linux / macOS (pass --install-systemd to install a systemd unit)
./scripts/install-hub.sh --port 18080 --public-url https://hub.example.com
```

```powershell
# Windows PowerShell
.\scripts\install-hub.ps1 -Port 18080 -PublicUrl "https://hub.example.com"
```

**Option C: Docker Compose (SQLite WAL by default; optional PostgreSQL 17)**

```bash
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec sentinel-hub cat /data/bootstrap-credentials.txt

# Optional PostgreSQL 17 profile for 10,000+ player federations (set YS_DB_URL/USER/PASSWORD in .env):
# docker compose -f docker/docker-compose.yml --profile postgres up -d
```

Open `http://localhost:18080/` and sign in with the Owner or Reviewer Bearer token from `bootstrap-credentials.txt`.

### 3. One-line server onboarding (`/ys join`)

Copy the single-use join command printed in `bootstrap-credentials.txt` (or minted in WebUI -> Nodes) and run it on your Paper server:

```text
/ys join https://hub.example.com ys_join_<single_use_token>
```

The plugin registers its Ed25519 public key with Proof-of-Possession, pins the Hub public key and initial Merkle STH, switches consent to `TIER_2_VERIFIED_EVIDENCE`, and saves `config.yml`.

### 4. Velocity 3.4+ proxy edge plugin (optional)

1. Drop `YunqiSentinel-Velocity-1.0.0.jar` into Velocity's `plugins/` folder and start the proxy. First launch writes `plugins/yunqisentinel/velocity-config.json` in standalone local-only mode.
2. Check edge status with `/ysproxy status`, `/ysproxy doctor`, or `/ysproxy ip <addr|refresh>`, and optionally connect to a Hub with `/ysproxy join <hubUrl> <enrollmentToken>`.
3. On backend Paper servers behind a Velocity proxy using verified online-mode forwarding, set `federation.proxy-online-mode: true` in Paper's `config.yml`.

## Command reference

Players only need `/report` (alias `/ysreport`). Staff and owners only need `/ys` (aliases `/yunqisentinel`, `/sentinel`).

### Player commands

| Command | Permission | Description |
| :--- | :--- | :--- |
| `/report` | `yunqisentinel.report` | Open the native inventory report GUI (no client mod or resource pack required) |
| `/report here [radius] [days]` | `yunqisentinel.report` | Investigate nearby block, container, explosion, and entity history over the past 15 to 30 days without screenshots, with one-click signed reporting |
| `/report <player> <reason...>` | `yunqisentinel.report` | Submit a direct player report with auto-attached Ed25519-signed local forensic evidence |
| `/report submit <player> <category> <reason...>` | `yunqisentinel.report` | Submit a report with an explicit incident category |
| `/report appeal <reportId> <appealToken> <statement...>` | `yunqisentinel.appeal` | File a public player appeal with the report ID and appeal token (no admin account needed) |

### Admin and owner commands (Paper / Folia)

| Command | Minimum permission | Description |
| :--- | :--- | :--- |
| `/ys` | `yunqisentinel.staff` | Open the in-game Admin Control Center GUI; prints a concise runtime summary on console |
| `/ys wizard [tier <TIER_0..3> \| lang <zh_CN\|en_US>]` | `staff` / `admin` / `owner` | View the setup checklist, switch consent tier, or toggle language |
| `/ys join <hubUrl> <enrollmentToken> [clusterId]` | `yunqisentinel.owner` | Enroll this server's Ed25519 key with a Federation Hub |
| `/ys doctor` | `yunqisentinel.staff` | Run full diagnostics: platform, MSPT, `.yqseg` footprint, offline IPDB counts, Hub health, pinned STH, and brake/quarantine state |
| `/ys inspect [radius] [days] [actor]` | `yunqisentinel.staff` | Query nearby forensic records; console syntax: `/ys inspect <world> <x> <y> <z> [radius] [days] [actor]` |
| `/ys risk <player\|UUID>` | `yunqisentinel.staff` | Evaluate hybrid local + federated Trust `T`, Dynamic Risk `R`, Wanted Level, and foreign punishment advisories |
| `/ys ip <address\|refresh>` | `staff` / `admin` | Run an offline dual-stack IPv4/IPv6 lookup or trigger async open-feed refresh |
| `/ys report <player> <category> <reason...>` | `yunqisentinel.admin` | File a categorized staff report with a signed evidence bundle |
| `/ys punish <player> <action> <reason...>` | `yunqisentinel.admin` | Publish a signed punishment event (`DENY_JOIN`, `TEMP_BAN`, `SOFT_QUARANTINE`, `STAFF_ALERT`) |
| `/ys revoke <eventId> <reason...>` | `yunqisentinel.admin` | Revoke a punishment locally and propagate the revocation to the Hub |
| `/ys quarantine <player> [off]` | `yunqisentinel.admin` | Apply or release Soft Quarantine (read-only mode blocking grief, containers, and dangerous commands) |
| `/ys brake [on\|off]` | `staff` / `owner` | Inspect or toggle the experimental Emergency Brake |
| `/ys purge [days]` | `yunqisentinel.owner` | Run O(1) retention cleanup of expired `.yqseg` segments |
| `/ys simulate <tnt\|npc> <actorName> [count] [privileged\|admin]` | `yunqisentinel.admin` | Run a safe synthetic anomaly drill (zero real world blocks modified) to verify alerts, brake logic, and Hub reporting |
| `/ys update` | `yunqisentinel.staff` | Run a non-blocking GitHub Release version check |
| `/ys reload` | `yunqisentinel.admin` | Reload `config.yml` and rebuild the federation client |

### Velocity edge commands

| Command | Permission | Description |
| :--- | :--- | :--- |
| `/ysproxy status` (alias `/ysv`) | `yunqisentinel.admin` | Show proxy identity, consent tier, IPDB counts, and active edge policy |
| `/ysproxy doctor` | `yunqisentinel.admin` | Run async proxy diagnostics across IPDB, Hub reachability, and STH status |
| `/ysproxy ip <address\|refresh>` | `yunqisentinel.admin` | Look up dual-stack IP classification and edge verdict, or refresh open feeds |
| `/ysproxy join <hubUrl> <enrollmentToken>` | `yunqisentinel.admin` | Enroll the Velocity proxy with a Federation Hub |
| `/ysproxy reload` | `yunqisentinel.admin` | Reload `velocity-config.json` |

## Verified benchmarks and E2E telemetry

Measured directly from repository benchmarks, test suites, and live Paper `1.21.11` + Hub + browser end-to-end runs:

| Metric | Measured result | Workload and notes |
| :--- | :--- | :--- |
| Forensic storage footprint (`.yqseg`) | `0.562 B / logical event` (`274 KiB` total) | 500,000 mixed block/container/explosion/burst events with Zstd-3 columnar encoding and burst coalescing |
| 30-day spatial forensic query | `9.0 ms` | 64×64 SuperChunk block-level actor Bloom filter + lightweight SQLite segment catalog |
| O(1) retention purge | `1.18 ms` | Direct `Files.delete()` segment removal with zero database vacuuming |
| Offline dual-stack IPv4/IPv6 lookup | `1.39 µs / lookup` | Lock-free immutable trie/interval index over 96,890 live global open-feed ranges |
| Automated test suite | `220+` passing tests | Covers all 9 Java Gradle modules (crypto, forensics, ipdb, risk, client, hub, paper, velocity) |
| Live Paper 1.21.11 + WebUI E2E | Verified | End-to-end check across `/ys join`, `/report`, `/ys punish`, `/ys simulate`, peer review, appeal overturn, and RFC 9162 STH consistency |

## Repository layout and building from source

```text
YunqiSentinel/
├── sentinel-api/        # Pure Java 21 DTO records, enums, PlatformAdapter SPI
├── sentinel-crypto/     # Ed25519, RFC 8785 JCS, ReplayGuard, RFC 9162 Merkle log, IpPseudonymizer
├── sentinel-ipdb/       # Lock-free dual-stack IPv4/IPv6 CIDR + ASN index, open feeds, CN accelerator registry
├── sentinel-forensics/  # 32B lock-free ring buffer, CausalTaintTracker, BurstCoalescer, .yqseg Zstd-3 codec
├── sentinel-risk/       # Decoupled Trust/Risk scoring, BanEvasionCorrelator, EigenTrust, AdminAbuseDetector
├── sentinel-client/     # Java 21 HttpClient, ConsentTier gate, EgressTransparencyLogger, OfflineSpoolQueue
├── sentinel-hub/        # Javalin 6.7 REST + SSE Hub, SQLite WAL / PostgreSQL HikariCP, embedded WebUI
├── sentinel-paper/      # Paper 1.21.x / Purpur / Folia plugin and native inventory GUIs
├── sentinel-velocity/   # Velocity 3.4+ pre-login edge proxy plugin
├── webui/               # React 19 + TypeScript + Vite 6 security operations workbench
├── docker/              # Multi-stage Dockerfile and docker-compose.yml
└── scripts/             # One-command install-hub.sh (Linux/macOS) and install-hub.ps1 (Windows)
```

Building from source requires JDK 21 (and Node.js 24+ with pnpm 10+ when rebuilding `webui/`):

```bash
# Run unit and integration tests across all 9 Java modules
./gradlew test

# Package distributable single-JAR artifacts into dist/
./gradlew packageRelease
```

Release artifacts are staged under `dist/`: `YunqiSentinel-Paper-1.0.0.jar`, `YunqiSentinel-Hub-1.0.0.jar`, and `YunqiSentinel-Velocity-1.0.0.jar`.

## Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Federation Hub API Reference](docs/API.md)
- [Platform Adapters & Extension SPI](docs/PLATFORM_ADAPTERS.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Privacy Commitment & Data Governance](PRIVACY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [License (MPL-2.0)](LICENSE)
