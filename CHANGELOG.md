# Changelog

All notable changes to **YunqiSentinel** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [1.1.0] - 2026-12-28

Out-of-the-box **Officially Signed Risk Intelligence (Pull-Only, Zero-Upload)** at `https://sentinel.yunqimc.cn`, **Rust Standalone Hub**, and **Legacy `/sentinel` Reverse-Proxy Path-Prefix Compatibility**.

### Added
- **Signed Risk Intelligence Feed Protocol (`YS-INTEL-FEED-V1`)**:
  - New DTOs `IntelFeedEntry` and `SignedIntelFeed` in `sentinel-api`, plus deterministic Ed25519 + RFC 8785 JCS signing/verification in `sentinel-crypto` (`IntelFeedCrypto`) and `sentinel-hub-rs` (`crypto::intel_feed`).
  - New public read-only endpoint `GET /api/v1/intel/feed` on both Rust Hub (`sentinel-hub-rs`) and Java Hub (`sentinel-hub`) with in-memory snapshot caching, `ETag` / `If-None-Match` (`304 Not Modified`), `Cache-Control: public, max-age=60`, strict `OFFLINE_LOCAL` exclusion, and immediate clearance on `REJECTED` / `OVERTURNED` verdicts.
- **Zero-Upload Pull-Only Client (`OfficialIntelClient` in `sentinel-client`)**:
  - Holds zero server keypairs, zero server key IDs, and zero secrets; issues strictly anonymous `GET` requests to only 4 minimal public routes (`/api/v1/health`, `/api/v1/intel/feed`, `/api/v1/audit/sth`, `/api/v1/audit/consistency`).
  - Verifies Ed25519 feed signatures, enforces HTTPS-only remote transport, supports explicit public-key pinning or HTTPS Trust-On-First-Use (`official-intel-trust-pin.json`), verifies RFC 9162 STH consistency (`official-intel-sth-pin.json`), defends against rollback/key-substitution/equivocation, caches verified feeds atomically on disk (`official-intel-cache.json`) for instant offline restarts, serves login lookups in lock-free O(1) RAM (`< 1 µs`, zero login network I/O), and applies exponential backoff on network outages.
- **Root Domain (`https://sentinel.yunqimc.cn`) & Legacy `/sentinel` Path-Prefix Compatibility**:
  - Rust Hub supports root deployments (`--public-url https://sentinel.yunqimc.cn`) alongside built-in `/sentinel/*` legacy compatibility and custom `--public-url` / `YS_BASE_PATH` prefixes, serving both prefix-stripped (`/api/v1/*`) and prefix-preserved (`/sentinel/api/v1/*`) requests, prefix-aware `/appeals` redirects, and verifying both v1.1.0 Hub-relative and legacy v1.0.0 prefixed Ed25519 request signatures.
  - `FederationClient` now signs canonical Hub-relative API paths (`/api/v1/...`) so `/ys join`, `/ys report`, and punishment sync work cleanly behind path-prefixed reverse proxies.
- **Paper & Velocity v1.1.0 Out-of-the-Box UX & Privacy Controls**:
  - Fresh installs enable pull-only `official-intel` (`https://sentinel.yunqimc.cn`, compatible with legacy `https://yunqimc.cn/sentinel` configs) with zero invite code, zero embedded secrets, and zero player/server uploads; `federation.enabled` remains `false` (`TIER_0_LOCAL_ONLY`).
  - One-time bilingual first-run privacy notice in console and to the first joining owner/admin (persisted across restarts).
  - Explicit owner confirmation (`confirm`) required when enabling `TIER_2` / `TIER_3` evidence upload via `/ys wizard tier`.
  - New admin commands `/ys intel <status|refresh|on|off|reset-pin>` (Paper) and `/ysproxy intel <status|refresh|on|off|reset-pin>` (Velocity), plus `updateCheckerEnabled` switch in `VelocityConfig` for 100% strictly offline mode.
  - Paper adds explicit `official-intel.direct-connection` opt-in setting (default `false`, strictly obeying JVM/system proxy settings without auto-fallback; when explicitly enabled by an administrator, scopes `HttpClient.Builder.NO_PROXY` strictly to `OfficialIntelClient` without mutating global JVM proxy state, preserving TLS, Ed25519 signature, STH verification, and all privacy boundaries, with full backward-compatible config constructors).
  - **Legacy Config Preservation & Self-Hosted Isolation**: Existing `v1.0.0` `config.yml` and `velocity-config.json` files omitting `official-intel` strictly keep it disabled (`false`); servers joined to custom/self-hosted Hubs automatically disable official intel and never phone home.
- **Rust Standalone Hub (`sentinel-hub-rs`) & Minimal Public Route Guide**:
  - Ultra-lightweight Rust Hub binary (`7.98 MiB`, `~8.9 MiB` idle VmRSS, `106 ms` startup) with 100% wire/crypto/schema/WebUI/data-dir parity.
  - Added bilingual [docs/PUBLIC_ROUTES.md](docs/PUBLIC_ROUTES.md) with the minimal 4-route public exposure checklist and Nginx reverse-proxy template.

---

## [1.0.0] - 2026-12-27

Initial open-source public release of **YunqiSentinel** under the **Mozilla Public License 2.0 (MPL-2.0)**.

### Added

#### Core Multi-Module Architecture (Pure Java 21)
- **`sentinel-api`**: Platform-agnostic DTO records, governance enums (`ConsentTier`, `WantedLevel`, `IdentityNamespace`, `ForensicAction`, `IpCategory`), `SentinelGson`, and `PlatformAdapter` SPI with zero Bukkit/Paper/Velocity dependencies.
- **`sentinel-crypto`**: Pure Java 21 JCA cryptographic foundation (zero external native crypto dependencies):
  - RFC 8032 **Ed25519** server & hub identities with deterministic key-ID fingerprints and Proof-of-Possession registration (`YS-REGISTER-V1`).
  - Encrypted private keys at rest via **PBKDF2-HMAC-SHA256** (`210,000` iterations) + **AES-256-GCM** with AAD binding, atomic `0600` writes, and explicit memory zeroization.
  - **RFC 8785 JCS** (`CanonicalJson`) deterministic JSON canonicalization across all signed payloads.
  - 4-stage DoS-safe anti-replay guard (`RequestSigner` + `ReplayGuard`: `±60s` clock window, constant-time body SHA-256 verification, Ed25519 signature check, post-auth bounded `100,000`-entry replay cache).
  - Tamper-evident `EvidenceBundleCrypto` binding artifacts under **RFC 9162** Merkle roots and per-server hash chains.
  - Append-only **RFC 9162 Merkle Transparency Audit Log** (`MerkleAuditLog`) with Signed Tree Heads (STH), `O(log n)` inclusion proofs, append-only consistency proofs, and independent witness co-signatures (`YS-STH-WITNESS-V1`).
  - `IpPseudonymizer` with domain-separated **HMAC-SHA256** tokens, automatic 30-day epoch rotation, and in-memory crypto-shredding of retired keys.
- **`sentinel-ipdb`**: Lock-free immutable dual-stack **IPv4/IPv6 CIDR + ASN** index with embedded offline seed, asynchronous `OpenFeedCatalog` refresh (96,890+ live global ranges), and `BuiltInAsnRegistry` recognizing CN game accelerators (NetEase UU, XunYou, etc.), mobile CGNAT, campus networks, and cloud relays.
- **`sentinel-forensics`**: Ultra-lightweight local forensic engine engineered for zero tick-thread stalls:
  - Fixed `65,536 × 32B` (`2.0 MiB`) lock-free Vyukov MPSC `ForensicRingBuffer` with `1,024`-slot high-priority bypass reserve.
  - `CausalTaintTracker` attributing TNT chains, pistons, dispensers, and modded FakePlayers / Create contraptions back to root players.
  - `ForensicBypassPolicy` preserving containers, high-value blocks, explosions, TNT, admin commands, and cross-claim events without coalescing, alongside `BurstCoalescer` (`5s` window / `64`-block AABB folding + spawn-storm protection).
  - Crash-safe `ForensicWal`, atomic **Zstd-3 columnar `.yqseg`** immutable segment codec, SQLite `catalog.db` with `64×64` SuperChunk `1024`-bit actor Bloom filters, and `O(1)` retention purge (`Files.delete()`).
- **`sentinel-risk`**: Anti-weaponization risk and governance engine:
  - Decoupled Trust (`T`) & Dynamic Risk (`R`) `RiskScoringEngine` with exponential time decay and per-operator-cluster impact cap (`M_cap = 26`, `tau = 45`, hard ceiling `L2_CAUTION` / `R_fed <= 43.9` for any uncorroborated single cluster).
  - `BanEvasionCorrelator` capping network similarity (`S_net <= 35`) with cardinality and ASN dampening (CN accelerators `0.10`, cloud relays `0.12`, CGNAT `0.25`) and hard `autoBanAllowed == false` enforcement.
  - `CredibilityGovernanceEngine` implementing anchored EigenTrust (`alpha = 0.20`), 30-day new-server maturity ramp, 10-minute burst logarithmic compression, quadratic Beta-Binomial reviewer weights, mandatory conflict-of-interest recusal, and the **Rogue-Owner Circuit Breaker** (tamper revocation `0.0x`, overturn-rate > 20% downgrade).
  - `AdminAbuseDetector` with benign moderation exclusion and opt-in **Experimental Emergency Brake** (`enabled: false` by default).
- **`sentinel-client`**: Pure Java 21 `HttpClient` federation client with fail-closed `ConsentTier` (`0..3`) pre-flight gates, non-federatable `OFFLINE_LOCAL` guard, local `EgressTransparencyLogger` (`egress-audit.jsonl` with recursive secret scrubbing), `OfflineSpoolQueue`, `SthPinStore` anti-equivocation verification, and non-blocking `UpdateChecker`.
- **`sentinel-hub`**: Self-hosted **Javalin 6.7** REST + SSE Federation Hub with zero-ops SQLite WAL default, optional PostgreSQL 17 (`HikariCP`) backend, SHA-256-hashed RBAC tokens, automatic `ESCALATED_STEWARD` routing for privileged targets, `403 Forbidden` server-side COI recusal, public self-service player appeals (`POST /api/v1/appeals`), and embedded `/webui` static serving.
- **`sentinel-paper`**: **Paper 1.21.x / Purpur / Folia** (`folia-supported: true`) server plugin featuring:
  - Zero-mod native inventory GUIs (`/report`, `/ys`), `/report here` screenshot-free 15–30 day spatial investigation, and `/report appeal`.
  - One-line Hub onboarding (`/ys join`), full node diagnostics (`/ys doctor`), Soft Quarantine (`/ys quarantine`), safe synthetic anomaly drills (`/ys simulate`), and bilingual `zh_CN` / `en_US` messaging using MiniMessage `Placeholder.unparsed(...)`.
- **`sentinel-velocity`**: **Velocity 3.4+** proxy edge plugin (`/ysproxy`) for pre-login dual-stack IP and federated risk screening.
- **`webui`**: Embedded **React 19 + TypeScript 5.8 + Vite 6** operations workbench (Overview, Reports, Appeals, Nodes, Player Risk, IP Intelligence, Merkle Audit Log) with SSE live feed, `light-dark()` theming, and bilingual Chinese/English UI.

#### Deployment, Tooling & Documentation
- Multi-stage non-root `docker/Dockerfile` (UID `10001`, `cap_drop: [ALL]`, `no-new-privileges:true`) and `docker/docker-compose.yml` (SQLite WAL default + optional `--profile postgres` PostgreSQL 17).
- One-command Hub bootstrap scripts for Linux/macOS (`scripts/install-hub.sh`, with optional `--install-systemd`) and Windows (`scripts/install-hub.ps1`).
- GitHub Actions CI & Release pipeline (`.github/workflows/ci.yml`) covering WebUI typecheck/build, full Gradle verification & JAR packaging with embedded WebUI verification, SHA-256 manifest generation, Docker Compose & Buildx validation, and automated tag releases.
- Full technical & governance documentation: `README.md`, `README_EN.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/PLATFORM_ADAPTERS.md`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and bilingual GitHub Issue/PR forms.

### Security & Privacy Guarantees
- **Fail-closed privacy:** Defaults to `TIER_0_LOCAL_ONLY` with zero outbound network traffic; zero collection of private chat, plugin lists, HWIDs, or raw IP addresses.
- **Equal auditing for privileged actors:** `anomaly-monitor.audit-privileged-actors: true` by default; reports against privileged/affiliated targets escalate to independent stewards with strict `403` recusal enforcement.
- **Anti-equivocation & tamper resistance:** Member nodes pin verified Hub STHs (`sth-pin.json`) and verify RFC 9162 consistency proofs on sync; tampered evidence bundles immediately slash submitting nodes (`0.0x`).
- **100% local server autonomy:** Member servers locally map Wanted Levels `L0`–`L5` to chosen enforcement actions; cross-server punishment syncs render as transparent advisories rather than forced kicks.

### Verified Benchmarks & Quality Metrics
- **Forensic storage footprint (`.yqseg`):** `0.562 B / logical event` (`274 KiB` total for `500,000` mixed block/container/explosion/burst events with Zstd-3 columnar encoding + burst coalescing).
- **30-day spatial forensic query:** `9.0 ms` (64×64 SuperChunk Bloom filter + SQLite segment catalog).
- **O(1) retention purge:** `1.18 ms` (atomic `Files.delete()`, zero database `VACUUM` stalls).
- **Offline dual-stack IPv4/IPv6 lookup:** `1.39 µs / lookup` across `96,890` live global open-feed ranges.
- **Automated test suite:** `257` JUnit 5 tests passing (`0` failures, `0` skipped) across all 9 Gradle modules (`sentinel-api`: 3, `sentinel-crypto`: 34, `sentinel-ipdb`: 25, `sentinel-forensics`: 28, `sentinel-risk`: 46, `sentinel-client`: 23, `sentinel-hub`: 19, `sentinel-paper`: 60, `sentinel-velocity`: 19).
- **End-to-end verification:** Verified live on Paper `1.21.11` + self-hosted Hub + embedded WebUI across `/ys join`, `/report`, `/ys punish`, `/ys simulate`, peer review voting, public appeal overturn, and RFC 9162 STH consistency verification.

### Release Artifacts (`dist/`)
- `YunqiSentinel-Paper-1.0.0.jar` — Paper 1.21.x / Purpur / Folia standalone plugin (`21,489,881` bytes)
- `YunqiSentinel-Hub-1.0.0.jar` — Self-hosted Federation Hub with embedded React WebUI (`22,518,235` bytes)
- `YunqiSentinel-Velocity-1.0.0.jar` — Velocity 3.4+ proxy edge plugin (`385,161` bytes)
- `SHA256SUMS.txt` — SHA-256 verification manifest for all release JARs

---

[Unreleased]: https://github.com/abc123669/YunqiSentinel/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/abc123669/YunqiSentinel/releases/tag/v1.0.0
