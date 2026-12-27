# Contributing to YunqiSentinel

Thank you for helping build an open, cryptographically verifiable, zero-trust Minecraft security ecosystem.

---

## 1. License & Legal Terms (MPL-2.0)

YunqiSentinel is licensed under the **Mozilla Public License Version 2.0** ([LICENSE](LICENSE)).

- **File-level copyleft:** Modifications to existing YunqiSentinel source files must be shared under MPL-2.0.
- **Commercial & Larger Work friendly:** Under MPL-2.0 Section 3.3, server networks may run YunqiSentinel alongside proprietary plugins or combine it into a Larger Work without relicensing their own separate files.
- **Contributor representation:** By submitting a pull request, you confirm that your contribution is your original work (or you have the rights to grant it) under MPL-2.0 Section 2.5.
- New Java/TypeScript source files should retain clean MPL-2.0 compatibility (file-level header optional where covered by root `LICENSE`).

---

## 2. Multi-Module Architecture Overview

```text
YunqiSentinel/
├── sentinel-api/         # Pure Java 21 DTO records, enums, SentinelGson, PlatformAdapter SPI
├── sentinel-crypto/      # Ed25519, RFC 8785 JCS, RequestSigner, ReplayGuard, MerkleAuditLog, IpPseudonymizer
├── sentinel-ipdb/        # Lock-free dual-stack IPv4/IPv6 CIDR + ASN trie, OpenFeedCatalog, BuiltInAsnRegistry
├── sentinel-forensics/   # 32B ring buffer, CausalTaintTracker, BurstCoalescer, .yqseg Zstd-3 codec, catalog.db
├── sentinel-risk/        # RiskScoringEngine, BanEvasionCorrelator, CredibilityGovernanceEngine, AdminAbuseDetector
├── sentinel-client/      # Java 21 HttpClient, ConsentTier gate, EgressTransparencyLogger, OfflineSpoolQueue, SthPinStore
├── sentinel-hub/         # Javalin 6.7 REST + SSE Hub, SQLite WAL / PostgreSQL HikariCP, embedded WebUI JAR
├── sentinel-paper/       # Paper 1.21.x & Folia-compatible Minecraft server plugin
├── sentinel-velocity/    # Velocity 3.4+ proxy edge plugin
├── webui/                # React 19 + TypeScript 5.8 + Vite 6 operations workbench
├── docker/               # Multi-stage Dockerfile & docker-compose.yml (SQLite + optional PostgreSQL)
├── scripts/              # One-command install-hub.sh & install-hub.ps1 Hub bootstrappers
└── docs/                 # ARCHITECTURE.md, API.md, PLATFORM_ADAPTERS.md
```

---

## 3. Local Development Environment

### Prerequisites
- **JDK 21 LTS** (Eclipse Temurin 21 recommended; Gradle enforces Java 21 toolchain & `--release 21`)
- **Node.js 24+** and **pnpm 10+** (for `webui/`)
- **Docker** (optional, for verifying `docker/Dockerfile` and `docker/docker-compose.yml`)

### Common Commands

```bash
# Run all unit & integration tests across every Java module
./gradlew test

# Full verification (compile + tests + checks)
./gradlew check

# Run targeted tests for a single module
./gradlew :sentinel-crypto:test
./gradlew :sentinel-forensics:test
./gradlew :sentinel-risk:test
./gradlew :sentinel-hub:test

# Build the React/TS WebUI (outputs to webui/dist/)
pnpm --dir webui install --frozen-lockfile
pnpm --dir webui build

# Package all three distributable single-JAR artifacts into dist/
# (Build webui first so :sentinel-hub:processResources embeds webui/dist!)
./gradlew packageRelease
```

On Windows PowerShell, use `.\gradlew.bat` in place of `./gradlew`.

For live WebUI development against a local Hub:
```bash
# Terminal 1: start local Hub on port 8787 (matching webui/vite.config.ts dev proxy)
java -jar dist/YunqiSentinel-Hub-1.0.0.jar --data-dir ./dev-hub-data --port 8787 --no-ip-refresh

# Terminal 2: start Vite dev server (http://localhost:5173)
pnpm --dir webui dev
```

---

## 4. Engineering & Code Quality Standards

### Strict Module Boundaries
- **Zero platform leakage:** `sentinel-api`, `sentinel-crypto`, `sentinel-ipdb`, `sentinel-forensics`, `sentinel-risk`, and `sentinel-client` MUST NEVER import Bukkit, Paper, Velocity, Fabric, or NeoForge classes. All platform integration flows through `PlatformAdapter` and shared DTOs in `sentinel-api`.
- **Pure JDK 21 crypto:** Keep `sentinel-crypto` free of BouncyCastle or native crypto dependencies. Use `java.security` / `javax.crypto` directly.
- **No JNI relocation breakage:** Do not relocate `org.sqlite` or `com.github.luben.zstd` in Shadow JAR configs; their JNI native loaders require exact package paths.

### Performance & Concurrency Invariants
- **Tick-thread discipline (`sentinel-forensics`, `sentinel-paper`):** Hot-path event ingestion must stay lock-free and allocation-minimal (`ForensicRingBuffer`). Never perform SQLite, `.yqseg`, or HTTP I/O on a server/region tick thread.
- **Folia compatibility:** In `sentinel-paper`, schedule tasks strictly via Paper's `AsyncScheduler`, `GlobalRegionScheduler`, `RegionScheduler`, and `EntityScheduler` (`folia-supported: true`). Never use legacy `BukkitScheduler` assumptions.
- **Paper 1.21.x safety:** Avoid deprecated `PlayerLoginEvent` (use `AsyncPlayerPreLoginEvent` + `PlayerJoinEvent`); use `org.bukkit.event.block.TNTPrimeEvent`; check `ExplosionResult` to ignore Wind Charges; cancel both `InventoryClickEvent` and `InventoryDragEvent` on custom GUIs; bind untrusted strings in MiniMessage with `Placeholder.unparsed(...)`.

### Security & Privacy Invariants (Non-Negotiable)
Changes that weaken any of the following will be rejected:
1. `ConsentTier.TIER_0_LOCAL_ONLY` guarantees **zero outbound network traffic**.
2. Raw IP addresses must **never** be transmitted to or stored by the Federation Hub.
3. `IdentityNamespace.OFFLINE_LOCAL` accounts must **never** receive or alter federated risk scores.
4. A single uncorroborated operator cluster must remain mathematically capped at **`WantedLevel.L2_CAUTION`**.
5. Probabilistic ban-evasion correlation must **never** enable automatic IP bans (`autoBanAllowed == false` unless `exactHardLink == true`).
6. Conflict-of-interest recusal on report voting and appeal resolution must remain enforced server-side in `HubGovernanceService`.
7. Experimental Emergency Brake must stay `enabled: false` by default.

### Java & TypeScript Style
- Compiler flags: UTF-8, Java 21 `--release 21`, `-Xlint:deprecation`, `-parameters`. Fix new deprecation warnings before opening a PR.
- Prefer immutable Java `record`s for DTOs and value objects, explicit null/bounds validation in compact constructors, and deterministic injected `Clock` instances for time-sensitive tests.
- In `webui/`, keep `tsc --noEmit` clean, use semantic HTML (`<dialog>` with `showModal()`, responsive container-query `<table>`), respect `light-dark()` theming, and use `tabular-nums` for scores, hashes, and timestamps.

---

## 5. Pull Request Workflow

1. Fork the repository and branch from `main` using a descriptive name (`feat/fabric-adapter`, `fix/replay-guard-prune`, `docs/api-sse-examples`).
2. Keep commits focused; Conventional Commits (`feat:`, `fix:`, `perf:`, `security:`, `docs:`, `ci:`, `test:`) are appreciated.
3. Add or update JUnit 5 tests covering both happy paths and adversarial/edge cases.
4. Run the full verification pipeline locally before requesting review:
   ```bash
   pnpm --dir webui build
   ./gradlew check packageRelease --no-daemon
   ```
5. In your PR description, summarize **what changed**, **why**, and **how you verified it** (including any benchmark or E2E results for performance/protocol changes).
