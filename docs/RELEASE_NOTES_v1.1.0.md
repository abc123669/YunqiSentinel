# YunqiSentinel v1.1.0 — 开箱即用官方签名风险情报 & 超轻量 Rust Hub

<p align="center">
  <strong><a href="#简体中文--v110-更新说明与部署指南">简体中文</a></strong> &nbsp;·&nbsp;
  <strong><a href="#english--v110-release-notes--deployment-guide">English</a></strong> &nbsp;·&nbsp;
  <a href="PUBLIC_ROUTES.md">公网最小路由清单 / Minimal Public Routes</a> &nbsp;·&nbsp;
  <a href="../CHANGELOG.md">Changelog</a>
</p>

---

## 简体中文 · v1.1.0 更新说明与部署指南

### 1. 本次核心升级

- **新服开箱安全接收官方签名风险情报（零邀请码 · 零秘密 · 零上传）**：
  - 新安装的 Paper / Folia / Velocity 插件默认启用 `official-intel` 只读拉取模式，直连 `https://sentinel.yunqimc.cn` 根地址（同时兼容旧路径 `https://yunqimc.cn/sentinel`），无需邀请码、不内置任何密钥或令牌。
  - 官方 Hub 新增 `GET /api/v1/intel/feed`（`YS-INTEL-FEED-V1` Ed25519 整包签名 + RFC 8785 JCS + `ETag`/`304`），客户端严格校验 Hub 签名与 RFC 9162 STH 防分叉证明，首次 HTTPS 验签后本地固定公钥（`official-intel-trust-pin.json`）。
  - 玩家登录风险匹配 **100% 在本服内存中完成（`< 1 µs`）**，绝不向官方发送玩家 UUID、用户名、IP 或服务器标识；所有出站 `GET` 均可由 `egress-audit.jsonl` 逐笔审计。
- **首次告知与明确同意边界**：
  - 首次启动控制台与首位管理员入服自动展示一次清晰隐私告知与一键关闭入口（`/ys intel off` / `/ysproxy intel off`）。
  - 证据上报默认严格关闭（`federation.enabled: false`，`TIER_0_LOCAL_ONLY`），通过 `/ys wizard tier TIER_2_VERIFIED_EVIDENCE` 切换上报层级时须显式二次确认 `confirm`。
- **旧配置保留 · 自建绝不回连 · 全关完全离线 · 断网不拖服**：
  - 从 `v1.0.0` 升级且旧 `config.yml` / `velocity-config.json` 未包含 `official-intel` 时，自动保持关闭，绝不静默联网。
  - 接入任何自建联邦 Hub 时自动关闭官方情报，绝不回连 `sentinel.yunqimc.cn` / `yunqimc.cn`。
  - 关闭 `official-intel`、`federation`、`ipdb.auto-refresh`、`update-checker` 后 **0 外发请求**。
  - 已验签情报原子落盘缓存（`official-intel-cache.json`），断网或重连失败时快速失败并指数退避，零主线程卡顿。
  - Paper 新增 `official-intel.direct-connection` 显式配置（默认 `false` 严格遵守 JVM/系统代理、不自动降级；仅管理员显式设为 `true` 时为官方只读客户端 `HttpClient` 使用 `NO_PROXY`，绝不修改全局代理属性，完整保留 TLS、Ed25519 验签、STH 校验与零上传边界）。
- **Rust 原生联邦 Hub 与根域名 / `/sentinel` 旧路径端到端兼容**：
  - 原生 Rust Hub（`8.0 MiB` 单文件、内置 React 19 WebUI、空载仅 **`8.9 MiB` RSS**，较 Java 默认降 **16.7×**）默认推荐 `--public-url https://sentinel.yunqimc.cn` 根地址部署，并内置 `/sentinel/*` 旧路径兼容路由与签名校验（兼容反代去前缀与保留前缀两种模式），同时修复 `FederationClient` 在路径前缀反代下的 Ed25519 请求签名路径。
  - 仅需在 Nginx 放行 **4 条只读 `GET` 接口** 即可对外提供官方签名情报（详见 [docs/PUBLIC_ROUTES.md](PUBLIC_ROUTES.md)）。

### 2. 可发布产物清单（`dist/`）

| 产物文件名 | 体积 | 适用场景 |
| :--- | :--- | :--- |
| `YunqiSentinel-Paper-1.1.0.jar` | `20.6 MiB` (`21,553,357 B`) | Paper `1.21.1–1.21.11` / Purpur / Folia 游戏服插件（开箱即用） |
| `YunqiSentinel-Velocity-1.1.0.jar` | `417 KiB` (`427,193 B`) | Velocity `3.4+` 代理边缘防护插件（开箱即用） |
| `yunqisentinel-hub-1.1.0-linux-x86_64` | `7.98 MiB` (`8,364,520 B`) | Rust 原生超轻量联邦 Hub（Linux x86_64，推荐 1GB VPS，内置 WebUI） |
| `YunqiSentinel-Hub-1.1.0.jar` | `21.5 MiB` (`22,531,019 B`) | Java 跨平台单 JAR 联邦 Hub（内置 WebUI，与 Rust Hub 数据目录 100% 互通） |
| `SHA256SUMS.txt` | `392 B` | 全部 4 个可发布产物的 SHA-256 校验清单 |

---

## English · v1.1.0 Release Notes & Deployment Guide

### 1. Highlights

- **Out-of-the-Box Officially Signed Risk Intelligence (No Invite Code · No Secrets · Zero Uploads)**:
  - Fresh Paper/Folia and Velocity installs enable pull-only `official-intel` targeting the root URL `https://sentinel.yunqimc.cn` (while remaining compatible with legacy `https://yunqimc.cn/sentinel` configs).
  - Hubs expose `GET /api/v1/intel/feed` signed with Ed25519 (`YS-INTEL-FEED-V1`) over RFC 8785 Canonical JSON with `ETag` / `304 Not Modified` caching.
  - Clients verify feed signatures + RFC 9162 STH consistency proofs, pin the Hub public key via HTTPS TOFU (`official-intel-trust-pin.json`) or explicit config, and serve player login checks in O(1) RAM (`< 1 µs`) with **zero player UUIDs, IPs, or server metadata uploaded**.
- **First-Run Notice & Explicit Upload Consent**:
  - One-time bilingual privacy notice on first boot and to the first joining owner/admin, with instant opt-out (`/ys intel off` / `/ysproxy intel off`).
  - Evidence reporting stays OFF (`federation.enabled: false`, `TIER_0_LOCAL_ONLY`) and requires explicit owner confirmation (`/ys join` or `/ys wizard tier TIER_2_VERIFIED_EVIDENCE confirm`).
- **Legacy Preservation, Self-Hosted Isolation, Strictly Offline & Outage Resilience**:
  - Legacy `v1.0.0` configs missing `official-intel` preserve `enabled: false`.
  - Self-hosted federation deployments automatically disable official intel (never phone home).
  - Disabling all network switches guarantees zero outbound requests; verified disk cache + tight timeouts + exponential backoff prevent server lag during outages.
  - Paper adds explicit `official-intel.direct-connection` (default `false`, strictly obeying JVM/system proxies with no auto-fallback; only when explicitly enabled by an administrator does `OfficialIntelClient` use `HttpClient.Builder.NO_PROXY` without mutating global JVM proxy state, keeping TLS, Ed25519, STH, and privacy boundaries intact).
- **Rust Standalone Hub & Root Domain + Legacy `/sentinel` Path Parity**:
  - Native Rust Hub (`7.98 MiB`, `~8.9 MiB` idle RSS, `106 ms` startup) serves root `--public-url https://sentinel.yunqimc.cn` cleanly while keeping built-in `/sentinel/*` legacy path compatibility under both prefix-stripping and prefix-preserving proxies, and `FederationClient` now signs Hub-relative `/api/v1/...` paths cleanly.
  - Only **4 read-only `GET` endpoints** are required on the public reverse proxy (see [docs/PUBLIC_ROUTES.md](PUBLIC_ROUTES.md)).

### 2. Releasable Artifacts (`dist/`)

| Artifact | Size | Target |
| :--- | :--- | :--- |
| `YunqiSentinel-Paper-1.1.0.jar` | `20.6 MiB` (`21,553,357 B`) | Paper `1.21.1–1.21.11` / Purpur / Folia plugin |
| `YunqiSentinel-Velocity-1.1.0.jar` | `417 KiB` (`427,193 B`) | Velocity `3.4+` edge proxy plugin |
| `yunqisentinel-hub-1.1.0-linux-x86_64` | `7.98 MiB` (`8,364,520 B`) | Rust standalone Hub (Linux x86_64, embedded WebUI) |
| `YunqiSentinel-Hub-1.1.0.jar` | `21.5 MiB` (`22,531,019 B`) | Java cross-platform standalone Hub (embedded WebUI) |
| `SHA256SUMS.txt` | `392 B` | SHA-256 verification manifest |
