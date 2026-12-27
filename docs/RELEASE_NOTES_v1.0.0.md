# YunqiSentinel v1.0.0 — 开源首发 · Initial Public Release

<p align="center">
  <strong><a href="#简体中文--30-秒下载与安装指南">简体中文（30 秒安装）</a></strong> &nbsp;·&nbsp;
  <strong><a href="#english--30-second-download--install-guide">English (30s Install)</a></strong> &nbsp;·&nbsp;
  <a href="https://github.com/abc123669/YunqiSentinel">Repository / 项目主页</a> &nbsp;·&nbsp;
  <a href="https://github.com/abc123669/YunqiSentinel/blob/main/CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/abc123669/YunqiSentinel/main/docs/assets/demo-webui.gif" alt="YunqiSentinel v1.0.0 Self-Hosted Hub Live Control Plane" width="90%" />
</p>

---

## 简体中文 · 30 秒下载与安装指南

**YunqiSentinel（云栖哨兵）** 是面向 Minecraft 服务器的纯 Java 21 开源安全取证、全球离线双栈 IP 情报与密码学联邦治理平台（MPL-2.0）。单服零外部依赖即可离线运行，也支持自建多服联合审核中心。

### 1. 我该下载哪个文件？

| 发行文件 | 体积 | 谁需要下载？ |
| :--- | :--- | :--- |
| **`YunqiSentinel-Paper-1.0.0.jar`** | `20.5 MB` | **绝大多数服主只需下载这一个！** 适用于 Paper `1.21.1–1.21.11` / Purpur / Folia，直接丢进 `plugins/` 即可离线使用全部本地取证与 IP 情报能力。 |
| **`YunqiSentinel-Hub-1.0.0.jar`** | `21.5 MB` | *可选* — 仅当你希望自建多服联防中心（内置 SQLite WAL 与 React 19 WebUI 控制台）时下载。 |
| **`YunqiSentinel-Velocity-1.0.0.jar`** | `376 KB` | *可选* — 仅当你使用 Velocity `3.4+` 群组代理，希望在进服前拦截高危代理/风险账号时放入代理 `plugins/`。 |
| **`SHA256SUMS.txt`** | `290 B` | 全部发行 JAR 的 SHA-256 完整性校验清单。 |

### 2. 单服 30 秒极速安装（零数据库 · 零 API Key · 零外发）

1. 将 **`YunqiSentinel-Paper-1.0.0.jar`** 放入服务器 `plugins/` 目录。
2. 确保运行环境为 **Java 21+** 并启动服务器。
   - 插件默认以 **`TIER_0_LOCAL_ONLY`** 离线自治模式启动，**不会向外部发送任何数据包**，无需 MySQL、Redis 或付费 API Key。
3. 在游戏内或控制台输入 **`/ys doctor`** 确认状态正常即可投入使用：
   - 玩家被拆家后，随时站在现场输入 **`/report here`**，无需截图，`9–16 ms` 查出 15–30 天内嫌疑人并一键提交签名取证包。
   - 管理员输入 **`/ys`** 打开图形化控制中心，或使用 `/ys inspect`、`/ys ip <地址>`、`/ys quarantine <玩家>`。

### 3. 可选：3 步搭建自托管联邦 Hub 并一键接入

```bash
# 步骤 1：在任意 Java 21+ 主机初始化并启动联邦 Hub（自动生成 bootstrap-credentials.txt）
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --data-dir ./hub-data --port 18080
```

> 也支持直接运行仓库内的 `./scripts/install-hub.sh`（Linux/macOS）、`.\scripts\install-hub.ps1`（Windows）或 `docker compose -f docker/docker-compose.yml up -d`。

- **步骤 2**：浏览器打开 `http://你的服务器IP:18080/`，使用 `hub-data/bootstrap-credentials.txt` 中的 Owner 令牌登录内置 WebUI。
- **步骤 3**：复制初始化输出中的一次性邀请命令，在 Paper 控制台执行一行即完成注册、固定公钥与 STH：

```text
/ys join https://hub.example.com ys_join_<一次性邀请令牌>
```

### 4. v1.0.0 核心亮点与安全边界

- **极低开销无损取证（`.yqseg`）**：所有容器、高价值方块、TNT/爆炸、告示牌、管理指令、`/fill`/`/clone` 与正常人为破坏保持 **100% 单格无损**；机械动力等高频自动化采用无损归属突发折叠。`500,000` 混合事件实测仅占 **`274–279 KiB`**（`~0.56–0.57 B/逻辑事件`），30 天空间检索 **`9–16 ms`**，过期清理 **`1.2–8.8 ms`**（O(1) 删段零 `VACUUM`），Paper `1.21.11-133` 实测空载 MSPT `0.2 ms`。
- **全球双栈离线 IP 情报（零 API Key）**：内置 12 个开源实时情报源（**`96,890`** 实测网段，可选叠加 **`584,848`** 条 `iptoasn_combined`），查询耗时 **`1.39 µs`**；内置网易 UU、迅游、阿里云/腾讯云/华为云中转与三大运营商高 NAT CGNAT 权重衰减保护（`0.10×–0.25×`），**严禁盲目自动封 IP**。
- **抗单服滥权与跨服误封**：硬性单集群风险上限（`M_cap = 26`），单服最高仅能将风险推至 `L2_CAUTION`，他服处罚绝不在本服强制自动封禁；OP/管理员同等受审，原集群对自身案件强制 `HTTP 403` 回避；玩家凭公开申诉凭证可自助翻案归零。
- **实验性紧急熔断默认关闭**：`emergency-brake.enabled` 默认 `false`，仅监测留证、不干扰正常管理；需要拦截严重 TNT / `Mannequin` NPC 刷实体风暴时可通过 `/ys brake on` 主动开启。
- **零私聊 · 零插件扫描 · 可验证出站**：不采集私聊（自动过滤 37+ 私聊/登录指令）、不扫描插件/JAR/`server.properties`、IP 仅以 30 天轮换 `HMAC-SHA256` 伪匿名化处理，支持 `egress-audit.jsonl` 本地逐笔审计。

### 5. 平台支持范围（如实标注）

- **v1.0.0 已实测交付**：Paper `1.21.1–1.21.11`（含 `1.21.9–1.21.11` 原生 `MANNEQUIN`）、Purpur `1.21.x`、Folia `1.21.x`、Velocity `3.4+`、Floodgate/Geyser 基岩 UUID、Citizens NPC、LuckPerms、原版 `/fill` & `/clone`、混合 Bukkit 事件端 Create 机械动力 Deployer/FakePlayer/Item Vault。
- **后续 v1.1+ 规划**：原生 Fabric / NeoForge / Forge 模组适配器（含无 Bukkit 事件的 NMS 移动结构）、WorldEdit / FAWE 原生 `Extent` 钩子。

---

## English · 30-Second Download & Install Guide

**YunqiSentinel** is a pure Java 21 open-source Minecraft forensics, offline dual-stack IP intelligence, and cryptographic federation platform (MPL-2.0). Run standalone in a single plugin JAR with zero external dependencies, or connect to a self-hosted Federation Hub with an embedded React 19 control plane.

### 1. Which File Should I Download?

| Release Asset | Size | Who Needs It? |
| :--- | :--- | :--- |
| **`YunqiSentinel-Paper-1.0.0.jar`** | `20.5 MB` | **Start here!** Drop into `plugins/` on Paper `1.21.1–1.21.11`, Purpur, or Folia for full standalone forensics & offline IP intelligence. |
| **`YunqiSentinel-Hub-1.0.0.jar`** | `21.5 MB` | *Optional* — Download only if you want to self-host a multi-server Federation Hub (bundles SQLite WAL + React 19 WebUI). |
| **`YunqiSentinel-Velocity-1.0.0.jar`** | `376 KB` | *Optional* — Drop into Velocity `3.4+` `plugins/` for pre-login dual-stack IP & risk screening. |
| **`SHA256SUMS.txt`** | `290 B` | SHA-256 verification checksums for all three release JARs. |

### 2. Standalone Server Install in 30 Seconds (Zero DB · Zero API Keys · Zero Egress)

1. Place **`YunqiSentinel-Paper-1.0.0.jar`** into your server's `plugins/` folder.
2. Start the server with **Java 21+**.
   - Defaults to **`TIER_0_LOCAL_ONLY`** (zero outbound network traffic; zero MySQL, Redis, or external API keys required).
3. Run **`/ys doctor`** from console or in-game to confirm everything is green:
   - Players who discover grief weeks later simply stand at the scene and run **`/report here`** — no screenshots required; local `.yqseg` lookup finds suspects in `9–16 ms` and submits an `Ed25519`-signed bundle via a native chest GUI.
   - Staff run **`/ys`** for the Control Center GUI, `/ys inspect`, `/ys ip <addr>`, or `/ys quarantine <player>`.

### 3. Optional: Self-Host a Federation Hub & Join in 1 Line

```bash
# Step 1: Initialize & start the Hub on any Java 21+ host (generates bootstrap-credentials.txt)
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --data-dir ./hub-data --port 18080
```

> Prefer scripts or containers? Use `./scripts/install-hub.sh` (Linux/macOS), `.\scripts\install-hub.ps1` (Windows), or `docker compose -f docker/docker-compose.yml up -d`.

- **Step 2**: Open `http://<your-host>:18080/` and sign in with the Owner token from `hub-data/bootstrap-credentials.txt`.
- **Step 3**: Paste the generated one-time join command into your Paper console:

```text
/ys join https://hub.example.com ys_join_<single_use_token>
```

### 4. v1.0.0 Highlights & Hard Safety Guarantees

- **Ultra-Compact Lossless Forensics (`.yqseg`)**: 100% lossless single-block precision for containers, high-value blocks, TNT/explosions, signs, admin commands, `/fill`/`/clone`, and normal human edits, paired with lossless-attribution burst folding for high-frequency automation. Verified `500,000`-event mixed workload fits in **`274–279 KiB`** (`~0.56–0.57 B/logical event`), **`9–16 ms`** 30-day spatial queries, **`1.2–8.8 ms`** O(1) retention purge, and `0.2 ms` idle MSPT on live Paper `1.21.11-133`.
- **Zero-API Global Dual-Stack IPDB**: **12 live open feeds** (`96,890` live ranges; plus opt-in `584,848`-range `iptoasn_combined`), **`1.39 µs`** avg lookup, built-in dampening (`0.10×–0.25×`) for CN game accelerators (NetEase UU, XunYou), cloud relays, and mobile CGNAT, and **hard-disabled blind IP auto-bans**.
- **Anti-Weaponization Governance**: Per-cluster cap (`M_cap = 26`) prevents any single rogue operator from pushing a player past `L2_CAUTION`; foreign servers never force bans on your server; privileged actors are audited equally with `HTTP 403` same-cluster recusal; players can appeal via public Appeal Tokens (`OVERTURN` resets to `L0_CLEAN`).
- **Opt-In Emergency Brake (OFF by Default)**: `emergency-brake.enabled` ships as `false`. Opt in via `/ys brake on` to halt active TNT / `Mannequin` NPC lag storms with Soft Quarantine.
- **Verifiable Privacy & Cryptography**: Pure Java 21 `Ed25519` + RFC 8785 JCS + RFC 9162 Merkle Audit Log; zero private chat capture (37+ commands filtered), zero plugin/JAR/`server.properties` scanning, 30-day rotating `HMAC-SHA256` IP tokens with RAM zeroization, and optional local `egress-audit.jsonl`.

### 5. Verified Compatibility

- **Shipped & Verified in v1.0.0**: Paper `1.21.1–1.21.11` (incl. native `1.21.9–1.21.11` `MANNEQUIN`), Purpur `1.21.x`, Folia `1.21.x`, Velocity `3.4+`, Floodgate/Geyser Bedrock UUIDs, Citizens NPC metadata, LuckPerms, vanilla `/fill` & `/clone`, and Create Deployers/FakePlayers/Item Vaults on hybrid Bukkit-event servers.
- **Planned for v1.1+**: Native Fabric / NeoForge / Forge mod adapters (incl. NMS moving contraptions without Bukkit events) and native WorldEdit / FAWE `Extent` hook.

---

## SHA-256 Checksums · 完整性校验

请下载本 Release 附件中的 **`SHA256SUMS.txt`** 并与发行 JAR 放在同一目录中执行校验（CI 发布流水线自动生成对应构件的准确摘要）：

Download **`SHA256SUMS.txt`** from this release's assets into the same directory as the JARs and verify integrity:

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
```

```powershell
# Windows PowerShell
Get-FileHash .\YunqiSentinel-*.jar -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
```
