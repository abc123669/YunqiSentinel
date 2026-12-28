<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-en-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-en-light.svg" />
  <img alt="YunqiSentinel — Open-Source Minecraft Forensics, Dual-Stack IP Intelligence & Cryptographic Federation" src="docs/assets/hero-en-light.svg" width="100%" />
</picture>

<br />

<p>
  <a href="https://github.com/abc123669/YunqiSentinel/releases/latest"><img src="https://img.shields.io/github/v/release/abc123669/YunqiSentinel?style=flat-square&label=Release&color=2563EB&labelColor=18181B" alt="Release v1.1.0" /></a>
  <a href="https://github.com/abc123669/YunqiSentinel/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/abc123669/YunqiSentinel/ci.yml?branch=main&style=flat-square&label=CI&labelColor=18181B" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL--2.0-3B82F6?style=flat-square&labelColor=18181B" alt="License MPL-2.0" /></a>
  <img src="https://img.shields.io/badge/Paper-1.21.1%E2%80%931.21.11-2563EB?style=flat-square&labelColor=18181B" alt="Paper 1.21.1-1.21.11" />
  <img src="https://img.shields.io/badge/Folia-Ready-475569?style=flat-square&labelColor=18181B" alt="Folia Ready" />
  <img src="https://img.shields.io/badge/Velocity-3.4%2B-2563EB?style=flat-square&labelColor=18181B" alt="Velocity 3.4+" />
  <img src="https://img.shields.io/badge/Java-21%2B-475569?style=flat-square&labelColor=18181B" alt="Java 21+" />
</p>

<p>
  <a href="README.md">简体中文</a> &nbsp;·&nbsp; <strong>English</strong>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#live-control-plane">Control Plane</a> ·
  <a href="#feature-matrix">Features</a> ·
  <a href="#30-second-quick-start">30s Quick Start</a> ·
  <a href="#verified-benchmarks">Benchmarks</a> ·
  <a href="#architecture--zero-trust-privacy">Architecture & Privacy</a> ·
  <a href="https://github.com/abc123669/YunqiSentinel/releases/latest"><strong>Download v1.1.0</strong></a>
</p>

<p>
  <sub>Born from a real incident where two rogue admins spammed TNT and NPCs and threatened to evade bans with alts and proxies —<br />
  <strong>YunqiSentinel</strong> combines pure Java 21 cryptography, ultra-compact local forensics, and verifiable federation so both 5-player SMPs and 10,000-player alliances can trust it.</sub>
</p>

</div>

---

## Live Control Plane

Zero separate frontend or external database required: the optional single-JAR self-hosted Federation Hub ships with an embedded React 19 security operations workbench and SQLite WAL storage — delivering live SSE incident streams, Ed25519 evidence verification, explainable player risk profiles, global dual-stack IP intelligence, and an RFC 9162 Merkle transparency ledger out of the box.

<div align="center">
  <img src="docs/assets/demo-webui.gif" alt="YunqiSentinel Self-Hosted Hub 6-View Live Demo" width="96%" />
  <p><sub>Live capture of a real running YunqiSentinel Hub across all 6 operational views (1080×675): Overview · Ed25519 Evidence Inspector · Player Risk · Global IPv4/IPv6 Intel · Nodes & EigenTrust · RFC 9162 Merkle Audit Log</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-overview-light.png" />
    <img alt="YunqiSentinel Overview Workbench (Auto-adapts to GitHub Dark & Light Mode)" src="docs/assets/screenshots/webui-overview-light.png" width="96%" />
  </picture>
  <p><sub>Operations Overview — Alabaster Light-First &amp; Warm Graphite Dark adaptive design with unified telemetry ribbon and asymmetric docket/timeline workspace</sub></p>
</div>

<details>
<summary><strong>Expand all 5 high-DPI control plane views (1440×900 · Dark &amp; Light adaptive)</strong></summary>

<br />

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-evidence-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-evidence-light.png" />
        <img src="docs/assets/screenshots/webui-evidence-light.png" alt="Ed25519 Evidence Bundle Inspector Dialog" width="100%" />
      </picture>
      <p align="center"><sub><strong>Ed25519 Evidence Inspector</strong> — Verifies artifact SHA-256 digests, RFC 9162 Merkle roots, signatures, and explicit redacted field lists</sub></p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-risk-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-risk-light.png" />
        <img src="docs/assets/screenshots/webui-risk-light.png" alt="Player Trust T and Dynamic Risk R Profile" width="100%" />
      </picture>
      <p align="center"><sub><strong>Trust T / Dynamic Risk R Profile</strong> — Human-readable scoring explanations, cross-cluster <code>L3_WATCHLIST</code> gating, and non-coercive punishment sync</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-ipdb-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-ipdb-light.png" />
        <img src="docs/assets/screenshots/webui-ipdb-light.png" alt="Global IPv4/IPv6 Intelligence and Shared-Network Dampening" width="100%" />
      </picture>
      <p align="center"><sub><strong>Global Dual-Stack IPDB</strong> — 96,890 live open-feed ranges with built-in Alibaba Cloud (<code>0.12×</code>), NetEase UU, XunYou &amp; CGNAT protection</sub></p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-nodes-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-nodes-light.png" />
        <img src="docs/assets/screenshots/webui-nodes-light.png" alt="Operator Cluster Isolation and EigenTrust Credibility" width="100%" />
      </picture>
      <p align="center"><sub><strong>Operator Clusters &amp; EigenTrust</strong> — 3 independent clusters, credibility bars, appeal survival rate, and one-click enrollment tokens</sub></p>
    </td>
  </tr>
</table>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-audit-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-audit-light.png" />
    <img src="docs/assets/screenshots/webui-audit-light.png" alt="RFC 9162 Merkle Transparency Audit Log and STH Verification" width="96%" />
  </picture>
  <p><sub><strong>RFC 9162 Merkle Transparency Audit Log</strong> — Append-only hash chain, Ed25519 Signed Tree Heads (STH), consistency proofs, and zero plaintext PII</sub></p>
</div>

</details>

---

## Feature Matrix

| Pillar | Engineering Reality & Hard Safety Guarantees |
| :--- | :--- |
| **Lossless `.yqseg` Local Forensics**<br />Columnar Zstd-3 | **100% lossless single-block precision** for all containers (`chest`, `barrel`, `shulker_box`, `hopper`, `furnace`, `create:item_vault`, etc.), high-value blocks (`beacon`, `spawner`, `dragon_egg`, `diamond_ore/block`, `netherite*`, `ancient_debris`, placed/broken `tnt`, signs with full UTF-8 text), critical actions (`TNT_PRIME`, `EXPLOSION`, `ADMIN_COMMAND`, `PERMISSION_CHANGE`, `FIRE_LAVA_PLACE`, `EMERGENCY_BRAKE`, `BULK_EDIT` incl. vanilla `/fill`/`/clone` destination AABBs), cross-claim interactions, normal human building/griefing (`<=31` blocks/5s/SuperChunk), and the first `10` NPC/ArmorStand/Mannequin spawns/10s/chunk. High-frequency automation (Create Deployer/FakePlayer/Contraption with 1–2 block neighbor owner resolution, piston clocks, entity storms) uses **Lossless-Attribution Burst Folding**. `500,000` mixed events fit in **`274–279 KiB`** (`~0.56–0.57 B/logical event`) with `0` drops. |
| **Zero-API Dual-Stack IPv4/IPv6 Intel**<br />`sentinel-ipdb` | Ships **12 default-enabled live open feeds** (Spamhaus DROP v4/v6 & ASN-DROP, FireHOL L1 with RFC1918/CGNAT auto-stripped, IPsum L3, Tor Exits, X4BNet VPN & Datacenter v4/v6, Cloudflare v4/v6) totaling **`96,890`** live verified ranges (`86,932` IPv4 + `9,353` IPv6 + `605` ASN/DROP), plus opt-in `iptoasn_combined` (**`584,848`** live routed ASN ranges) and AWS/GCP/Fastly — **zero paid API keys**. Built-in protection for Chinese game accelerators & high-NAT carriers: NetEase UU (`AS45062`/`AS137263`/`AS131659`), XunYou (`AS146834`), CN Cloud Relays (Alibaba/Tencent/Huawei/Volcano/Zenlayer), and CN Telecom/Unicom/Mobile CGNAT (`0.10×–0.25×` dampening), with IPv4-mapped IPv6 canonicalization and `/64` aggregation. Boots in **`8 ms`**; **`1.39 µs`** avg lookup. |
| **Anti-Weaponization Risk Governance**<br />`sentinel-risk` | Decouples Trust `T ∈ [0,100]` from Dynamic Risk `R ∈ [0,100]` with severity half-life decay (30d/90d/180d/365d) and 14-day clean-window recovery. Enforces a hard **Per-Cluster Cap (`M_cap = 26`)**: a single rogue operator — no matter how many servers they attach — can **never** push a player past `L2_CAUTION`, and foreign servers never force global auto-bans on your server. |
| **Ban Evasion · Zero Blind IP Bans**<br />`BanEvasionCorrelator` | Bounded three-factor scoring: Network `S_net <= 35` (cardinality- & ASN-dampened) + Temporal/Client `<= 45` + Behavioral `<= 35`. Hard **`autoBanAllowed == false`**; innocent siblings or roommates on shared Wi-Fi strictly receive **`0.0`** evasion risk whenever no correlated account is sanctioned. |
| **Privileged Audit & Circuit Breakers**<br />`Credibility & Brake` | `audit-privileged-actors: true` by default — OP and admin actions enter the same forensic chain. Reports against privileged or affiliated targets escalate to `ESCALATED_STEWARD`, and same-cluster reviewers are server-blocked (`HTTP 403` recusal). Public **Appeal Tokens** allow players to overturn wrongful verdicts (`OVERTURN` resets to `L0_CLEAN`). A `>20%` overturn rate over `>=10` cases or crypto tampering trips the **Rogue-Owner Circuit Breaker** (immediate slash & revocation). The **Experimental Emergency Brake is strictly OFF by default (`enabled: false`)**; when opted in, it cancels severe TNT/NPC/Mannequin lag storms and soft-quarantines offenders (including abusing admins). |
| **Pure Java 21 Crypto & Verifiable Privacy**<br />`sentinel-crypto` | Pure Java 21 JCA (`Ed25519` + RFC 8785 JCS + 4-stage per-key-quota `ReplayGuard` + `AES-256-GCM` encrypted key storage + RFC 9162 Merkle Audit Log with STH consistency proofs). **Zero private chat capture** (37+ private/party/guild/auth commands filtered + `/ys join` & `/report appeal` token redaction), **zero plugin/JAR/config/`server.properties` scanning**, 30-day rotating `HMAC-SHA256` IP pseudonymization with RAM key zeroization, `ConsentTier 0–3` defaulting to **`TIER_0_LOCAL_ONLY`**, and local `egress-audit.jsonl`. |

---

## Two-Track Incident Workflows

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/workflow-light.svg" />
    <img alt="YunqiSentinel Two-Track Workflows: 15-Day Screenshot-Free Player Investigation and Insider Admin Abuse Defense" src="docs/assets/workflow-dark.svg" width="100%" />
  </picture>
</div>

- **Track A · 15-Day Screenshot-Free Player Self-Investigation**: A player discovers a griefed base or looted chests two weeks later with zero screenshots. Running `/report here` scans local `.yqseg` segments in **`9–16 ms`**, identifies nearby suspects, and submits an `Ed25519`-signed evidence bundle via a native chest GUI — zero client mods required.
- **Track B · Insider Admin TNT & Mannequin Storm Defense**: If a compromised or rogue OP primes TNT waves, abuses `/fill`, or spawns `Mannequin`/ArmorStand storms, silent auditing captures tamper-evident proof (filtering out benign moderation), escalates to independent `Steward` review with mandatory `HTTP 403` same-cluster recusal, and — if the owner explicitly enables the Experimental Emergency Brake — halts active lag storms with Soft Quarantine.

---

## 30-Second Quick Start

### 1. Drop-In Paper 1.21.x / Purpur / Folia Plugin (Out-of-the-Box Signed Intel · Zero Secrets · Zero Uploads)

1. Download `YunqiSentinel-Paper-1.1.0.jar` from [**GitHub Releases**](https://github.com/abc123669/YunqiSentinel/releases/latest) and drop it into `plugins/`.
2. Start the server on **Java 21+**:
   - **Out-of-the-Box Official Signed Risk Intelligence**: Fresh installs automatically pull Ed25519-signed risk snapshots (`YS-INTEL-FEED-V1`) from `https://sentinel.yunqimc.cn` (root domain, with legacy `/sentinel` path compatibility) and verify RFC 9162 STH consistency against a pinned Hub public key. Player login checks run 100% locally in RAM (`< 1 µs`) — **no invite code, no embedded secrets, and ZERO player or server data uploaded**.
   - **First-Run Notice & Instant Control**: Logs a clear one-time privacy notice on first boot and to the first joining owner/admin; every outbound `GET` is recorded in `egress-audit.jsonl`. Disable anytime via `/ys intel off` or `official-intel.enabled: false`.
   - **Explicit Consent for Evidence Reporting**: `federation.enabled` stays `false` and `consent-tier` stays `TIER_0_LOCAL_ONLY` by default. Evidence uploads only activate after explicit owner consent (`/ys join` or `/ys wizard tier TIER_2_VERIFIED_EVIDENCE confirm`).
   - **Legacy & Self-Hosted Protection**: Upgrading a `v1.0.0` `config.yml` without `official-intel` keeps it disabled; servers joined to a self-hosted Hub **never phone home**; disabling all network flags guarantees **100% offline** operation; network outages fail fast with verified local disk cache and exponential backoff (**zero server lag**).
   - **Explicit Direct-Connection Switch for Broken JVM Proxies**: Paper `config.yml` provides `official-intel.direct-connection` (default `false`, strictly obeying JVM/system proxy settings such as `-Dhttps.proxyHost` with no automatic fallback). If your server JVM configures an unavailable proxy while the host can reach the official HTTPS feed directly, administrators can explicitly set it to `true` so ONLY the pull-only `OfficialIntelClient` `HttpClient` uses `NO_PROXY` — with zero global JVM proxy mutation and full TLS, Ed25519 signature, STH, and zero-upload privacy enforcement preserved.
3. Run `/ys doctor` or `/ys intel status` to verify forensics, official signed intel, IPDB ranges, MSPT, and Ed25519 identity.

### 2. Optional: Self-Hosted Federation Hub (Ultra-Light 8.9 MiB Rust Binary or Single-JAR Java)

Deploy a self-hosted Hub or expose minimal public routes behind a reverse proxy (see [docs/PUBLIC_ROUTES.md](docs/PUBLIC_ROUTES.md) for the minimal 4-route Nginx checklist):

```bash
# Option A: Rust native binary (recommended for 1GB VPS; ~8.9 MiB idle RSS, native /sentinel prefix support)
./yunqisentinel-hub-1.1.0-linux-x86_64 \
  --data-dir ./hub-data --host 127.0.0.1 --port 18080 --public-url https://hub.example.com/sentinel

# Option B: Java single JAR (64–256 MB RAM)
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.1.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.1.0.jar \
  --data-dir ./hub-data --port 18080
```

```bash
# Option B: Linux / macOS bootstrap script (add --install-systemd for a systemd unit)
./scripts/install-hub.sh --port 18080 --public-url https://hub.example.com
```

```powershell
# Option C: Windows PowerShell bootstrap script
.\scripts\install-hub.ps1 -Port 18080 -PublicUrl "https://hub.example.com"
```

```bash
# Option D: Docker Compose (SQLite WAL by default; pass --profile postgres for PostgreSQL 17)
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec sentinel-hub cat /data/bootstrap-credentials.txt
```

### 3. 1-Line Server Enrollment & Optional Velocity Edge Proxy

Copy the single-use enrollment command from `bootstrap-credentials.txt` (or WebUI -> **Nodes**) and run it on your Paper server:

```text
/ys join https://hub.example.com ys_join_<single_use_token>
```

> **Velocity 3.4+ Proxy Edge (Optional)**: Drop the lightweight `417 KB` `YunqiSentinel-Velocity-1.1.0.jar` into Velocity's `plugins/` folder for pre-login dual-stack IP & out-of-the-box pull-only signed official intel screening (`/ysproxy intel status|refresh|on|off`, `/ysproxy doctor`, `/ysproxy join <hubUrl> <token>`). On backend Paper servers behind verified online-mode proxy forwarding, set `federation.proxy-online-mode: true` in Paper's `config.yml`.

### Essential Command Cards

<table>
  <tr>
    <th width="50%" align="left">Player Entry: <code>/report</code> (alias <code>/ysreport</code>)</th>
    <th width="50%" align="left">Staff Entry: <code>/ys</code> (alias <code>/sentinel</code>)</th>
  </tr>
  <tr>
    <td valign="top">
      • <code>/report</code> — Open native inventory report GUI (no client mod)<br />
      • <code>/report here [radius] [days]</code> — 15–30d screenshot-free local suspect scan + one-click signed report<br />
      • <code>/report &lt;player&gt; &lt;reason&gt;</code> — Direct report with auto-attached signed forensic evidence<br />
      • <code>/report appeal &lt;id&gt; &lt;token&gt; &lt;statement&gt;</code> — Public self-service appeal
    </td>
    <td valign="top">
      • <code>/ys</code> / <code>/ys doctor</code> — Admin Control Center GUI &amp; full diagnostics<br />
      • <code>/ys inspect [radius] [days] [actor]</code> — Spatial forensic lookup<br />
      • <code>/ys risk &lt;player&gt;</code> / <code>/ys ip &lt;addr|refresh&gt;</code> — Risk &amp; dual-stack IP check<br />
      • <code>/ys join</code> / <code>/ys quarantine</code> / <code>/ys brake [on|off]</code> — Enroll, Soft Quarantine &amp; Brake toggle
    </td>
  </tr>
</table>

<details>
<summary><strong>Expand full command & permission reference (Paper / Folia / Velocity)</strong></summary>

<br />

| Command | Minimum Permission | Description |
| :--- | :--- | :--- |
| `/report submit <player> <category> <reason...>` | `yunqisentinel.report` | Submit a categorized report with a signed evidence bundle |
| `/ys wizard [tier <TIER_0..3> [confirm] \| lang <zh_CN\|en_US>]` | `staff` / `owner` | View setup checklist, confirm upload consent tier, or toggle language |
| `/ys intel <status\|refresh\|on\|off\|reset-pin>` | `staff` / `admin` / `owner` | Inspect, refresh, toggle official signed intel, or reset local TOFU pin |
| `/ys join <hubUrl> <token> [clusterId]` | `yunqisentinel.owner` | Enroll Ed25519 identity with Proof-of-Possession and pin Hub STH |
| `/ys inspect <world> <x> <y> <z> [radius] [days] [actor]` | `yunqisentinel.staff` | Query spatial `.yqseg` forensic history from console or in-game |
| `/ys report <player> <category> <reason...>` | `yunqisentinel.admin` | Submit a categorized staff report with signed evidence |
| `/ys punish <player> <action> <reason...>` | `yunqisentinel.admin` | Publish signed punishment (`DENY_JOIN`, `TEMP_BAN`, `SOFT_QUARANTINE`, `STAFF_ALERT`) |
| `/ys revoke <eventId> <reason...>` | `yunqisentinel.admin` | Revoke a punishment locally and propagate revocation to Hub |
| `/ys quarantine <player> [off]` | `yunqisentinel.admin` | Toggle read-only Soft Quarantine (blocks grief, containers, dangerous commands) |
| `/ys brake [on\|off]` | `staff` / `owner` | Inspect or toggle the experimental Emergency Brake (default OFF) |
| `/ys purge [days]` | `yunqisentinel.owner` | Run O(1) retention deletion of expired `.yqseg` segments |
| `/ys simulate <tnt\|npc> <actor> [count] [privileged]` | `yunqisentinel.admin` | Safe synthetic anomaly drill (zero world edits) verifying alerts & reporting |
| `/ys update` / `/ys reload` | `staff` / `admin` | Non-blocking GitHub Release check / hot-reload `config.yml` |
| `/ysproxy status \| intel \| doctor \| ip \| join \| reload` | `yunqisentinel.admin` | Velocity 3.4+ proxy edge status, official signed intel, diagnostics, IP lookup & enrollment (alias `/ysv`) |

</details>

---

## Verified Benchmarks

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmark-light.svg" />
    <img alt="YunqiSentinel Measured Storage and Latency Benchmarks" src="docs/assets/benchmark-dark.svg" width="100%" />
  </picture>
</div>

All numbers are measured directly from repository benchmarks and live Paper `1.21.11-133` + self-hosted Hub end-to-end tests:

| Benchmark Dimension | Verified Result | Workload & Engineering Notes |
| :--- | :--- | :--- |
| **`.yqseg` Mixed Forensic Footprint** | **`274–279 KiB`** (`~0.56–0.57 B/logical event`) | `500,000` mixed block/container/explosion/burst events (`~1.35 B/physical record`, `0` dropped) |
| **30-Day Spatial Forensic Query** | **`9–16 ms`** (`findNearbySuspects` `12.8 ms`) | `64×64` SuperChunk `1024-bit` actor Bloom filters + lightweight SQLite segment catalog |
| **O(1) Retention Purge** | **`1.2–8.8 ms`** | Atomic `Files.delete()` segment unlink — zero SQLite `VACUUM` stalls |
| **Offline Dual-Stack IPv4/IPv6 Lookup** | **`1.39 µs` avg** (`8 ms` seed boot) | 100k lookup benchmark across `96,890` live open-feed ranges (plus opt-in `584,848` `iptoasn`) |
| **Live Paper `1.21.11-133` Runtime** | **`0.2 ms` idle MSPT** | `65,536 × 32B` (`2.0 MiB`) lock-free Vyukov MPSC ring buffer; zero tick-thread disk I/O |
| **Automated Verification Suite** | **`220+` tests passing** (`0` failures) | Covers all 9 Java modules + live Paper `1.21.11` / Hub / WebUI end-to-end workflows |

<details>
<summary><strong>Transparency Note: What stays 100% lossless vs. what gets burst-folded?</strong></summary>

<br />

- **100% Lossless Single-Block Precision (Never Folded)**: Every container interaction (`chest`, `barrel`, `shulker_box`, `hopper`, `furnace`, `create:item_vault`, etc.), high-value blocks (`beacon`, `spawner`, `dragon_egg`, `diamond_ore/block`, `netherite*`, `ancient_debris`, placed/broken `tnt`, signs with full UTF-8 text), critical actions (`TNT_PRIME`, `EXPLOSION`, `ADMIN_COMMAND`, `PERMISSION_CHANGE`, `FIRE_LAVA_PLACE`, `EMERGENCY_BRAKE`, `BULK_EDIT` incl. vanilla `/fill`/`/clone` destination AABBs), cross-claim interactions, normal human building/griefing up to `31` blocks / 5s / SuperChunk, and the first `10` NPC/ArmorStand/`Mannequin` spawns / 10s / chunk.
- **Lossless-Attribution Burst Folding (High-Frequency Automation Only)**: Applies strictly to bursts exceeding those thresholds (Create Deployer/FakePlayer/Contraption activity, piston clocks, entity storms `>10`/10s/chunk). Folded summaries still retain the actor, resolved real owner `causeName` (via 1–2 block neighbor ownership lookup), 3D AABB, exact event count, time span, and top-3 material mix.

</details>

---

## Architecture & Zero-Trust Privacy

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img alt="YunqiSentinel Three-Column System Architecture and Zero-Trust Federation Topology" src="docs/assets/architecture-dark.svg" width="100%" />
  </picture>
</div>

### Fail-Closed Consent Tiers (`ConsentTier 0–3`)

Every outbound call passes a strict pre-flight gate defaulting to **Tier 0**. Offline / cracked accounts (`OFFLINE_LOCAL`) are structurally isolated and never leave your local server.

| Tier | Enum Constant | Outbound Data & Use Case |
| :--- | :--- | :--- |
| **Tier 0 (Default)** | `TIER_0_LOCAL_ONLY` | **Zero network egress** — Full local `.yqseg` forensics, offline IPDB, `/report`, and anomaly shield. |
| **Tier 1** | `TIER_1_READ_ONLY` | **Read-only queries** — Fetch Mojang/Bedrock risk profiles, advisories, and Merkle STH consistency proofs; zero local uploads. |
| **Tier 2** | `TIER_2_VERIFIED_EVIDENCE` | **Minimized signed bundles** — Submit Ed25519-signed, field-redacted evidence bundles, anomaly alerts, punishments, and appeals. |
| **Tier 3 (Explicit Opt-In)** | `TIER_3_EVASION_TELEMETRY` | **Pseudonymized evasion signals** — Sends only 30-day rotating `HMAC-SHA256` tokens + coarse ASN categories; Hub rejects any raw IP literal with `HTTP 400`. |

### Hard Zero-Collection Pledge (Independently Auditable)

- **Zero Private Chat or Secret Capture**: Automatically filters `37+` private/party/guild/auth commands and redacts `/ys join` & `/report appeal` tokens.
- **Zero Server IP / Plugin Scanning**: Never reads or transmits plugin lists, mod JARs, `server.properties`, database credentials, economy data, or hardware fingerprints (HWIDs).
- **Zero Raw IPs on Disk or Wire**: Evasion correlation uses 30-day rotating `HMAC-SHA256` tokens with physical RAM key zeroization on retirement, paired with Hub-side 30-day hard TTL purge.
- **Local Egress Ledger (`egress-audit.jsonl`)**: When enabled, logs every single outbound HTTP request (path, byte size, SHA-256, secret-scrubbed preview) locally so commercial operators can audit egress mechanically. See [PRIVACY.md](PRIVACY.md).

---

## Honest Platform & Mod Compatibility Matrix

| Platform / Ecosystem | Status | Verified Scope & Boundaries |
| :--- | :--- | :--- |
| **Paper `1.21.1 – 1.21.11`** | **Shipped in v1.0.0 · Live-Verified** | Multi-server live-tested on `Paper 1.21.11-133` (`0.2 ms` idle MSPT) |
| **Purpur `1.21.x`** | **Shipped in v1.0.0 · Native** | Runs the same standalone Paper JAR |
| **Folia `1.21.x`** | **Shipped in v1.0.0 · Native** | `folia-supported: true`; region/entity/async schedulers + lock-free MPSC ring buffer |
| **Velocity `3.4+`** | **Shipped in v1.0.0 · Edge JAR** | Dedicated `385 KB` `YunqiSentinel-Velocity-1.0.0.jar` for pre-login IP & risk checks |
| **Paper `1.21.9 – 1.21.11` Native `MANNEQUIN`** | **Shipped in v1.0.0 · Live-Verified** | Full audit & entity-storm protection for native `MANNEQUIN` entities |
| **Floodgate / Geyser (Bedrock)** | **Shipped in v1.0.0 · Native** | Recognizes standard Bedrock UUIDs (`msb == 0L`) under `BEDROCK_XUID` |
| **Citizens NPC & LuckPerms** | **Shipped in v1.0.0 · Native** | Recognizes Citizens NPC metadata; integrates LuckPerms permissions & command audits |
| **Vanilla `/fill` & `/clone` Bulk Edits** | **Shipped in v1.0.0 · Native** | Captures destination 3D AABBs as lossless `BULK_EDIT` forensic records |
| **Create Mod (Hybrid Bukkit-Event Servers)** | **Shipped in v1.0.0** | Attributes Deployers, FakePlayers, and `create:item_vault` via 1–2 block neighbor resolution |
| **Native Fabric / NeoForge / Forge Mods** | **Planned v1.1+ (SPI Ready)** | Core 6 pure-Java modules carry zero Bukkit dependencies; native adapters & NMS moving contraptions documented in [PLATFORM_ADAPTERS.md](docs/PLATFORM_ADAPTERS.md) |
| **WorldEdit / FAWE Native `Extent` Hook** | **Planned v1.1+** | Planned bridge to capture async region edits directly |

---

## Documentation & Building from Source

| Document | Overview |
| :--- | :--- |
| [Release Notes · RELEASE_NOTES_v1.0.0.md](docs/RELEASE_NOTES_v1.0.0.md) | Bilingual 30-second download & setup guide tailored for everyday server owners |
| [System Architecture · ARCHITECTURE.md](docs/ARCHITECTURE.md) | 9-module topology, `.yqseg` binary format, risk math, and RFC 9162 Merkle design |
| [Federation Hub API · API.md](docs/API.md) | REST/SSE endpoints, `X-YS-*` Ed25519 headers, RBAC, and public appeal endpoints |
| [Platform Adapters SPI · PLATFORM_ADAPTERS.md](docs/PLATFORM_ADAPTERS.md) | `PlatformAdapter` SPI contract and Fabric / NeoForge integration blueprint |
| [Security & Threat Model · SECURITY.md](SECURITY.md) | Domain-separated primitives, 4-stage `ReplayGuard`, anti-equivocation, and disclosure policy |
| [Privacy Commitment · PRIVACY.md](PRIVACY.md) | `ConsentTier`, zero-collection guarantees, `egress-audit.jsonl`, and GDPR/PIPL alignment |
| [Changelog · CHANGELOG.md](CHANGELOG.md) | Release history and archived benchmark telemetry |
| [Contributing · CONTRIBUTING.md](CONTRIBUTING.md) | Dev setup, coding conventions, PR checklist ([CODE_OF_CONDUCT.md](.github/CODE_OF_CONDUCT.md)) |

<details>
<summary><strong>Build from source (JDK 21 / Node.js 24+ &amp; pnpm 10+) &amp; module layout</strong></summary>

```text
YunqiSentinel/
├── sentinel-api/        # Pure Java 21 DTOs, enums, PlatformAdapter SPI (zero platform deps)
├── sentinel-crypto/     # Ed25519, RFC 8785 JCS, ReplayGuard, RFC 9162 Merkle, IpPseudonymizer
├── sentinel-ipdb/       # Lock-free dual-stack IPv4/IPv6 CIDR + ASN index & 12+ open feeds
├── sentinel-forensics/  # 32B lock-free ring buffer, CausalTaintTracker, .yqseg Zstd-3 codec
├── sentinel-risk/       # Decoupled T/R scoring, BanEvasionCorrelator, EigenTrust, AbuseDetector
├── sentinel-client/     # Java 21 HttpClient, ConsentTier gate, EgressLogger, OfflineSpoolQueue
├── sentinel-hub/        # Javalin 6.7 REST + SSE Hub, SQLite WAL / PostgreSQL, embedded WebUI
├── sentinel-paper/      # Paper 1.21.x / Purpur / Folia plugin & native inventory GUIs
├── sentinel-velocity/   # Velocity 3.4+ pre-login edge proxy plugin (385 KB)
├── webui/               # React 19 + TypeScript + Vite 6 operations workbench
├── docker/              # Non-root multi-stage Dockerfile & docker-compose.yml
└── scripts/             # install-hub.sh (Linux/macOS) & install-hub.ps1 (Windows)
```

```bash
# Run all 220+ unit & integration tests across all 9 Java modules
./gradlew test

# Package standalone single-JAR artifacts into dist/ (embeds compiled WebUI)
./gradlew packageRelease
```

</details>

---

## Roadmap & Honest v1.0 Scope

- **v1.0.0 (Shipped)**: Standalone Paper / Purpur / Folia plugin, Velocity 3.4+ edge proxy, self-hosted single-JAR / Docker Federation Hub, embedded bilingual React 19 WebUI, lossless + burst-folded `.yqseg` forensics, 96,890-range offline dual-stack IPDB, insider-abuse defense, and RFC 9162 Merkle transparency ledger.
- **v1.1+ (Planned)**: Native Fabric & NeoForge mod adapters (including NMS moving Create contraptions without Bukkit events), native WorldEdit / FAWE `Extent` hook, and cross-federation independent Witness STH co-signing.
- **Explicitly Out of Scope for v1.0**: No AI-automated verdict engine, no full CoreProtect-style block rollback, no 3D replay playback, and no dedicated mobile app — keeping v1.0 lightweight, deterministic, and cryptographically verifiable.

---

<div align="center">

<img src="docs/assets/logo.svg" alt="YunqiSentinel Logo" width="44" />

<p>
  <strong>Licensed under <a href="LICENSE">Mozilla Public License 2.0 (MPL-2.0)</a></strong><br />
  <sub>File-level weak copyleft — deploy freely alongside commercial servers and proprietary plugins; share modifications made directly to YunqiSentinel source files.</sub>
</p>

<p>
  <a href="https://github.com/abc123669/YunqiSentinel/releases/latest">Latest Release</a> ·
  <a href="https://github.com/abc123669/YunqiSentinel/issues/new/choose">Issues &amp; False-Positive Reports</a> ·
  <a href="SECURITY.md">Report a Vulnerability</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

</div>
