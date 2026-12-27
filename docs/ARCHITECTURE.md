# YunqiSentinel System Architecture

YunqiSentinel is a modular, pure-Java-21 security, forensics, IP intelligence, and federated governance platform for Minecraft servers and proxy networks. Core engines carry zero platform dependencies and share identical cryptographic, scoring, and IP-classification logic across game servers, edge proxies, and the self-hosted Federation Hub.

---

## 1. Module Dependency Graph

```mermaid
flowchart LR
    API["sentinel-api (DTOs, Enums, PlatformAdapter SPI)"]
    CRYPTO["sentinel-crypto (Ed25519, JCS, ReplayGuard, RFC 9162 Merkle)"]
    IPDB["sentinel-ipdb (Dual-Stack CIDR/ASN Trie, Open Feeds)"]
    FORENSICS["sentinel-forensics (RingBuffer, CausalTaint, .yqseg Zstd-3)"]
    RISK["sentinel-risk (Trust/Risk, Evasion, EigenTrust, AbuseDetector)"]
    CLIENT["sentinel-client (HttpClient, ConsentTier, Spool, SthPinStore)"]
    WEBUI["webui (React 19 + TS + Vite 6 -> /webui)"]
    HUB["sentinel-hub (Javalin 6.7 REST/SSE, SQLite/PostgreSQL)"]
    PAPER["sentinel-paper (Paper 1.21.x / Folia Plugin)"]
    VEL["sentinel-velocity (Velocity 3.4+ Edge Proxy)"]

    CRYPTO --> API
    IPDB --> API
    FORENSICS --> API
    RISK --> API
    RISK --> CRYPTO
    CLIENT --> API
    CLIENT --> CRYPTO

    HUB --> API
    HUB --> CRYPTO
    HUB --> IPDB
    HUB --> RISK
    HUB -. "embeds dist/" .-> WEBUI

    PAPER --> API
    PAPER --> CRYPTO
    PAPER --> IPDB
    PAPER --> FORENSICS
    PAPER --> RISK
    PAPER --> CLIENT

    VEL --> API
    VEL --> CRYPTO
    VEL --> IPDB
    VEL --> RISK
    VEL --> CLIENT
```

### Runtime Topology

```mermaid
flowchart TD
    subgraph Edge["Proxy Edge (Optional)"]
        V["Velocity Node (sentinel-velocity)"]
    end

    subgraph Game["Game Servers (Independent Autonomy)"]
        P1["Paper / Folia / Fabric / NeoForge Server A"]
        P2["Paper / Folia / Fabric / NeoForge Server B"]
    end

    subgraph Hub["Self-Hosted Federation Hub (sentinel-hub)"]
        API_SRV["Javalin 6.7 REST + SSE Server (:18080)"]
        GOV["HubGovernanceService + MerkleAuditLog"]
        DB["SQLite WAL (default) or PostgreSQL 17"]
        UI["Embedded React WebUI (/)"]
    end

    V -- "Pre-login Risk & IPDB Check" --> API_SRV
    P1 -- "Ed25519 Signed X-YS-* (Consent Tier 1-3)" --> API_SRV
    P2 -- "Ed25519 Signed X-YS-* (Consent Tier 1-3)" --> API_SRV
    API_SRV --> GOV
    GOV --> DB
    UI --> API_SRV
```

---

## 2. Ultra-Lightweight Forensic Engine (`sentinel-forensics`)

Designed to record high-throughput gameplay, explosions, Create mod contraptions, and admin activity with **zero server-tick stalls** and **1–15 ms spatial/actor lookups** across 15–30+ days of history.

### 2.1 Hot-Path Ingestion Pipeline

```mermaid
flowchart LR
    TICK["Server / Folia Region Tick Thread"] --> TAINT["CausalTaintTracker (16,384 LRU, 60s TTL)"]
    TICK --> RING["ForensicRingBuffer (65,536 x 32B = 2.0 MiB Vyukov MPSC)"]
    RING --> WORKER["Dedicated ForensicWorker Thread"]
    WORKER --> BYPASS{"ForensicBypassPolicy?"}
    BYPASS -- "Yes (Containers, TNT, Admins, Cross-Claim)" --> WAL["ForensicWal (active.yqwal)"]
    BYPASS -- "No (High-freq ambient blocks/entities)" --> COAL["BurstCoalescer (5s window / 64-block AABB)"]
    COAL --> WAL
    WAL --> MEM["Live MemTable"]
    MEM -- "1h or 250k records" --> SEAL["YqsegCodec (Zstd-3 Columnar .yqseg)"]
    SEAL --> CAT["SQLite catalog.db (Metadata + 1024-bit Bloom)"]
```

- **Lock-Free 32-Byte Ring Buffer (`ForensicRingBuffer`):**
  - Fixed `65,536` slots (`1 << 16`) across 8 parallel primitive arrays (`int[] epochSec`, `long[] packedPos`, `int[] actorId`, `int[] causeId`, `int[] subjectId`, `int[] auxData`, `short[] worldActionFlags`, `short[] subTickMeta`) = **2.0 MiB** static memory, zero hot-path object allocations.
  - Vyukov per-slot `AtomicLongArray` sequence counters make multi-region concurrent writes (Folia) lock-free and wait-free for producers.
  - Reserves `1,024` tail slots (`DEFAULT_BYPASS_RESERVE`) exclusively for high-priority bypass events so ambient block storms never drop containers, TNT, explosions, or admin commands.
- **Causal Taint Attribution (`CausalTaintTracker`):**
  - Bounded `16,384`-entry LRU caches with `60s` TTL for block anchors (`(worldId, packedPos)`), entity chains (`entityId`, up to `MAX_CHAIN_DEPTH = 16`), and automation owners (`4,096` entries).
  - Tracks root human player causation across TNT chains, pistons, dispensers, and modded FakePlayers / Create Deployers, Bearings, and CartAssemblers.
- **Forensic Bypass Policy (`ForensicBypassPolicy`):**
  - **Never coalesced:** Containers (`chest`, `barrel`, `shulker_box`, `trapped_chest`, `ender_chest`, `hopper`, `item_vault`, `storage`), high-value blocks (`beacon`, `spawner`, `dragon_egg`, `diamond_block`, `netherite_block`, `ancient_debris`, `*_sign`, `*_head`/`skull` excluding `piston_head`), actions where `ForensicAction.bypassCoalesce() == true` (containers, explosions, TNT prime, NPC/Mannequin spawn, admin commands, permission changes, bulk edits, sign edits, fire/lava, join/quit, emergency brake), and `FLAG_CROSS_CLAIM` interactions.
- **Burst Coalescer (`BurstCoalescer`):**
  - Groups non-bypass events over a `5s` sliding window by `(worldId, scX, scZ, actorId, causeId, actionId)`.
  - Preserves individual small player edits until `playerBurstThreshold = 16` (`2` for automation), then folds high-volume bursts into compact AABB records (`MAX_AABB_SPAN = 64`, `MAX_BURST_COUNT = 65,535`).
  - Includes a per-chunk 10-second spawn-storm detector (`> 10` same-type spawns / 10s / chunk) preserving the first 10 spawns individually and coalescing excess storm volume.
- **Crash-Safe WAL (`ForensicWal`) & O(1) Retention:**
  - Unsealed records flush to `wal/active.yqwal` every `250ms` (or `512` records) and replay automatically on startup after unclean crashes.
  - Expired `.yqseg` segments (default `30` days) are purged in **O(1)** via `Files.delete()` and metadata row deletion in `catalog.db`, avoiding heavy SQLite table scans or `VACUUM` stalls.

### 2.2 `.yqseg` v1 Immutable Binary Segment Format (`YqsegCodec`)

Every sealed segment file is written atomically (`*.tmp` + `FileChannel.force(true)` + `ATOMIC_MOVE`) in big-endian byte order:

```text
+-------------------------------------------------------------------+
| 1. Header (32 bytes)                                              |
|    [0..3]   Magic "YQS1" (0x59515331)                             |
|    [4..5]   version (u16 = 1)                                     |
|    [6..7]   codec   (u16 = 1 -> Zstd level 3)                     |
|    [8..11]  segmentId (u32)                                       |
|    [12..19] baseEpochSec (i64)                                    |
|    [20..23] durationSec (u32, 24-bit max delta ~194d)             |
|    [24..27] totalEventCount (u32)                                 |
|    [28..31] blockCount (u32)                                      |
+-------------------------------------------------------------------+
| 2. Zstd-3 Compressed 64x64 SuperChunk Data Blocks                 |
|    Sorted by (worldId, scX, scZ)                                  |
|    Per-block columnar layout:                                     |
|      - n (individual count), m (burst count) [UVarInt]            |
|      - Frequency-ordered Actor & Subject palettes (u8 if <=256)   |
|      - Individual columns: deltaSec (UVarInt diff), localX (u8    |
|        diff), localY (SVarInt diff), localZ (u8 diff), actionId   |
|        (u8), actorPaletteIdx, subjectPaletteIdx, sparse flags,    |
|        sparse causeIdx, sparse auxData, sparse payloadIdx         |
|      - Dedicated Burst columns: deltaSec, actionId, actorIdx,     |
|        subjectIdx, burstCount, minX/Y/Z (SVarInt), spanX/Y/Z,     |
|        sparse flags/cause/aux/payload                             |
+-------------------------------------------------------------------+
| 3. Optional Zstd-3 Compressed Payload String Table                |
|    Deduplicated UTF-8 command/detail strings + CRC32C in Footer   |
+-------------------------------------------------------------------+
| 4. Sorted 48-Byte BlockEntry Directory (blockCount * 48 bytes)    |
|    Per entry:                                                     |
|      [0..3]   (worldId << 24) | minDeltaSec (24-bit)              |
|      [4..7]   (blockFlags << 24) | maxDeltaSec (24-bit)           |
|      [8..11]  eventCount (i32)                                    |
|      [12..15] scX (i32)                                           |
|      [16..19] scZ (i32)                                           |
|      [20..23] fileOffset (u32)                                    |
|      [24..27] compressedLen (i32)                                 |
|      [28..35] actorBloom64 (i64 — 64-bit actor/cause filter)      |
|      [36..43] actionMask64 (i64 — 64-bit ForensicAction bitmask)  |
|      [44..47] blockCrc32c (i32 — CRC32C of compressed block)      |
+-------------------------------------------------------------------+
| 5. Footer (32 bytes)                                              |
|    [0..3]   dirOffset (u32)                                       |
|    [4..7]   dirLen (u32)                                          |
|    [8..11]  blockCount (u32)                                      |
|    [12..15] payloadOffset (u32)                                   |
|    [16..19] payloadLen (u32)                                      |
|    [20..23] payloadCrc32c (i32)                                   |
|    [24..27] footerCrc32c (i32 over Header + Directory + [0..23])  |
|    [28..31] Footer Magic "1SQY" (0x31535159)                      |
+-------------------------------------------------------------------+
```

**Fast Pruning Stack:** Queries prune at three levels before decompressing a single Zstd block:
1. `catalog.db` prunes segments by `[minEpochSec, maxEpochSec]`, `actionMask`, and `1024`-bit segment `actorBloom`.
2. Binary search (`YqsegCodec.lowerBound`) over the sorted 48-byte `BlockEntry` directory jumps directly to intersecting `(worldId, scX, scZ)` SuperChunks.
3. Per-block `minDeltaSec/maxDeltaSec`, `actorBloom64`, and `actionMask64` skip non-matching blocks; every decompressed block is CRC32C-verified against tampering or disk corruption.

---

## 3. Risk Scoring, Evasion & Governance Mathematics (`sentinel-risk`)

All default constants live in `GovernanceParameters.DEFAULT`.

### 3.1 Decayed Incident Impact & Per-Operator-Cluster Cap (`RiskScoringEngine`)

Each non-overturned incident $i$ contributes half-life decayed impact:

$$D_i(t) = w_{\text{sev}} \cdot q_{\text{ev}} \cdot c_s \cdot \rho_u \cdot 2^{-\Delta t / H_{\text{sev}}}$$

| Parameter | Values |
| :--- | :--- |
| **Severity ($w_{\text{sev}}, H_{\text{sev}}$)** | `MINOR` (8.0, 30d), `MODERATE` (18.0, 90d), `SEVERE` (35.0, 180d), `CRITICAL` (60.0, 365d) |
| **Evidence Tier ($q_{\text{ev}}$)** | `E0_ASSERTION` (0.0 federated / 0.30 local), `E1_TELEMETRY` (0.45), `E2_PEER_VERIFIED` (0.80), `E3_CORROBORATED` (1.00) |
| **Recidivism ($\rho_u$)** | $\min\bigl(2.0,\; 1.0 + 0.25 \cdot \min(n_{180\text{d}}, 4)\bigr)$ over distinct prior cluster-days in 180d |

**Single-Cluster Anti-Weaponization Cap:** Each operator cluster $k$'s summed decayed federated impact is clamped at $M_{\text{cap}} = 26.0$, then mapped via exponential saturation with $\tau = 45.0$:

$$M_{\text{fed}} = \sum_{k} \min\left(M_{\text{cap}}, \sum_{i \in k} D_i(t)\right), \qquad R_{\text{fed}} = 100 \cdot \left(1 - e^{-M_{\text{fed}} / \tau}\right)$$

For a single operator cluster ($k = 1$), $R_{\text{fed}} \le 100 \cdot (1 - e^{-26/45}) \approx 43.89 < 60$, **mathematically preventing any single rogue server from reaching L3+**.

### 3.2 Composite Dynamic Risk & Decoupled Trust Score

- **Cross-Cluster Velocity ($R_{\text{vel}}$):** For distinct clusters $d \ge 2$ within any 24h window: $\min(100, (d - 1) \cdot 35) \cdot 2^{-\text{ageHours}/48}$.
- **Composite Dynamic Risk ($R \in [0, 100]$):** Combines `wFed = 0.55`, `wLocal = 0.25`, `wEvasion = 0.15`, `wVel = 0.05` via bounded probabilistic-boost max composition. For `IdentityNamespace.OFFLINE_LOCAL`, `federatedRisk = 0`, `velocityRisk = 0`, and `corroboratingClusters = 0` are structurally forced.
- **Decoupled Trust ($T \in [0, 100]$):**
  $$T(u, t) = \text{clamp}\!\left(75.0 + B(u, t) - \max(R_{\text{fed}}, R_{\text{local}}),\; 0,\; 100\right)$$
  where clean-playtime Michaelis-Menten recovery $B(u, t) = 25.0 \cdot \frac{H_{\text{eff}}}{H_{\text{eff}} + 40.0}$ (credibility-weighted playtime capped at `2.0h/day`) is gated to `0.0` if an unresolved `L2+` or `MODERATE+` incident occurred within the past `14` days.

### 3.3 Hard-Gated Wanted Levels (`L0`–`L5`)

| Level | Enum | Hard Requirements | Recommended Action |
| :--- | :--- | :--- | :--- |
| **L0** | `L0_CLEAN` | Below L1 thresholds | `NONE` |
| **L1** | `L1_ADVISORY` | $R \ge 20$ OR $\ge 1$ `E1+` bundle | `STAFF_ALERT` |
| **L2** | `L2_CAUTION` | $R \ge 40$ AND $\ge 1$ `E1+` bundle with $c_s \ge 0.45$ | `ELEVATED_MONITOR` |
| **L3** | `L3_WATCHLIST` | Federatable AND $R \ge 60$ AND [($\ge 2$ clusters with $c_k \ge 0.50$, $\sum c_k \ge 1.1$, `E1+`) OR ($\ge 1$ `E2+` bundle verified by $\ge 2$ independent reviewers)] | `SOFT_QUARANTINE` |
| **L4** | `L4_WANTED` | Federatable AND $R \ge 75$ AND $\ge 2$ `E2+` clusters ($\sum c_k \ge 1.4$) AND $\ge 3$ independent reviewers | `DENY_JOIN` |
| **L5** | `L5_CRITICAL_THREAT` | Federatable AND ($R \ge 90$ OR `CRITICAL` `EXPLOIT_CRASH`/`HARASSMENT_RAID` with `E3`) AND ($\ge 3$ `E2+` clusters OR `emergencyCouncilApproved`) | `DENY_JOIN` |

### 3.4 CGNAT- & Accelerator-Aware Ban Evasion Correlator (`BanEvasionCorrelator`)

Three strictly bounded channels prevent shared networks from causing collateral bans:
1. **Network Channel ($S_{\text{net}} \le 35$):**
   $$w_{\text{eff}} = \frac{25}{1 + 0.6 \cdot \max(0, N - 2)^{1.2}} \cdot m_{\text{asn}}$$
   plus up to $10 \cdot m_{\text{asn}}$ for subnet + ASN match. High-NAT carriers (`m_asn = 0.25`), CN cloud relays (`0.12`), and CN game accelerators (`0.10`) heavily dampen network scores.
2. **Temporal & Client Channel ($S_{\text{temp}} \le 45$):** Ban-handoff proximity ($25 \cdot e^{-\Delta t/86400}$ if $\Delta t \le 180\text{s}$, else $15 \cdot e^{-\Delta t/86400}$), weighted client brand/protocol/locale rarity match (up to `+15`), and first-seen-post-ban signal (`+5`).
3. **Behavioral Channel ($S_{\text{beh}} \le 35$):** Navigating to banned territory/victim (`+20`) + repeated exploit signature (`+15`).

**Dispositions:** `< 45` `NO_ACTION` | `[45, 70)` `SILENT_STAFF_ALERT` | `>= 70` `HUMAN_REVIEW_QUEUE` (or `SOFT_QUARANTINE_AND_REVIEW` if banned account is `L3+`). `autoBanAllowed` is **always `false`** unless `exactHardLink == true`.

### 3.5 Credibility, EigenTrust & Circuit Breaker (`CredibilityGovernanceEngine`)

- **Reporter Accuracy:** $A_r = \frac{\text{TP} + 4}{\text{TP} + \text{FP} + 3M + 8}$, quadratic vote weight $v_r = \max(0, 2 A_r - 0.8)^2$.
- **Server Credibility ($c_s \in [0, 1]$):** $c_s = \sqrt{\tilde{t}_s \cdot W_{95}(\text{upheld}, n)} \cdot \min\!\left(1, \frac{\text{ageDays}}{30}\right) \cdot \text{slashFactor}$, where $\tilde{t}_s$ is Anchored EigenTrust ($\alpha = 0.20$, zero diagonal, steward anchor vector) and $W_{95}$ is the 95% Wilson lower bound (`0.75` neutral prior when $n = 0$).
- **Cluster Collapsing & Anti-Brigading:** Keys in the same `operatorClusterId` collapse by `max`, never `sum`; 10-minute report bursts compress by $\log_2(1 + k)$.
- **Circuit Breaker:** Permanent revocation (`slashFactor = 0.0`) on tamper detection; automatic slashing when 90d overturn rate `> 20%` over `>= 10` adjudicated cases, or spam-flood `(z >= 3.5 && rej >= 35%) || (z >= 2.0 && rej >= 50%)`.

---

## 4. Dual-Stack Global IP Intelligence (`sentinel-ipdb`)

- **Lock-Free Atomic Snapshot Trie (`DualStackIpIndex`):** Immutable IPv4/IPv6 CIDR tries + sorted BGP ASN interval tables swapped atomically on background feed refresh; sub-microsecond read-only lookups with zero lock contention.
- **IPv4/IPv6 Normalization (`IpAddressUtil`):** Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) to IPv4, strips RFC 1918/CGNAT/bogon ranges on feeds marked `stripBogons = true` (including FireHOL L1), and tracks IPv6 risk conservatively at `/64` prefix granularity.
- **Zero-API-Key Open Feed Catalog (`OpenFeedCatalog`):** 12 enabled-by-default feeds (Spamhaus DROP v4/v6 & ASN-DROP, FireHOL L1, IPsum L3, Tor Bulk Exits, X4BNet VPN v4/v6 & Datacenter v4/v6, Cloudflare v4/v6) + 4 optional feeds (`iptoasn_combined` ~726k BGP ranges, AWS, GCP, Fastly) + `githubMirrorPrefix` support for mainland China deployments.
- **Built-In ASN Registry (`BuiltInAsnRegistry`):** Curated offline seed + profiles for NetEase UU (`AS45062`, `AS137263`, `AS131659`), XunYou (`AS146834`), CN cloud relays (Alibaba, Tencent, Huawei, Volcano Engine, Zenlayer), CN high-NAT carriers (China Telecom/Unicom/Mobile), global datacenters, and trusted CDNs.

---

## 5. Federation Hub Persistence & Live Streaming (`sentinel-hub`)

- **Dual-Dialect Storage (`HubDatabase` + HikariCP):**
  - **SQLite WAL (default):** Zero external services, `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`, single-writer serialized pool (`maximumPoolSize=1`) preventing `SQLITE_BUSY` contention.
  - **PostgreSQL 17 (optional `--profile postgres`):** Activated by setting `dbUrl=jdbc:postgresql://...` (`YS_DB_URL`), scaling automatically to a 16-connection HikariCP pool (`minimumIdle=2`) for large multi-ten-thousand-player federations.
- **Embedded WebUI & SSE Fan-Out (`SentinelHubServer`, `SseEventBroker`):**
  - `:sentinel-hub:processResources` embeds `webui/dist/` directly into `/webui` inside `YunqiSentinel-Hub-1.0.0.jar`, served from `/` by Javalin 6.7.0 + embedded Jetty.
  - `SseEventBroker` fans out real-time JSON events over `GET /api/v1/events/stream` with 25-second `: heartbeat` keep-alives and automatic dead-client eviction.
- **Client Offline Resilience (`sentinel-client`):**
  - `FederationClient` uses Java 21 virtual-thread `HttpClient` (HTTP/2 on HTTPS, HTTP/1.1 on HTTP), caches `RiskProfile`s (`60s` fresh TTL, `900s` stale fallback grace during Hub outages), persists failed mutations to disk-backed FIFO `OfflineSpoolQueue` (re-signing with fresh timestamps/nonces on flush), and pins Hub STHs in `SthPinStore`.
