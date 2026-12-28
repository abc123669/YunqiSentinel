<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
  <img alt="YunqiSentinel（云栖哨兵）— 开源 Minecraft 安全取证、双栈 IP 情报与密码学联邦治理基础设施" src="docs/assets/hero-light.svg" width="100%" />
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
  <strong>简体中文</strong> &nbsp;·&nbsp; <a href="README_EN.md">English</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#实时安全运维控制台">控制台预览</a> ·
  <a href="#核心能力矩阵">核心能力</a> ·
  <a href="#30-秒快速上手">30 秒安装</a> ·
  <a href="#实测性能与存储效率">实测基准</a> ·
  <a href="#系统架构与零信任隐私">架构与隐私</a> ·
  <a href="https://github.com/abc123669/YunqiSentinel/releases/latest"><strong>下载 v1.1.0</strong></a>
</p>

<p>
  <sub>源于一次真实事故：两名失控管理员用 TNT 与刷 NPC 企图炸服，并扬言换小号与代理规避封禁。<br />
  <strong>YunqiSentinel（云栖哨兵）</strong>以纯 Java 21 密码学与列式取证引擎打造，让 5 人亲友服与万人商业联盟都能零顾虑信任。</sub>
</p>

</div>

---

## 实时安全运维控制台

无需额外部署前端或数据库：自托管单 JAR 联邦 Hub 内置 React 19 安全运维工作台与 SQLite WAL 存储，开箱即享 SSE 实时告警流、Ed25519 取证核验、双轴风险画像、全球双栈 IP 情报与 RFC 9162 Merkle 透明审计账本。

<div align="center">
  <img src="docs/assets/demo-webui.gif" alt="YunqiSentinel 自托管联邦 Hub 控制台 6 视图实时演示" width="96%" />
  <p><sub>真实运行中的 YunqiSentinel Hub 6 视图全景录屏（1080×675）：态势总览 · Ed25519 取证核验 · 玩家风险画像 · 全球 IPv4/IPv6 情报 · 联盟节点信誉 · Merkle 透明账本</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-overview-light.png" />
    <img alt="YunqiSentinel 态势总览界面（自动适配 GitHub 深浅主题）" src="docs/assets/screenshots/webui-overview-light.png" width="96%" />
  </picture>
  <p><sub>态势总览（<code>Overview</code>）— 云石白浅色优先 + 温润深灰暗色自适应，采用统一指标横带与非对称工单/时间线工作台</sub></p>
</div>

<details>
<summary><strong>展开查看全部 5 个核心控制台高清实拍（1440×900 · 深浅双主题自适应）</strong></summary>

<br />

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-evidence-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-evidence-light.png" />
        <img src="docs/assets/screenshots/webui-evidence-light.png" alt="Ed25519 取证包核验弹窗" width="100%" />
      </picture>
      <p align="center"><sub><strong>Ed25519 取证包核验器</strong> — 实时校验制品 SHA-256、RFC 9162 Merkle 根、签名完整性与脱敏字段清单</sub></p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-risk-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-risk-light.png" />
        <img src="docs/assets/screenshots/webui-risk-light.png" alt="玩家双轴风险画像与 L3 联防关注" width="100%" />
      </picture>
      <p align="center"><sub><strong>信任度 T / 动态风险 R 画像</strong> — 可解释评分依据、跨集群印证 <code>L3_WATCHLIST</code> 与非强制处罚同步</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-ipdb-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-ipdb-light.png" />
        <img src="docs/assets/screenshots/webui-ipdb-light.png" alt="全球 IPv4/IPv6 情报与国内云中转降权保护" width="100%" />
      </picture>
      <p align="center"><sub><strong>全球双栈 IPv4/IPv6 风险库</strong> — 96,890 开源网段离线判定，内置阿里云（<code>0.12×</code>）/ 网易 UU / 迅游共享网络防误伤</sub></p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-nodes-dark.png" />
        <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-nodes-light.png" />
        <img src="docs/assets/screenshots/webui-nodes-light.png" alt="3 个运营集群与 EigenTrust 节点信誉" width="100%" />
      </picture>
      <p align="center"><sub><strong>运营集群隔离与 EigenTrust 信誉</strong> — 3 个独立集群实时隔离计权、申诉存活率与一键接入令牌</sub></p>
    </td>
  </tr>
</table>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/webui-audit-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/webui-audit-light.png" />
    <img src="docs/assets/screenshots/webui-audit-light.png" alt="RFC 9162 Merkle 密码学透明账本与 STH 校验" width="96%" />
  </picture>
  <p><sub><strong>RFC 9162 Merkle 密码学透明账本</strong> — 仅追加哈希链、Ed25519 签名树头（STH）、防分叉一致性证明与零明文 PII 保障</sub></p>
</div>

</details>

---

## 核心能力矩阵

| 能力维度 | 工程落地与硬性安全边界 |
| :--- | :--- |
| **无损列式本地取证**<br />`.yqseg` + Zstd-3 | 对所有容器（箱子、木桶、潜影盒、漏斗、熔炉、`create:item_vault` 等）、高价值方块（信标、刷怪笼、龙蛋、钻石/下界合金、远古残骸、TNT、含完整 UTF-8 文本的告示牌）、关键动作（`TNT_PRIME` / `EXPLOSION` / `ADMIN_COMMAND` / `PERMISSION_CHANGE` / `FIRE_LAVA_PLACE` / `EMERGENCY_BRAKE` / 含 `/fill` `/clone` 目标包围盒的 `BULK_EDIT`）、跨领地交互、正常人为破坏（`<=31` 格/5秒/大区块）及前 10 个 NPC/盔甲架/Mannequin 生成保持 **100% 单格无损精度**；高频机械自动化（机械动力 Deployer/FakePlayer/动态结构 1–2 格邻接归属追踪、活塞钟、实体风暴）执行**无损归属突发折叠**。50 万混合事件仅占 **`274–279 KiB`**（约 `0.56–0.57 B/逻辑事件`），`0` 丢包。 |
| **零 API 全球双栈 IP 情报**<br />`sentinel-ipdb` | 内置 **12 个默认开源实时情报源**（Spamhaus DROP v4/v6 & ASN-DROP、自动剔除内网段的 FireHOL L1、IPsum L3、Tor Exits、X4BNet VPN/机房 v4/v6、Cloudflare v4/v6）= **`96,890`** 条实测网段（`86,932` IPv4 + `9,353` IPv6 + `605` ASN/DROP），并支持一键可选开启 `iptoasn_combined`（**`584,848`** 条全球路由 ASN 网段）及 AWS/GCP/Fastly，**零付费 API Key**。内置国内游戏加速器与运营商防误封清单：网易 UU（`AS45062`/`AS137263`/`AS131659`）、迅游（`AS146834`）、阿里云/腾讯云/华为云/火山引擎/Zenlayer 中转与电信/联通/移动高 NAT CGNAT（`0.10×–0.25×` 权重衰减），自动规范化 IPv4-mapped IPv6 与 `/64` 聚合。冷启 **`8 ms`**，查询 **`1.39 µs`**。 |
| **抗武器化风控与联邦自治**<br />`sentinel-risk` | 信任度 `T ∈ [0,100]` 与动态风险 `R ∈ [0,100]` 解耦计算，具备分级半衰期衰减（30d/90d/180d/365d）与 14 天干净游玩自动恢复。实施硬性**单集群风险上限（`M_cap = 26`）**：单个恶意服主名下无论挂载多少节点，都**绝不可能**将玩家推过 `L2_CAUTION`；他服处罚仅作透明提示，绝不在本服自动全局封禁。 |
| **规避关联 · 零盲目封 IP**<br />`BanEvasionCorrelator` | 三维封顶关联：网络相似度 `S_net <= 35`（含同网人数与 ASN 双重衰减）+ 时序/客户端 `<= 45` + 行为 `<= 35`。硬编码 **`autoBanAllowed == false`**；若共享家庭/宿舍 Wi-Fi 上无受罚关联账号，无辜兄弟姐妹/室友的规避风险严格为 **`0.0`**。 |
| **反内部滥权与作恶熔断**<br />`Credibility & Brake` | 默认开启特权账号同等审计（`audit-privileged-actors: true`）；涉及 OP/管理员/关联集群的举报自动升级为 `ESCALATED_STEWARD`，原运营集群审核员被服务端强制回避（`HTTP 403`）。支持玩家凭**公开申诉凭证**自助翻案（`OVERTURN` 直接归零风险至 `L0_CLEAN`）。近 90 天裁决 `>=10` 起且翻案率 `>20%` 或提交篡改证据包立即触发**作恶服主熔断**（吊销密钥 / 降权只读）。**实验性紧急熔断默认严格关闭（`enabled: false`）**，仅在服主主动开启时拦截严重 TNT/NPC 卡服风暴并软隔离肇事者。 |
| **纯 Java 21 密码学与可验证隐私**<br />`sentinel-crypto` | 零外部原生加密库依赖：原生 `Ed25519` + RFC 8785 JCS 规范化 + 四阶段按密钥配额 `ReplayGuard` + `AES-256-GCM` 加密私钥落盘 + RFC 9162 Merkle 透明日志与 STH 防分叉校验。**零私聊采集**（过滤 37+ 条私聊/队伍/公会/登录指令并脱敏 `/ys join` 与 `/report appeal` 令牌）、**零插件列表/JAR/配置扫描**、30 天自动轮换并内存清零的 `HMAC-SHA256` IP 伪匿名化、默认 **`TIER_0_LOCAL_ONLY`** 零外发，配合 `egress-audit.jsonl` 本地逐笔可验。 |

---

## 两大核心实战链路

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workflow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/workflow-light.svg" />
    <img alt="YunqiSentinel 两大核心实战链路：15 天无截图玩家自助查熊 与 OP 滥权刷 TNT/Mannequin 抗破坏防线" src="docs/assets/workflow-dark.svg" width="100%" />
  </picture>
</div>

- **链路 A · 15 天后无截图自助查熊**：玩家两周后发现建筑被拆或箱子被洗，无需录屏截图，站在现场输入 `/report here` —— 本地 `.yqseg` 引擎 **`9–16 ms`** 锁定嫌疑人，原生箱子 GUI 两步提交带 `Ed25519` 签名的不可抵赖取证包，全程免装客户端模组。
- **链路 B · 管理员滥权 TNT / Mannequin 实体风暴防线**：被盗或失控 OP 在主城刷 TNT、执行 `/fill` 或狂刷 `Mannequin`/盔甲架拖垮 TPS 时，静默审计同步留证并自动排除正常管理行为，举报强制升级至独立 `Steward`（原集群 `403` 回避）；若服主显式开启实验性紧急熔断，可在灾难扩散前即时止损并软隔离。

---

## 30 秒快速上手

### 1. Paper 1.21.x / Purpur / Folia 新服开箱即用（零邀请码 · 零秘密 · 零上传）

1. 前往 [**GitHub Releases**](https://github.com/abc123669/YunqiSentinel/releases/latest) 下载 `YunqiSentinel-Paper-1.1.0.jar`，放入服务器 `plugins/` 目录。
2. 使用 **Java 21+** 启动服务器：
   - **开箱安全接收官方签名风险情报**：新服默认以只读拉取模式连接 `https://sentinel.yunqimc.cn` 根地址（`official-intel.enabled: true`，兼容旧配置中的 `/sentinel` 路径），对官方 `Ed25519` 整包签名（`YS-INTEL-FEED-V1`）与 RFC 9162 STH 透明度日志执行严格验签并本地缓存；登录判定 100% 在本服内存中完成（`< 1 µs`），**无需邀请码、不内置任何秘密、不默认上传任何玩家或服务器数据**。
   - **首次告知 & 随时可控**：首次启动及管理员首次入服会给出明确隐私告知，所有出站 `GET` 记入 `egress-audit.jsonl`；随时可执行 `/ys intel off` 或将 `official-intel.enabled` 设为 `false` 彻底关闭。
   - **证据上报须明确同意**：`federation.enabled` 默认 `false`、`consent-tier` 默认 `TIER_0_LOCAL_ONLY`，绝不默认上报任何证据；仅在服主显式执行 `/ys join` 或 `/ys wizard tier TIER_2_VERIFIED_EVIDENCE confirm` 后才会启用上报。
   - **旧配置与自建严格保护**：从 `v1.0.0` 升级且旧 `config.yml` 不含 `official-intel` 时默认保持关闭；已接入自建 Hub 的服务器自动停用官方情报、**绝不回连官方**；关闭全部联网选项后 **100% 离线**，断网期间自动命中本地签名缓存且快速失败退避、**绝不拖服**。
   - **JVM 代理环境显式直连开关**：Paper `config.yml` 提供 `official-intel.direct-connection`（默认 `false`，严格遵守 JVM/系统代理如 `-Dhttps.proxyHost` 且绝不自动降级）；若主服 JVM 配置了不可用代理而宿主机可直连官方 HTTPS 情报源，管理员可手动将其设为 `true`，仅令官方只读 `OfficialIntelClient` 的 `HttpClient` 使用 `NO_PROXY`，不改动全局代理属性并完整保留 TLS、Ed25519 验签、STH 校验与零上传边界。
3. 在游戏内或控制台执行 `/ys doctor` 或 `/ys intel status`，一行验证取证引擎、官方签名情报、IP 库规模与节点指纹。

### 2. 可选：自托管联邦 Hub（Rust 超轻量 8.9 MiB 原生版 / Java 单 JAR 版）

需要自建多服联防中心、多集群复核或公网最小反代部署时（公网最小 4 路由暴露清单与 Nginx 模板见 [docs/PUBLIC_ROUTES.md](docs/PUBLIC_ROUTES.md)）：

```bash
# 方式 A：Rust 原生单文件版（推荐 1GB 小内存 VPS，空载仅 ~8.9 MiB RSS，支持 /sentinel 路径前缀）
./yunqisentinel-hub-1.1.0-linux-x86_64 \
  --data-dir ./hub-data --host 127.0.0.1 --port 18080 --public-url https://hub.example.com/sentinel

# 方式 B：Java 单 JAR 版（仅需 64–256 MB 内存）
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.1.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.1.0.jar \
  --data-dir ./hub-data --port 18080
```

```bash
# 方式 B：Linux / macOS 一键脚本（追加 --install-systemd 可自动注册系统服务）
./scripts/install-hub.sh --port 18080 --public-url https://hub.example.com
```

```powershell
# 方式 C：Windows PowerShell 一键脚本
.\scripts\install-hub.ps1 -Port 18080 -PublicUrl "https://hub.example.com"
```

```bash
# 方式 D：Docker Compose（默认零配置 SQLite WAL；万人大集群可加 --profile postgres 启用 PostgreSQL 17）
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec sentinel-hub cat /data/bootstrap-credentials.txt
```

### 3. 一行接入联邦 & 可选 Velocity 代理边缘防护

复制 `bootstrap-credentials.txt`（或 WebUI「联盟节点」页）生成的一次性邀请命令，在 Paper 控制台执行：

```text
/ys join https://hub.example.com ys_join_<一次性邀请令牌>
```

> **Velocity 3.4+ 代理服（可选）**：将仅 `417 KB` 的 `YunqiSentinel-Velocity-1.1.0.jar` 放入代理 `plugins/` 目录即可启用入服前双栈 IP 预检与开箱只读官方签名风险情报（零上传、本地内存 `< 1 µs` 匹配）；使用 `/ysproxy intel status|refresh|on|off`、`/ysproxy doctor` 自检或 `/ysproxy join <hubUrl> <token>` 接入联邦。后端位于正版转发代理之后时，请在 Paper `config.yml` 中开启 `federation.proxy-online-mode: true`。

### 核心命令速览

<table>
  <tr>
    <th width="50%" align="left">玩家入口：<code>/report</code>（别名 <code>/ysreport</code>）</th>
    <th width="50%" align="left">管理入口：<code>/ys</code>（别名 <code>/sentinel</code>）</th>
  </tr>
  <tr>
    <td valign="top">
      • <code>/report</code> — 打开原生箱子举报界面（免模组）<br />
      • <code>/report here [半径] [天数]</code> — 15–30 天无截图现场查熊 + 一键签名举报<br />
      • <code>/report &lt;玩家&gt; &lt;原因&gt;</code> — 自动附加本地签名取证包提交举报<br />
      • <code>/report appeal &lt;案号&gt; &lt;凭证&gt; &lt;说明&gt;</code> — 玩家自助公开申诉
    </td>
    <td valign="top">
      • <code>/ys</code> / <code>/ys doctor</code> — 控制中心 GUI 与全链路自检<br />
      • <code>/ys inspect [半径] [天数] [行为人]</code> — 空间取证精查<br />
      • <code>/ys risk &lt;玩家&gt;</code> / <code>/ys ip &lt;IP|refresh&gt;</code> — 风险与双栈 IP 查询<br />
      • <code>/ys join</code> / <code>/ys quarantine</code> / <code>/ys brake [on|off]</code> — 接入、软隔离与熔断开关
    </td>
  </tr>
</table>

<details>
<summary><strong>展开查看完整命令与权限清单（Paper / Folia / Velocity）</strong></summary>

<br />

| 命令 | 最低权限 | 说明 |
| :--- | :--- | :--- |
| `/report submit <玩家> <分类> <原因...>` | `yunqisentinel.report` | 指定事件分类提交带签名取证包的举报 |
| `/ys wizard [tier <TIER_0..3> [confirm] \| lang <zh_CN\|en_US>]` | `staff` / `owner` | 查看配置向导、显式确认切换上报层级或切换语言 |
| `/ys intel <status\|refresh\|on\|off\|reset-pin>` | `staff` / `admin` / `owner` | 查看/刷新/开关官方签名风险情报或重置本地 TOFU 锚点 |
| `/ys join <hubUrl> <token> [clusterId]` | `yunqisentinel.owner` | 完成 Ed25519 所有权注册、固定 Hub 公钥与 STH |
| `/ys inspect <世界> <x> <y> <z> [半径] [天数] [行为人]` | `yunqisentinel.staff` | 控制台或游戏内空间取证检索 |
| `/ys report <玩家> <分类> <原因...>` | `yunqisentinel.admin` | 管理员发起分类签名取证举报 |
| `/ys punish <玩家> <动作> <原因...>` | `yunqisentinel.admin` | 签发处罚同步（`DENY_JOIN` / `TEMP_BAN` / `SOFT_QUARANTINE` / `STAFF_ALERT`） |
| `/ys revoke <事件ID> <原因...>` | `yunqisentinel.admin` | 本地与联邦 Hub 同步撤销处罚记录 |
| `/ys quarantine <玩家> [off]` | `yunqisentinel.admin` | 启用或解除只读软隔离（阻止破坏、开箱与高危指令） |
| `/ys brake [on\|off]` | `staff` / `owner` | 查看或切换实验性紧急熔断开关（默认关闭） |
| `/ys purge [天数]` | `yunqisentinel.owner` | 执行 O(1) 过期 `.yqseg` 文件段清理 |
| `/ys simulate <tnt\|npc> <演员名> [次数] [privileged]` | `yunqisentinel.admin` | 安全合成演练（零真实方块改动），验证告警、熔断与上报链路 |
| `/ys update` / `/ys reload` | `staff` / `admin` | 异步检查 GitHub 新版本 / 热重载 `config.yml` |
| `/ysproxy status \| intel \| doctor \| ip \| join \| reload` | `yunqisentinel.admin` | Velocity 3.4+ 代理边缘状态、官方签名情报、自检、IP 预检与接入（别名 `/ysv`） |

</details>

---

## 实测性能与存储效率

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmark-light.svg" />
    <img alt="YunqiSentinel 实测存储与查询延迟对比图" src="docs/assets/benchmark-dark.svg" width="100%" />
  </picture>
</div>

所有数据均来自本仓库 JUnit 基准测试与真实 Paper `1.21.11-133` + 自托管 Hub 端到端实测，绝无理论估测或注水：

| 验证维度 | 实测结果 | 真实工作负载与机制说明 |
| :--- | :--- | :--- |
| **`.yqseg` 混合取证存储开销** | **`274–279 KiB`**（`~0.56–0.57 B/逻辑事件`） | `500,000` 条方块/容器/爆炸/突发混合负载，物理记录约 `1.35 B/条`，`0` 丢包 |
| **30 天空间取证检索耗时** | **`9–16 ms`**（`findNearbySuspects` `12.8 ms`） | `64×64` SuperChunk `1024-bit` 行为人 Bloom 过滤 + 轻量 SQLite 目录索引 |
| **O(1) 过期保留期清理** | **`1.2–8.8 ms`** | 直接 `Files.delete()` 删除过期 `.yqseg` 不可变段，零 SQLite `VACUUM` 卡顿 |
| **离线双栈 IPv4/IPv6 查询** | **`1.39 µs` 均值**（冷启 **`8 ms`**） | 10 万次压测，`96,890` 实测开源网段无锁索引（可选叠加 `584,848` 条 `iptoasn`） |
| **Paper `1.21.11-133` 实测主线程开销** | **`0.2 ms` 空载 MSPT** | `65,536 × 32B`（`2.0 MiB`）无锁 Vyukov MPSC 环形缓冲区，零 Tick 线程磁盘 I/O |
| **自动化验证覆盖** | **`220+` 项测试全绿**（`0` 失败） | 覆盖全部 9 个 Java 模块 + Paper 1.21.11 / Hub / WebUI 真实联调闭环 |

<details>
<summary><strong>透明说明：什么事件保持 100% 单格无损，什么事件执行突发折叠？</strong></summary>

<br />

- **100% 单格无损（绝不折叠）**：全部容器交互（`chest`、`barrel`、`shulker_box`、`hopper`、`furnace`、`create:item_vault` 等）、高价值方块（`beacon`、`spawner`、`dragon_egg`、`diamond_ore/block`、`netherite*`、`ancient_debris`、放置/破坏的 `tnt`、含完整 UTF-8 文本的告示牌）、关键安全动作（`TNT_PRIME`、`EXPLOSION`、`ADMIN_COMMAND`、`PERMISSION_CHANGE`、`FIRE_LAVA_PLACE`、`EMERGENCY_BRAKE`、含原生 `/fill` `/clone` 目标区域包围盒的 `BULK_EDIT`）、跨领地操作、正常人为建筑/破坏（`<=31` 方块 / 5 秒 / SuperChunk），以及每区块每 10 秒内前 `10` 个 NPC/盔甲架/`Mannequin` 生成事件。
- **无损归属突发折叠（仅限高频机械/刷怪风暴）**：仅针对超过阈值的高频批量事件（机械动力 Deployer/FakePlayer/动态结构、活塞高频刷石机、超过 10 个/10秒/区块的实体风暴），按 5 秒 / 64 格窗口折叠为单条摘要，**完整保留**执行者、通过 1–2 格邻接追踪解析的真实责任人 `causeName`、三维包围盒（AABB）、精确计数、时间跨度与 Top-3 材质分布。

</details>

---

## 系统架构与零信任隐私

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img alt="YunqiSentinel 三列式系统架构与零信任联邦通道拓扑图" src="docs/assets/architecture-dark.svg" width="100%" />
  </picture>
</div>

### 分级隐私共享闸门（`ConsentTier 0–3`）

所有出站请求均经过失败关闭（Fail-Closed）的隐私闸门，默认停留在 **Tier 0**；盗版/离线模式账号（`OFFLINE_LOCAL`）在设计层面严格禁止外发至任何联邦 Hub。

| 层级 | 配置值 | 外发数据与适用场景 |
| :--- | :--- | :--- |
| **Tier 0（默认）** | `TIER_0_LOCAL_ONLY` | **零网络外发** — 完整使用本地 `.yqseg` 取证、离线 IP 库、`/report` 与异常监控，纯单服自治。 |
| **Tier 1** | `TIER_1_READ_ONLY` | **只读查询** — 拉取正版/基岩账号风险画像、处罚提示与 STH 一致性校验，零本地数据上传。 |
| **Tier 2** | `TIER_2_VERIFIED_EVIDENCE` | **最小化签名取证** — 提交经 Ed25519 签名与字段脱敏的举报证据包、异常告警、处罚同步与公开申诉。 |
| **Tier 3（显式开启）** | `TIER_3_EVASION_TELEMETRY` | **伪匿名化规避信号** — 仅上传 30 天轮换 `HMAC-SHA256` 令牌与粗粒度 ASN 标签；Hub 服务端对任何含明文 IP 的载荷直接返回 `HTTP 400`。 |

### 硬性零采集承诺（可由服主本地自证）

- **零私聊与敏感令牌采集**：内置过滤器自动跳过 `37+` 条私聊/队伍/公会/登录鉴权指令，并强制脱敏 `/ys join` 与 `/report appeal` 凭证。
- **零商业机密与插件扫描**：绝不读取或上传服务器插件列表、模组 JAR、`server.properties`、数据库连接串、玩家经济数据或客户端硬件指纹（HWID）。
- **零明文 IP 落盘与传输**：所有规避关联均基于 30 天自动轮换且到期内存物理清零的 `HMAC-SHA256` 令牌，Hub 侧同步强制执行 30 天 TTL 清除。
- **本地出站透明账本（`egress-audit.jsonl`）**：开启出站审计后，每一笔离开本服的 HTTP 请求（路径、字节数、SHA-256 与脱敏预览）均留存本地 JSONL 日志，商业服安全团队可随时独立核查。详见 [隐私承诺与数据治理规范（PRIVACY.md）](PRIVACY.md)。

---

## 平台与模组兼容矩阵（100% 如实标注）

| 平台 / 生态组件 | 当前状态 | 实测细节与边界说明 |
| :--- | :--- | :--- |
| **Paper `1.21.1 – 1.21.11`** | **v1.0.0 已交付 · 实测验证** | 已在 `Paper 1.21.11-133` 多服联调实测（`0.2 ms` 空载 MSPT） |
| **Purpur `1.21.x`** | **v1.0.0 已交付 · 原生支持** | 与 Paper 插件单 JAR 完全通用 |
| **Folia `1.21.x`** | **v1.0.0 已交付 · 原生支持** | 声明 `folia-supported: true`，全量采用区域/实体/异步调度器与无锁环形缓冲区 |
| **Velocity `3.4+`** | **v1.0.0 已交付 · 独立边缘包** | `YunqiSentinel-Velocity-1.0.0.jar`（`385 KB`）负责入服前双栈 IP 与风险预检 |
| **Paper `1.21.9 – 1.21.11` 原生 `MANNEQUIN`** | **v1.0.0 已交付 · 实测验证** | 完整审计 `MANNEQUIN` 生成并防护实体卡服风暴 |
| **Floodgate / Geyser（基岩版）** | **v1.0.0 已交付 · 原生识别** | 自动识别标准基岩 UUID（`msb == 0L`）并归入 `BEDROCK_XUID` 命名空间 |
| **Citizens NPC / LuckPerms** | **v1.0.0 已交付 · 原生适配** | 识别 Citizens NPC 元数据；适配 LuckPerms 权限节点与高危权限变更审计 |
| **原版 `/fill` & `/clone` 批量编辑** | **v1.0.0 已交付 · 原生支持** | 解析目标区域三维包围盒并写入 `BULK_EDIT` 无损取证记录 |
| **Create（机械动力）混合端** | **v1.0.0 已交付（Bukkit 事件端）** | 识别 Deployer / FakePlayer / `create:item_vault` 并执行 1–2 格邻接归属解析 |
| **原生 Fabric / NeoForge / Forge 模组端** | **v1.1+ 规划中（SPI 已就绪）** | 核心 6 个纯 Java 模块零 Bukkit 依赖；原生适配与无 Bukkit 事件的 NMS 移动结构接入见 [PLATFORM_ADAPTERS.md](docs/PLATFORM_ADAPTERS.md) |
| **WorldEdit / FAWE 原生 `Extent` 钩子** | **v1.1+ 规划中** | 计划提供独立插件桥接，直接捕获异步大范围编辑操作 |

---

## 文档导航与源码构建

| 文档 | 内容摘要 |
| :--- | :--- |
| [发版说明 · RELEASE_NOTES_v1.0.0.md](docs/RELEASE_NOTES_v1.0.0.md) | 面向普通服主的 30 秒下载选包与零门槛安装手册（中英双语） |
| [系统架构设计 · ARCHITECTURE.md](docs/ARCHITECTURE.md) | 9 模块依赖图、`.yqseg` 存储格式、风险数学模型与 Merkle 审计设计 |
| [联邦 Hub API 参考 · API.md](docs/API.md) | REST 与 SSE 接口规范、`X-YS-*` Ed25519 签名头、RBAC 与申诉端点 |
| [多平台适配与 SPI 指南 · PLATFORM_ADAPTERS.md](docs/PLATFORM_ADAPTERS.md) | `PlatformAdapter` SPI 规范与 Fabric / NeoForge 扩展蓝图 |
| [安全策略与威胁模型 · SECURITY.md](SECURITY.md) | 密码学原语域分离、防重放、抗分叉机制与安全漏洞私密披露流程 |
| [隐私承诺与合规对齐 · PRIVACY.md](PRIVACY.md) | `ConsentTier`、零采集边界、`egress-audit.jsonl` 自查命令与 GDPR/PIPL 对齐 |
| [更新日志 · CHANGELOG.md](CHANGELOG.md) | 版本演进记录与完整实测基准归档 |
| [贡献指南 · CONTRIBUTING.md](CONTRIBUTING.md) | 本地开发环境、代码规范与 PR 提交流程（行为准则见 [CODE_OF_CONDUCT.md](.github/CODE_OF_CONDUCT.md)） |

<details>
<summary><strong>从源码构建（JDK 21 / Node.js 24+ & pnpm 10+）与模块结构</strong></summary>

```text
YunqiSentinel/
├── sentinel-api/        # 纯 Java 21 DTO、枚举、PlatformAdapter SPI（零平台依赖）
├── sentinel-crypto/     # Ed25519、RFC 8785 JCS、ReplayGuard、RFC 9162 Merkle、IP 伪匿名化
├── sentinel-ipdb/       # 无锁双栈 IPv4/IPv6 CIDR + ASN 索引、12+ 开源情报源与国内加速器库
├── sentinel-forensics/  # 32B 无锁环形缓冲区、因果污点追踪、突发折叠、.yqseg Zstd-3 编解码
├── sentinel-risk/       # 双轴 T/R 评分、规避关联、EigenTrust 节点信誉、反管理员滥权检测
├── sentinel-client/     # Java 21 HttpClient、ConsentTier 闸门、出站审计日志、离线重放队列
├── sentinel-hub/        # Javalin 6.7 REST + SSE 联邦 Hub、SQLite WAL / PostgreSQL、内嵌 WebUI
├── sentinel-paper/      # Paper 1.21.x / Purpur / Folia 插件与零模组原生箱子 GUI
├── sentinel-velocity/   # Velocity 3.4+ 边缘预检代理插件（385 KB）
├── webui/               # React 19 + TypeScript + Vite 6 安全运维控制台
├── docker/              # 非 root 多阶段 Dockerfile 与 docker-compose.yml
└── scripts/             # install-hub.sh（Linux/macOS）与 install-hub.ps1（Windows）
```

```bash
# 运行全部 9 个 Java 模块的 220+ 项单元与集成测试
./gradlew test

# 打包全部单 JAR 产物至 dist/（自动内嵌编译后的 WebUI）
./gradlew packageRelease
```

</details>

---

## 路线图与版本边界

- **v1.0.0（已发布）**：Paper / Purpur / Folia 单 JAR 离线引擎、Velocity 3.4+ 代理边缘防护、自托管单 JAR / Docker 联邦 Hub、内置 React 19 中英双语控制台、`.yqseg` 无损+突发折叠取证、全球 96,890 网段双栈离线 IP 库、抗滥权与 RFC 9162 Merkle 审计闭环。
- **v1.1+（规划中）**：原生 Fabric / NeoForge 模组适配器（含无 Bukkit 事件的 NMS 机械动力移动结构归属）、WorldEdit / FAWE 原生 `Extent` 钩子、跨联邦独立 Witness STH 联签网络。
- **刻意不纳入 v1.0 的功能边界**：本版本**不提供** AI 自动定罪裁决、不替代 CoreProtect 全量方块回档、不包含 3D 录像回放及独立手机 App —— 保持核心确定性、可密码学复验、极致轻量化与零黑箱风险。

---

<div align="center">

<img src="docs/assets/logo.svg" alt="YunqiSentinel Logo" width="44" />

<p>
  <strong>开源协议：<a href="LICENSE">Mozilla Public License 2.0 (MPL-2.0)</a></strong><br />
  <sub>文件级弱著佐权 — 允许商业服与闭源插件自由共存与部署，修改云栖哨兵自身源码文件时回馈社区。</sub>
</p>

<p>
  <a href="https://github.com/abc123669/YunqiSentinel/releases/latest">下载最新版</a> ·
  <a href="https://github.com/abc123669/YunqiSentinel/issues/new/choose">反馈问题 / 误报申诉</a> ·
  <a href="SECURITY.md">私密报告安全漏洞</a> ·
  <a href="CONTRIBUTING.md">参与贡献</a>
</p>

</div>
