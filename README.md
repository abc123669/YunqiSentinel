# YunqiSentinel（云栖卫士）

[English](README_EN.md) | 简体中文

面向 Minecraft 服务器与代理网络的轻量级安全、本地取证、离线双栈 IP 情报与联邦治理平台。全部核心引擎基于纯 Java 21 实现，支持单 JAR 离线运行，也可接入自托管的开源联邦 Hub（内置 SQLite WAL 与 React 运维控制台）。

- 运行环境：Java 21+，Paper 1.21.x / Purpur / Folia，Velocity 3.4+
- 开源协议：[MPL-2.0](LICENSE)（文件级弱著佐权，商业服与闭源插件可共存）

## 项目缘起与设计原则

Minecraft 社区服在面对恶意破坏和跨服作恶时，长期存在五类结构性难题：

1. **内部特权滥用与破坏**：管理员或被盗 OP 账号批量点燃 TNT、刷出大量 NPC / Mannequin / 盔甲架拖垮服务器 TPS，或者利用创世神与指令权限破坏建筑后删除记录。
2. **多号规避封禁**：破坏者更换小号或切换服务器继续作案，传统单服封禁难以追踪行为关联。
3. **跨服误封与黑名单武器化**：中心化黑名单往往凭单服截图或口头指控全局封禁玩家，缺乏独立复核与申诉通道。
4. **共享 IP 误伤**：直接自动封禁 IP 会连带误伤手机蜂窝网络 CGNAT、校园网、家庭同网玩家，以及使用网易 UU、迅游等国内游戏加速器的正常玩家。
5. **服主作恶与历史篡改**：恶意服主可能伪造日志、批量刷假举报打压竞争对手，或事后静默修改审计记录。

YunqiSentinel 通过具体的工程约束逐项应对这些问题：

- **特权账号同等审计**：默认开启 `anomaly-monitor.audit-privileged-actors: true`，OP、管理员与服主的异常行为同样写入取证链。针对特权账号或同集群关联目标的举报会自动升级为 `ESCALATED_STEWARD`，原服所在运营集群的审核员被强制回避（接口返回 HTTP 403），不能参与投票或申诉裁决。
- **保留 100% 本地自治**：联邦 Hub 只提供带密码学签名的取证包、风险评分与透明记录，从不替成员服强制封禁玩家。成员服在 `config.yml` 中按通缉等级 `L0` 至 `L5` 自行决定处置动作（如提醒、软隔离或拒绝进服）；来自其他服务器的处罚同步事件仅作为透明提示展示，不会自动踢出玩家。
- **单服与单集群风险上限**：联邦评分按运营集群聚合而非按服务器数量叠加，并施加单集群上限（`M_cap = 26`，`tau = 45`）。单个服务器或同一服主名下任意数量的服务器，最高只能将玩家风险推至 `L2_CAUTION`（`R_fed <= 43.9`）。升至 `L3` 及以上必须有独立集群交叉印证与独立复核。
- **零盲目自动封 IP**：规避关联器将网络相似度得分严格封顶在 `S_net <= 35`，并按同 IP 活跃账号数和 ASN 类型（CGNAT、国内加速器、校园网、住宅宽带）进行衰减。系统内置 `autoBanAllowed == false` 约束，高分关联仅触发人工复核或短期软隔离。
- **默认零外发与可验证隐私**：插件默认运行在 `TIER_0_LOCAL_ONLY` 模式，不会向外部发送任何数据包。原始 IP 从不落盘，也不会上传至联邦 Hub；本地规避关联和显式开启的 Tier 3 遥测均使用每 30 天自动轮换并内存清零销毁的 HMAC-SHA256 令牌。开启 `egress-audit-enabled: true` 后，所有出站请求都会以脱敏 JSONL 格式写入 `egress-audit.jsonl` 供服主核查。
- **密码学防篡改与作恶熔断**：核心加密基于纯 Java 21 JCA 的 Ed25519（RFC 8032）、RFC 8785 JCS 规范化 JSON、四阶段防重放 `ReplayGuard` 以及 RFC 9162 Merkle 透明审计日志（支持 STH 签名树头与一致性证明）。提交篡改证据包的节点会立即触发吊销熔断（`slashFactor = 0.0`）；近 90 天裁决数不少于 10 起且申诉翻案率超过 20% 的节点会自动降权为只读。
- **实验性紧急熔断默认关闭**：`emergency-brake.enabled` 默认为 `false`，仅监测和留证，不干扰正常服主指令。需要自动拦截正在进行的炸服或刷实体风暴时，可通过 `config.yml` 或 `/ys brake on` 显式开启。

## 一分钟快速上手

### 1. Paper 1.21.x / Purpur / Folia 单服部署（零外部依赖）

1. 从 Releases 下载 `YunqiSentinel-Paper-1.0.0.jar`（或通过源码执行 `./gradlew packageRelease` 在 `dist/` 生成），放入服务器的 `plugins/` 目录。
2. 使用 Java 21+ 启动服务器。插件默认处于 `TIER_0_LOCAL_ONLY` 离线自治模式，自动启用 `.yqseg` 列式取证、离线双栈 IP 情报、`/report` 界面与 `/ys` 控制中心，无需 MySQL、Redis 或任何 API Key。
3. 在游戏内或控制台运行 `/ys doctor` 检查取证引擎、离线 IP 库和节点指纹状态。

### 2. 自托管联邦 Hub（可选，含内置 React 控制台与 SQLite WAL）

需要跨服联防、集中复核和公开申诉页面时，可在任意 Java 21+ 主机或 Docker 环境启动联邦 Hub。首启会自动生成加密 Ed25519 密钥对、SQLite WAL 数据库和初始化凭证文件 `bootstrap-credentials.txt`（包含 Owner 令牌、独立 Reviewer 令牌及单次服务器邀请命令）。

**方式 A：单 JAR 初始化并启动**

```bash
java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --init --data-dir ./hub-data --port 18080 --public-url https://hub.example.com

java -Xms64m -Xmx256m -jar YunqiSentinel-Hub-1.0.0.jar \
  --data-dir ./hub-data --port 18080
```

**方式 B：一键引导脚本（Linux / macOS / Windows）**

```bash
# Linux / macOS（可选 --install-systemd 生成并安装 systemd 服务）
./scripts/install-hub.sh --port 18080 --public-url https://hub.example.com
```

```powershell
# Windows PowerShell
.\scripts\install-hub.ps1 -Port 18080 -PublicUrl "https://hub.example.com"
```

**方式 C：Docker Compose（默认零配置 SQLite WAL，大集群可选 PostgreSQL 17）**

```bash
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml exec sentinel-hub cat /data/bootstrap-credentials.txt

# 万人以上联邦集群可在 .env 中配置 YS_DB_URL / YS_DB_USER / YS_DB_PASSWORD 后启用 postgres profile：
# docker compose -f docker/docker-compose.yml --profile postgres up -d
```

启动后访问 `http://localhost:18080/` 打开内置运维控制台，使用 `bootstrap-credentials.txt` 中的 Owner 或 Reviewer 令牌登录。

### 3. 一行命令将成员服接入联邦 Hub

复制 `bootstrap-credentials.txt` 中（或在 WebUI 的 Nodes 页面生成）的邀请命令，在目标 Paper 服务器控制台或服主聊天栏执行：

```text
/ys join https://hub.example.com ys_join_<一次性邀请令牌>
```

该命令会自动使用本服 Ed25519 私钥完成所有权证明注册、固定 Hub 公钥与初始 Merkle STH、将隐私共享层级切换为 `TIER_2_VERIFIED_EVIDENCE` 并写回 `config.yml`。

### 4. Velocity 3.4+ 代理边缘防护（可选）

1. 将 `YunqiSentinel-Velocity-1.0.0.jar` 放入 Velocity 的 `plugins/` 目录并重启，首次启动会在 `plugins/yunqisentinel/velocity-config.json` 生成安全的本地默认配置。
2. 使用 `/ysproxy status`、`/ysproxy doctor`、`/ysproxy ip <IP|refresh>` 检查边缘状态，需要接入联邦时执行 `/ysproxy join <hubUrl> <enrollmentToken>`。
3. 若后端 Paper 位于已开启正版转发的 Velocity 之后，请在 Paper 的 `config.yml` 中将 `federation.proxy-online-mode` 设为 `true`。

## 命令速查表

玩家侧只暴露 `/report`（别名 `/ysreport`）一个入口，管理侧只暴露 `/ys`（别名 `/yunqisentinel`、`/sentinel`）一个入口。

### 玩家命令

| 命令 | 权限 | 说明 |
| :--- | :--- | :--- |
| `/report` | `yunqisentinel.report` | 打开免客户端模组的原生箱子举报界面 |
| `/report here [半径] [天数]` | `yunqisentinel.report` | 无截图追查当前坐标附近过去 15 至 30 天的方块/容器/爆炸/实体嫌疑记录，支持点击一键举报并自动附加签名取证包 |
| `/report <玩家名> <原因...>` | `yunqisentinel.report` | 直接举报指定玩家并自动采集附近本地取证记录签名提交 |
| `/report submit <玩家名> <分类> <原因...>` | `yunqisentinel.report` | 指定事件分类提交举报 |
| `/report appeal <案件号> <申诉凭证> <申诉说明...>` | `yunqisentinel.appeal` | 玩家凭案件号与申诉凭证自助发起申诉（无需管理员账号） |

### 管理员与服主命令（Paper / Folia）

| 命令 | 最低权限 | 说明 |
| :--- | :--- | :--- |
| `/ys` | `yunqisentinel.staff` | 游戏内打开管理员控制中心 GUI；控制台输出核心状态摘要 |
| `/ys wizard [tier <TIER_0..3> \| lang <zh_CN\|en_US>]` | `staff` / `admin` / `owner` | 查看配置向导、切换隐私共享层级或切换中英文显示 |
| `/ys join <hubUrl> <enrollmentToken> [clusterId]` | `yunqisentinel.owner` | 一键完成 Ed25519 注册并接入联邦 Hub |
| `/ys doctor` | `yunqisentinel.staff` | 节点自检：平台版本、MSPT、`.yqseg` 磁盘占比、离线 IPDB 条目、Hub 连通性、STH 固定状态与熔断开关 |
| `/ys inspect [半径] [天数] [行为人]` | `yunqisentinel.staff` | 查询当前位置空间取证记录；控制台可用 `/ys inspect <世界> <x> <y> <z> [半径] [天数] [行为人]` |
| `/ys risk <玩家名\|UUID>` | `yunqisentinel.staff` | 查询本地与联邦混合计算的信任度 `T`、动态风险 `R`、通缉等级与他服处罚提示 |
| `/ys ip <IP地址\|refresh>` | `staff` / `admin` | 离线查询 IPv4/IPv6 归属与风险标签，或异步刷新开源情报源 |
| `/ys report <玩家名> <分类> <原因...>` | `yunqisentinel.admin` | 由管理员发起带签名取证包的分类举报 |
| `/ys punish <玩家名> <动作> <原因...>` | `yunqisentinel.admin` | 发布签名处罚事件（`DENY_JOIN`、`TEMP_BAN`、`SOFT_QUARANTINE`、`STAFF_ALERT`） |
| `/ys revoke <处罚事件ID> <撤销原因...>` | `yunqisentinel.admin` | 在本地与联邦 Hub 同步撤销指定处罚记录 |
| `/ys quarantine <玩家名> [off]` | `yunqisentinel.admin` | 对目标启用或解除软隔离观察（只读限制，阻止破坏、开箱与危险指令） |
| `/ys brake [on\|off]` | `staff` / `owner` | 查看或切换实验性紧急熔断开关 |
| `/ys purge [天数]` | `yunqisentinel.owner` | 执行 O(1) 过期 `.yqseg` 数据段清理 |
| `/ys simulate <tnt\|npc> <演员名> [次数] [privileged\|admin]` | `yunqisentinel.admin` | 安全合成异常演练（不修改真实世界方块），验证告警、熔断与签名上报链路 |
| `/ys update` | `yunqisentinel.staff` | 异步非阻塞检查 GitHub Release 新版本 |
| `/ys reload` | `yunqisentinel.admin` | 热重载 `config.yml` 并重建客户端配置 |

### Velocity 代理命令

| 命令 | 权限 | 说明 |
| :--- | :--- | :--- |
| `/ysproxy status`（别名 `/ysv`） | `yunqisentinel.admin` | 查看代理节点身份、共享层级、IPDB 规模与当前策略 |
| `/ysproxy doctor` | `yunqisentinel.admin` | 异步检测代理端 IPDB、Hub 连通性与 STH 一致性 |
| `/ysproxy ip <IP地址\|refresh>` | `yunqisentinel.admin` | 毫秒级查询双栈 IP 判定与代理边缘处置结果，或刷新开源 IP 库 |
| `/ysproxy join <hubUrl> <enrollmentToken>` | `yunqisentinel.admin` | 将 Velocity 节点注册至联邦 Hub |
| `/ysproxy reload` | `yunqisentinel.admin` | 重载 `velocity-config.json` |

## 实测性能与验证指标

以下指标均来自本仓库实际构建、基准测试以及真实 Paper 1.21.11 服务器与浏览器联调验证：

| 验证维度 | 实测结果 | 测试条件与说明 |
| :--- | :--- | :--- |
| 本地列式取证存储开销（`.yqseg`） | `0.562 B / 逻辑事件`（总计 `274 KiB`） | 500,000 条混合方块/容器/爆炸/突发事件负载，Zstd-3 列式编码 + 突发折叠 |
| 30 天空间取证查询耗时 | `9.0 ms` | 基于 64×64 SuperChunk 块级 Bloom 过滤与 SQLite 轻量目录索引 |
| 过期数据保留期清理耗时 | `1.18 ms` | O(1) 按段直接 `Files.delete()` 删除过期 `.yqseg` 文件，无数据库碎片整理 |
| 离线双栈 IPv4/IPv6 查询延迟 | `1.39 µs / 次` | 无锁不可变 Trie/二分索引，加载 96,890 条真实全球开源情报网段 |
| 自动化测试套件 | `220+` 项测试全部通过 | 覆盖全部 9 个 Gradle Java 模块（密码学、取证、IPDB、风控、客户端、Hub、Paper、Velocity） |
| 真实环境端到端联调 | 通过 | Paper `1.21.11` + 自托管 Hub + 内置 WebUI 全链路验证 `/ys join`、`/report`、`/ys punish`、`/ys simulate`、复核投票、申诉翻案与 Merkle 一致性证明 |

## 模块结构与源码构建

```text
YunqiSentinel/
├── sentinel-api/        # 纯 Java 21 共享 DTO、枚举、PlatformAdapter SPI
├── sentinel-crypto/     # Ed25519、RFC 8785 JCS、ReplayGuard、RFC 9162 Merkle、IpPseudonymizer
├── sentinel-ipdb/       # 无锁双栈 IPv4/IPv6 CIDR + ASN 索引、开源情报目录与国内加速器清单
├── sentinel-forensics/  # 32B 无锁环形缓冲区、因果污点追踪、突发折叠、.yqseg Zstd-3 编解码
├── sentinel-risk/       # 双轴信任/风险评分、规避关联、EigenTrust 节点信誉、管理员滥权检测
├── sentinel-client/     # Java 21 HttpClient、ConsentTier 闸门、出站审计日志、离线重放队列
├── sentinel-hub/        # Javalin 6.7 REST + SSE 联邦 Hub、SQLite WAL / PostgreSQL、内嵌 WebUI
├── sentinel-paper/      # Paper 1.21.x / Purpur / Folia 插件与原生箱子 GUI
├── sentinel-velocity/   # Velocity 3.4+ 边缘预检代理插件
├── webui/               # React 19 + TypeScript + Vite 6 安全运维控制台源码
├── docker/              # 多阶段 Dockerfile 与 docker-compose.yml
└── scripts/             # Linux/macOS (install-hub.sh) 与 Windows (install-hub.ps1) 一键安装脚本
```

本地构建与测试需要 JDK 21（构建前端需 Node.js 24+ 与 pnpm 10+）：

```bash
# 运行全部 9 个 Java 模块的单元与集成测试
./gradlew test

# 打包全部可分发单 JAR 产物至 dist/
./gradlew packageRelease
```

打包产物位于 `dist/`：`YunqiSentinel-Paper-1.0.0.jar`、`YunqiSentinel-Hub-1.0.0.jar`、`YunqiSentinel-Velocity-1.0.0.jar`。

## 相关文档

- [系统架构设计（ARCHITECTURE.md）](docs/ARCHITECTURE.md)
- [联邦 Hub HTTP / SSE 接口文档（API.md）](docs/API.md)
- [多平台适配器与 SPI 扩展指南（PLATFORM_ADAPTERS.md）](docs/PLATFORM_ADAPTERS.md)
- [安全策略与密码学威胁模型（SECURITY.md）](SECURITY.md)
- [隐私承诺与数据治理规范（PRIVACY.md）](PRIVACY.md)
- [贡献指南（CONTRIBUTING.md）](CONTRIBUTING.md)
- [开源许可证（MPL-2.0）](LICENSE)
