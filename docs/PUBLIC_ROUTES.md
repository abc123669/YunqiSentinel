# 公网最小路由清单与反向代理部署指南 · Minimal Public Route List & Reverse Proxy Guide (`v1.1.0`)

**简体中文** · [English](#english--minimal-public-route-list--reverse-proxy-guide)

---

## 简体中文 · `https://sentinel.yunqimc.cn` 公网最小暴露清单

YunqiSentinel `v1.1.0` 采用**只读拉取 + Ed25519 整包签名 + RFC 9162 透明度校验**架构：新服开箱即可从官方根地址（`https://sentinel.yunqimc.cn`）安全接收风险情报，**无需邀请码、不内置任何秘密、不上传任何玩家 UUID/IP 或服务器数据**。

因此，若官方 Hub 仅需支撑新服开箱接收签名风险情报，公网反向代理（Nginx / Caddy）**仅需放行以下 4 条根路径只读 `GET` 接口**；管理面板、投票、邀请、举报写入与 WebUI 均可保持完全内网隔离。

### 1. Tier A — 新服开箱接收官方签名情报所需**最小公网路由**（仅 4 条根路径只读 `GET`）

| # | 公网路径（`https://sentinel.yunqimc.cn`） | 上游 Rust Hub 路径 | 允许方法 | 鉴权 | 用途与缓存建议 |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `/api/v1/health` | `/api/v1/health` | `GET` / `HEAD` | 公开 | 健康检查、Hub 公钥与 Merkle 根摘要 |
| 2 | `/api/v1/intel/feed` | `/api/v1/intel/feed` | `GET` / `HEAD` | 公开 | **新增**：`YS-INTEL-FEED-V1` Ed25519 签名风险情报快照，支持 `ETag` / `If-None-Match` 返回 `304 Not Modified`，`Cache-Control: public, max-age=60` |
| 3 | `/api/v1/audit/sth` | `/api/v1/audit/sth` | `GET` / `HEAD` | 公开 | RFC 9162 签名树头（`SignedTreeHead`），用于首次 TOFU 锚定与防回滚校验 |
| 4 | `/api/v1/audit/consistency` | `/api/v1/audit/consistency` | `GET` / `HEAD` | 公开 | RFC 9162 仅追加一致性证明（`?from=<M>&to=<N>`），防止日志分叉篡改 |

> **安全边界**：上述 4 条接口**全部为纯只读 `GET`**，不接收任何客户端写操作，不要求 `X-YS-*` 或 `Authorization` 头，可安全叠加 CDN / Nginx 缓存与速率限制。

### 2. Tier B — 可选扩展路由（仅当决定向社区开放主动加入 `/ys join`、证据上报或玩家自助申诉时放行）

| 公网路径 | 允许方法 | 鉴权要求 | 用途 |
| :--- | :---: | :--- | :--- |
| `/api/v1/servers/register` | `POST` | 一次性邀请令牌 + Ed25519 PoP | 成员服通过 `/ys join` 注册节点公钥 |
| `/api/v1/reports` | `POST` | 已注册节点 `X-YS-*` Ed25519 签名 | 提交 `TIER_2` 签名取证包 |
| `/api/v1/anomalies` | `POST` | 已注册节点 `X-YS-*` Ed25519 签名 | 提交实时异常告警 |
| `/api/v1/punishments` | `GET`, `POST` | `POST` 须 `X-YS-*` 签名 | 跨服处罚同步与拉取 |
| `/api/v1/punishments/{id}/revoke` | `POST` | 发起集群或 `MODERATOR+` | 撤销已发布处罚 |
| `/api/v1/players/{query}/risk` | `GET` | 公开（仅限已加入联邦的 `TIER_1+` 实时查询） | 按 UUID 查询单人风险画像 |
| `/api/v1/appeals` | `POST` | 仅凭 `(reportId, appealToken)` | 玩家自助提交翻案申诉 |
| `/api/v1/evasion/telemetry` | `POST` | 已注册节点 `X-YS-*`（仅 `TIER_3` 显式开启） | 轮换 HMAC-SHA256 规避遥测（拒收原始 IP） |

### 3. Tier C — 建议保持内网 / VPN / 零信任隔离的路由（勿对公网裸露）

- `/`（WebUI 管理台）、`/api/v1/auth/verify`、`/api/v1/servers/invite`
- `/api/v1/reports/{id}/vote`、`/api/v1/appeals/{id}/resolve`、`/api/v1/ip/refresh`
- `/api/v1/events/stream`、`/api/v1/servers`、`/api/v1/reports` (`GET`)、`/api/v1/appeals` (`GET`)、`/api/v1/anomalies` (`GET`)、`/api/v1/audit/entries`

### 4. Rust Hub 启动参数与最小 Nginx 反代模板（仅开放 Tier A 4 条只读路由）

Rust Hub 使用 `--public-url https://sentinel.yunqimc.cn` 以根路径模式运行，同时内置 `/sentinel/*` 旧路径兼容路由与签名校验（兼容反代去前缀与保留前缀两种模式，以及旧客户端已配置的 `https://yunqimc.cn/sentinel`）：

```bash
./yunqisentinel-hub \
  --data-dir /var/lib/yunqisentinel \
  --host 127.0.0.1 \
  --port 18080 \
  --public-url https://sentinel.yunqimc.cn
```

```nginx
# 主域名 sentinel.yunqimc.cn 最小公网暴露模板：仅放行官方签名情报必需的 4 条只读 GET 接口
server {
    listen 443 ssl http2;
    server_name sentinel.yunqimc.cn;

    location = /api/v1/health {
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:18080/api/v1/health;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /api/v1/intel/feed {
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:18080/api/v1/intel/feed;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /api/v1/audit/sth {
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:18080/api/v1/audit/sth;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /api/v1/audit/consistency {
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:18080/api/v1/audit/consistency;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # 其余路径默认拒绝（管理端仅走内网/SSH 隧道/Zero-Trust）
    location / {
        return 404;
    }
}
```

#### 可选：旧路径 `https://yunqimc.cn/sentinel` 平滑兼容反代

若已有旧节点配置了 `https://yunqimc.cn/sentinel`，可在 `yunqimc.cn` 站点仅反代同 4 条只读路径到同一 Rust Hub（去前缀或保留 `/sentinel` 前缀均可）：

```nginx
location = /sentinel/api/v1/health            { limit_except GET HEAD { deny all; } proxy_pass http://127.0.0.1:18080/api/v1/health; }
location = /sentinel/api/v1/intel/feed        { limit_except GET HEAD { deny all; } proxy_pass http://127.0.0.1:18080/api/v1/intel/feed; }
location = /sentinel/api/v1/audit/sth         { limit_except GET HEAD { deny all; } proxy_pass http://127.0.0.1:18080/api/v1/audit/sth; }
location = /sentinel/api/v1/audit/consistency { limit_except GET HEAD { deny all; } proxy_pass http://127.0.0.1:18080/api/v1/audit/consistency; }
location ^~ /sentinel/                        { return 404; }
```

### 5. 上线后公网自检命令（由运维在上线后执行）

```bash
curl -sS https://sentinel.yunqimc.cn/api/v1/health | jq '{status,version,hubKeyId,treeSize}'
curl -sSi https://sentinel.yunqimc.cn/api/v1/intel/feed | head -n 20
curl -sS https://sentinel.yunqimc.cn/api/v1/audit/sth | jq '{origin,treeSize,rootHashHex}'
curl -sS "https://sentinel.yunqimc.cn/api/v1/audit/consistency?from=1" | jq '{firstSize,secondSize,proof}'
# 确认管理与写入接口未暴露：应返回 404
curl -sSo /dev/null -w "%{http_code}\n" https://sentinel.yunqimc.cn/api/v1/servers/invite
```

### 6. 主服 JVM 存在不可用 `https.proxyHost` 时的显式直连配置（Paper）

若游戏服宿主可直接访问 `https://sentinel.yunqimc.cn/api/v1/intel/feed`（返回 `200`），但 Paper JVM 启动参数配置了不可用的 `-Dhttps.proxyHost`：
- 默认 `official-intel.direct-connection: false` 会严格遵守 JVM/系统代理，**绝不自动降级**或修改全局代理设置。
- 管理员可在 `plugins/YunqiSentinel/config.yml` 中显式开启：
  ```yaml
  official-intel:
    direct-connection: true
  ```
- 开启后仅令官方只读客户端 `OfficialIntelClient` 的 `HttpClient` 使用 `NO_PROXY`，不改动任何 JVM 全局属性，并完整保留 TLS 校验、Ed25519 验签、RFC 9162 STH 校验与零上传隐私边界。可通过 `/ys intel status` 确认显示 `直连(NO_PROXY)`。

---

## English · Minimal Public Route List & Reverse Proxy Guide

YunqiSentinel `v1.1.0` distributes official risk intelligence via a **pull-only, Ed25519-signed snapshot (`YS-INTEL-FEED-V1`) bound to RFC 9162 Merkle transparency proofs**. Fresh Paper and Velocity servers work out of the box against the root domain `https://sentinel.yunqimc.cn` with **zero invite codes, zero embedded secrets, and zero player or server data uploaded**.

### 1. Tier A — Minimum Public Routes Required for Official Signed Intelligence (4 Root Read-Only `GET` Endpoints)

| # | Public Path (`https://sentinel.yunqimc.cn`) | Upstream Rust Hub Path | Methods | Auth | Purpose |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `/api/v1/health` | `/api/v1/health` | `GET` / `HEAD` | Public | Hub health, version, Hub public key & Merkle root |
| 2 | `/api/v1/intel/feed` | `/api/v1/intel/feed` | `GET` / `HEAD` | Public | **New**: Ed25519-signed risk intelligence snapshot (`ETag` / `304 Not Modified`, `Cache-Control: public, max-age=60`) |
| 3 | `/api/v1/audit/sth` | `/api/v1/audit/sth` | `GET` / `HEAD` | Public | RFC 9162 Signed Tree Head for TOFU binding & rollback detection |
| 4 | `/api/v1/audit/consistency` | `/api/v1/audit/consistency` | `GET` / `HEAD` | Public | RFC 9162 append-only consistency proofs (`?from=&to=`) |

### 2. Tier B — Optional Routes (Only If Enabling Community `/ys join`, Evidence Submissions, or Public Appeals)

- `POST /api/v1/servers/register` (one-time invite token + Ed25519 PoP)
- `POST /api/v1/reports` & `POST /api/v1/anomalies` (`X-YS-*` Ed25519 signed)
- `GET` / `POST /api/v1/punishments`, `POST /api/v1/punishments/{id}/revoke`
- `GET /api/v1/players/{query}/risk`
- `POST /api/v1/appeals` (authenticated by `reportId` + `appealToken`)
- `POST /api/v1/evasion/telemetry` *(Tier 3 explicit opt-in only; raw IPs rejected with 400)*

### 3. Tier C — Keep Private / Internal (VPN, SSH Tunnel, or Zero-Trust Only)

- `/` (WebUI admin workbench), `/api/v1/auth/verify`, `/api/v1/servers/invite`, `/api/v1/reports/{id}/vote`, `/api/v1/appeals/{id}/resolve`, `/api/v1/ip/refresh`, `/api/v1/events/stream`, and internal listing endpoints (`GET /servers`, `GET /reports*`, `GET /appeals`, `GET /anomalies`, `GET /audit/entries`).

### 4. Root Domain & Legacy `/sentinel` Path Compatibility

- Recommended production startup: `--public-url https://sentinel.yunqimc.cn` (serves root `/api/v1/*` and `/appeals` -> `/#/appeals`).
- `yunqisentinel-hub` also mounts `/sentinel/*` compatibility routes by default (plus any custom `--public-url` prefix or `YS_BASE_PATH`), supporting both **prefix-stripping proxies** (`proxy_pass http://127.0.0.1:18080/;`) and **prefix-preserving proxies** (`proxy_pass http://127.0.0.1:18080;`).
- `v1.1.0` `FederationClient` signs the Hub-relative API path (`/api/v1/...`), while `yunqisentinel-hub` verifies both Hub-relative paths and legacy `v1.0.0` prefixed paths (`/sentinel/api/v1/...`) seamlessly.

### 5. Explicit Direct-Connection Bypass on Paper Servers with Unusable JVM `https.proxyHost`

- By default, `official-intel.direct-connection` is `false` in Paper's `config.yml`, so `OfficialIntelClient` strictly obeys JVM/system proxy settings (`-Dhttps.proxyHost`) with **no automatic fallback**.
- If a Paper server JVM configures an unavailable proxy while the host can reach `https://sentinel.yunqimc.cn/api/v1/intel/feed` directly (`HTTP 200`), administrators can explicitly set `official-intel.direct-connection: true`. This applies `HttpClient.Builder.NO_PROXY` **only** to `OfficialIntelClient`, never modifies global JVM proxy properties, and preserves full TLS, Ed25519 signature, STH consistency, and zero-upload privacy guarantees.
