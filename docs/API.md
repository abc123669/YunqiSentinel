# YunqiSentinel Federation Hub API Reference

Base URL: `http://<host>:18080` (default) or your reverse-proxied HTTPS origin (`YS_PUBLIC_URL`).

- **Content Type:** `application/json; charset=utf-8` (except SSE `text/event-stream` and static WebUI assets under `/`).
- **Max Request Size:** `10 MiB` (`10,485,760` bytes) to accommodate signed forensic evidence bundles.
- **Security Headers:** `X-Content-Type-Options: nosniff` and configurable CORS (`YS_CORS_ALLOW_ORIGIN`, default `*`).
- **Error Envelope:** All `4xx`/`5xx` errors return structured JSON:
  ```json
  { "error": "Human-readable error reason", "status": 400 }
  ```

---

## 1. Authentication & Authorization

The Hub supports two authentication mechanisms evaluated in order:

### 1.1 Bearer Token RBAC (WebUI, Reviewers, Stewards, Automation)
```http
Authorization: Bearer ys_owner_...
```
Only SHA-256 hashes of tokens are stored in `api_tokens`. First-run bootstrap tokens (`ys_owner_...`, `ys_rev_...`) and the initial enrollment token (`ys_join_...`) are printed once and written to `<dataDir>/bootstrap-credentials.txt` (`0600`).

| `GovernanceRole` | Rank | Typical Capabilities |
| :--- | :---: | :--- |
| `READONLY` | 0 | Read-only inspection |
| `MEMBER_SERVER` | 1 | Submit reports, anomalies, punishments, revocations (own cluster), Tier 3 evasion telemetry |
| `MODERATOR` | 2 | Cross-cluster punishment revocation |
| `REVIEWER` | 3 | Vote on non-privileged reports, resolve non-privileged appeals, trigger IPDB refresh |
| `STEWARD` | 4 | Mint `MEMBER_SERVER` invites, vote/resolve `ESCALATED_STEWARD` & privileged-target cases |
| `OWNER` | 5 | Full Hub administration, enroll `STEWARD` nodes |

### 1.2 Ed25519 Signed Server Requests (`X-YS-*` Headers)
Registered Minecraft servers authenticate every write call using pure Ed25519 signatures verified by `ReplayGuard`:

| Header | Description |
| :--- | :--- |
| `X-YS-KeyId` | Server key ID (`srv_<16hex>` derived from SHA-256 of raw 32-byte Ed25519 public key) |
| `X-YS-Timestamp` | Current UTC Unix epoch seconds (must be within `±60s`) |
| `X-YS-Nonce` | Fresh random nonce (8–128 chars; default 128-bit Base64URL) |
| `X-YS-Body-SHA256` | Lowercase hex SHA-256 digest of exact raw HTTP request body bytes |
| `X-YS-Signature` | Unpadded Base64URL Ed25519 signature over `YUNQISENTINEL-REQ-V1\0` + canonical string |
| `X-YS-Idempotency-Key` | Optional client retry idempotency key (sent by `FederationClient`) |

**Canonical Request String (newline `\n` delimited):**
```text
YUNQISENTINEL-REQ-V1
<UPPERCASE_HTTP_METHOD>
<REQUEST_PATH_WITH_OR_WITHOUT_QUERY>
<KEY_ID>
<TIMESTAMP_SEC>
<NONCE>
<BODY_SHA256_HEX>
```

**4-Stage `ReplayGuard` Errors:** `401 Unauthorized` (missing headers, timestamp outside `±60s`, body hash mismatch, unknown `keyId`, invalid Ed25519 signature), `409 Conflict` (`REPLAY_DETECTED`), `429 Too Many Requests` (`REPLAY_CACHE_FULL`).

---

## 2. Endpoint Summary

| Method | Path | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Hub health, version, Merkle root & live stats |
| `GET` | `/api/v1/intel/feed` | Public (`ETag` / `304`) | **v1.1.0**: Pull-only Ed25519-signed risk intelligence feed (`YS-INTEL-FEED-V1`, zero player/server data upload) |
| `POST` | `/api/v1/auth/verify` | Bearer or `X-YS-*` | Validate credentials & return caller RBAC identity |
| `GET` | `/api/v1/events/stream` | Public | Live Server-Sent Events (SSE) security feed |
| `GET` | `/api/v1/servers` | Public | List registered member server nodes & credibility |
| `POST` | `/api/v1/servers/invite` | `STEWARD+` | Create single-use server enrollment invite + `/ys join` |
| `POST` | `/api/v1/servers/register` | Invite or `STEWARD+`, plus Ed25519 PoP | Register server node Ed25519 public key |
| `GET` | `/api/v1/reports` | Public | List federation reports (`?status=&target=&limit=`) |
| `POST` | `/api/v1/reports` | `MEMBER_SERVER+` | Submit incident report + signed `EvidenceBundle` |
| `GET` | `/api/v1/reports/{id}` | Public | Full report detail, bundle, votes & crypto verification |
| `POST` | `/api/v1/reports/{id}/vote` | `REVIEWER+` (recused) | Cast `CONFIRM` / `REJECT` / `ESCALATE` quorum vote |
| `GET` | `/api/v1/players/{query}/risk` | Public | Compute live `RiskProfile` + reports + punishments |
| `GET` | `/api/v1/punishments` | Public | Poll punishment sync feed (`?since=&limit=`) |
| `POST` | `/api/v1/punishments` | `MEMBER_SERVER+` | Publish signed cross-server punishment event |
| `POST` | `/api/v1/punishments/{id}/revoke` | Issuing cluster or `MODERATOR+` | Revoke an active punishment event |
| `GET` | `/api/v1/appeals` | Public | List appeals (raw `appealToken` redacted) |
| `POST` | `/api/v1/appeals` | Public (`reportId` + `appealToken`) | Player self-service appeal submission |
| `POST` | `/api/v1/appeals/{id}/resolve` | `REVIEWER+` (recused) | Adjudicate appeal (`OVERTURN` / `UPHOLD`) |
| `GET` | `/api/v1/anomalies` | Public | List recent real-time anomaly alerts (`?limit=`) |
| `POST` | `/api/v1/anomalies` | `MEMBER_SERVER+` | Submit `AnomalyAlert` + optional signed bundle |
| `POST` | `/api/v1/evasion/telemetry` | `MEMBER_SERVER+` | Tier 3 pseudonymized `ipToken` ingest (zero raw IPs) |
| `GET` | `/api/v1/ip/lookup` | Public | Offline dual-stack IPv4/IPv6 risk & ASN lookup (`?ip=`) |
| `GET` | `/api/v1/ip/feeds` | Public | IPDB feed counts and refresh statuses |
| `POST` | `/api/v1/ip/refresh` | `REVIEWER+` | Trigger immediate open-feed IPDB refresh |
| `GET` | `/api/v1/audit/entries` | Public | Recent RFC 9162 Merkle audit entries + STH (`?limit=`) |
| `GET` | `/api/v1/audit/sth` | Public | Issue fresh Hub-signed `SignedTreeHead` |
| `GET` | `/api/v1/audit/consistency` | Public | RFC 9162 consistency proof (`?from=&to=`) |
| `GET` | `/api/v1/audit/inclusion` | Public | RFC 9162 inclusion proof (`?index=&treeSize=`) |

---

## 3. Detailed Endpoint Contracts

### 3.1 Health & Auth

#### `GET /api/v1/health`
Returns `200 OK`:
```json
{
  "status": "OK",
  "version": "1.0.0",
  "hubKeyId": "hub_a1b2c3d4e5f60718",
  "hubName": "YunqiSentinel Federation Hub",
  "hubPublicKeyBase64": "MCowBQYDK2VwAyEA...",
  "treeSize": 14,
  "rootHashHex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "connectedServers": 3,
  "openReports": 2,
  "pendingAppeals": 1,
  "ipdbLoadedRanges": 48219,
  "uptimeSec": 3612
}
```

#### `GET /api/v1/intel/feed` *(v1.1.0)*
Public, pull-only, CDN-cacheable risk intelligence snapshot signed by the Hub's Ed25519 key under domain separator `YS-INTEL-FEED-V1` over RFC 8785 Canonical JSON (with `hubSignature` omitted). Includes ONLY federatable identities (`MOJANG_ONLINE`, `BEDROCK_XUID`) with active risk (`wantedLevel >= L1_ADVISORY` or `dynamicRisk > 0.0`); `OFFLINE_LOCAL`, `REJECTED`, and `OVERTURNED` cases are strictly excluded.

- Supports `If-None-Match` conditional requests returning `304 Not Modified`.
- Response headers: `ETag: "ys-feed-<treeSize>-<sha16>"`, `Cache-Control: public, max-age=60`, `X-YS-Feed-Schema: 1`.
- See [docs/PUBLIC_ROUTES.md](PUBLIC_ROUTES.md) for the minimal 4-route reverse-proxy deployment checklist (`https://sentinel.yunqimc.cn`, with legacy `/sentinel` compatibility).

Response (`200 OK`):
```json
{
  "schemaVersion": 1,
  "origin": "hub_a1b2c3d4e5f60718",
  "hubKeyId": "hub_a1b2c3d4e5f60718",
  "hubName": "YunqiSentinel Federation Hub",
  "hubPublicKeyBase64": "MCowBQYDK2VwAyEA...",
  "generatedAtEpochSec": 1798375000,
  "expiresAtEpochSec": 1798461400,
  "auditTreeSize": 14,
  "auditRootHashHex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "entryCount": 1,
  "entriesSha256": "...",
  "entries": [
    {
      "identity": { "namespace": "MOJANG_ONLINE", "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5", "username": "GrieferExample", "localServerId": "" },
      "trustScore": 35.0,
      "dynamicRisk": 78.5,
      "federatedRisk": 78.5,
      "evasionRisk": 0.0,
      "wantedLevel": "L4_WANTED",
      "activeStrikeCount": 3,
      "corroboratingClusters": 2,
      "evaluatedAtEpochSec": 1798375000,
      "explanations": ["Confirmed across 2 independent clusters"],
      "latestReportId": "rep_0123456789abcdef"
    }
  ],
  "hubSignature": "<base64url-ed25519-signature>"
}
```

#### `POST /api/v1/auth/verify`
Validates Bearer token or `X-YS-*` headers. Returns `200 OK`:
```json
{
  "role": "OWNER",
  "actorKeyId": "hub_a1b2c3d4e5f60718",
  "displayName": "Hub Owner",
  "clusterId": "hub-steward-council"
}
```

---

### 3.2 Server Nodes & Enrollment

#### `POST /api/v1/servers/invite` (`STEWARD+`, `OWNER` required for `role=STEWARD`)
Request:
```json
{
  "serverName": "Survival-Node-01",
  "operatorClusterId": "cluster-yunqi",
  "role": "MEMBER_SERVER"
}
```
Response (`201 Created`):
```json
{
  "enrollmentToken": "ys_join_...",
  "oneLineJoinCommand": "/ys join https://hub.example.com ys_join_...",
  "hubUrl": "https://hub.example.com"
}
```

#### `POST /api/v1/servers/register`
Requires **both** authorization (`enrollmentToken` OR `STEWARD+` Bearer) **and** Ed25519 Proof-of-Possession (either signed `X-YS-*` headers matching `publicKeyBase64`, or `proofSignature` under domain `YS-REGISTER-V1` over `keyId|enrollmentToken`).

Request:
```json
{
  "enrollmentToken": "ys_join_...",
  "keyId": "srv_0123456789abcdef",
  "serverName": "Survival-Node-01",
  "operatorClusterId": "cluster-yunqi",
  "publicKeyBase64": "MCowBQYDK2VwAyEA...",
  "platform": "Paper",
  "platformVersion": "1.21.11",
  "pluginVersion": "1.0.0"
}
```
Response (`201 Created`): returns `{ "server": ServerNodeInfo, "hubKeyId", "hubName", "hubPublicKeyBase64", "sth": SignedTreeHead }`.

---

### 3.3 Reports, Signed Evidence & Quorum Voting

#### `GET /api/v1/reports`
Query params:
- `status`: optional `ReportStatus` (`OPEN`, `UNDER_REVIEW`, `CONFIRMED`, `REJECTED`, `APPEALED`, `OVERTURNED`, `ESCALATED_STEWARD`, or `ALL`)
- `target`: optional UUID or username substring filter
- `limit`: integer (default `100`)

#### `POST /api/v1/reports` (`MEMBER_SERVER+`)
For `evidenceTier >= E1_TELEMETRY`, a cryptographically valid Ed25519-signed `EvidenceBundle` is mandatory. Tampered bundles return `400 Bad Request` and immediately trip the Hub's tamper circuit breaker.

Request:
```json
{
  "target": {
    "namespace": "MOJANG_ONLINE",
    "uuid": "550e8400-e29b-41d4-a716-446655440000",
    "username": "GrieferExample",
    "localServerId": ""
  },
  "targetIsPrivileged": false,
  "category": "TNT_ABUSE",
  "severity": "SEVERE",
  "evidenceTier": "E1_TELEMETRY",
  "reason": "Chained 42 TNT across protected spawn village",
  "bundle": {
    "bundleVersion": "1.0",
    "bundleId": "bnd_0192837465abcdef",
    "serverKeyId": "srv_0123456789abcdef",
    "prevServerBundleSha256": "0000...",
    "createdAtEpochSec": 1798375000,
    "subject": { "namespace": "MOJANG_ONLINE", "uuid": "550e8400-e29b-41d4-a716-446655440000", "username": "GrieferExample", "localServerId": "" },
    "category": "TNT_ABUSE",
    "proposedSeverity": "SEVERE",
    "evidenceTier": "E1_TELEMETRY",
    "windowStartEpochSec": 1798374900,
    "windowEndEpochSec": 1798375000,
    "targetIsPrivileged": false,
    "summary": "Forensic TNT causal trace",
    "artifacts": [
      {
        "id": "forensic-trace",
        "mediaType": "application/json",
        "sha256Hex": "...",
        "sizeBytes": 128,
        "redactedFields": ["ip"],
        "contentJson": "{\"events\":42}"
      }
    ],
    "artifactMerkleRoot": "...",
    "serverSignature": "..."
  }
}
```
Response (`201 Created`): `{ "report", "appealToken": "YS-APL-...", "verification": { "valid": true, "reason": "OK", "bundleSha256": "..." }, "escalatedToSteward": false }`.

#### `GET /api/v1/reports/{id}`
Returns `200 OK`: `{ "report", "bundle", "votes": ReviewVote[], "verification" }`.

#### `POST /api/v1/reports/{id}/vote` (`REVIEWER+`; `STEWARD+` for `ESCALATED_STEWARD` or `targetIsPrivileged`)
Hard Conflict-of-Interest enforcement rejects same-cluster/same-server reviewers with `403 Forbidden`, and duplicate votes with `409 Conflict`.

Request:
```json
{
  "decision": "CONFIRM",
  "recommendedSeverity": "SEVERE",
  "verifiedTier": "E2_PEER_VERIFIED",
  "rationale": "Verified TNT causal chain and untouched Merkle artifact digest"
}
```
Response (`200 OK`): `{ "vote": ReviewVote, "report": FederationReport }`.

---

### 3.4 Player Risk, Punishments & Appeals

#### `GET /api/v1/players/{query}/risk`
`{query}` accepts a Mojang UUID (dashed or compact) or username. Returns live recomputed `{ "profile": RiskProfile, "reports": FederationReport[], "punishments": PunishmentSyncEvent[] }`.

#### `GET /api/v1/punishments` / `POST /api/v1/punishments` / `POST /api/v1/punishments/{id}/revoke`
- `GET`: `?since=<epochSec>&limit=100` returns `PunishmentSyncEvent[]`.
- `POST /api/v1/punishments` (`MEMBER_SERVER+`): publishes an `EnforcementAction` (`STAFF_ALERT`, `ELEVATED_MONITOR`, `SOFT_QUARANTINE`, `TEMP_BAN`, `DENY_JOIN`, `UNBAN_REVOKE`) signed under `YS-PUNISHMENT-V1`. Returns `201 Created`.
- `POST /api/v1/punishments/{id}/revoke`: body `{ "reason": "..." }`. Restricted to issuing server/cluster or `MODERATOR+`.

#### `POST /api/v1/appeals` (Public Self-Service) & `POST /api/v1/appeals/{id}/resolve` (`REVIEWER+`, recused)
- `POST /api/v1/appeals`: authenticated solely by constant-time matching `(reportId, appealToken)` + `statement`. Returns `201 Created` (`AppealCase`).
- `POST /api/v1/appeals/{id}/resolve`: body `{ "decision": "OVERTURN" | "UPHOLD", "verdictNote": "..." }`. Returns `{ "appeal", "report", "circuitBreaker" }`. `OVERTURN` automatically revokes punishments linked by `bundleSha256`, removes risk impact, and updates the issuing server's Rogue-Owner Circuit Breaker counters.

---

### 3.5 Anomalies, Tier 3 Evasion Telemetry & IPDB

#### `POST /api/v1/anomalies` (`MEMBER_SERVER+`)
Accepts either a bare `AnomalyAlert` object or `{ "alert": AnomalyAlert, "bundle": EvidenceBundle }`. Returns `201 Created`.

#### `POST /api/v1/evasion/telemetry` (`MEMBER_SERVER+`, Tier 3 Only)
Request (raw `ip` / `rawIp` fields or IP literals in `ipToken` return `400 Bad Request`):
```json
{
  "ipToken": "a8f5f167f44f4964e6c998dee827110ca8f5f167f44f4964e6c998dee827110c",
  "canonicalPlayerKey": "mojang:550e8400-e29b-41d4-a716-446655440000",
  "asn": 45062,
  "asnCategory": "GAME_ACCELERATOR",
  "clientSig": "vanilla-1.21.11",
  "seenAtEpochSec": 1798375100
}
```
Response (`201 Created`): `{ "accepted": true, "purgedExpired": 0, "correlatedAccounts": 1 }`.

#### `GET /api/v1/ip/lookup?ip=<addr>` / `GET /api/v1/ip/feeds` / `POST /api/v1/ip/refresh`
- `GET /api/v1/ip/lookup?ip=1.1.1.1` returns `IpRiskVerdict` (`canonicalIp`, `ipv6`, `normalizedPrefix`, `asn`, `asnOrg`, `countryCode`, `category`, `sharedNetwork`, `riskScore`, `evasionWeightMultiplier`, `matchedFeeds`, `notes`).
- `GET /api/v1/ip/feeds` returns `{ "totalEntries", "ipv4Entries", "ipv6Entries", "asnEntries", "feeds": IpFeedInfo[] }`.
- `POST /api/v1/ip/refresh` (`REVIEWER+`) triggers an immediate synchronous open-feed refresh.

---

### 3.6 RFC 9162 Transparency Audit Log

- `GET /api/v1/audit/entries?limit=50` -> `{ "sth": SignedTreeHead, "chainValid": true, "entries": AuditLogEntry[] }` (`limit` clamped to `1..500`).
- `GET /api/v1/audit/sth` -> `SignedTreeHead` (`origin`, `treeSize`, `rootHashHex`, `timestampEpochSec`, `hubSignature`, `witnessSignatures`).
- `GET /api/v1/audit/consistency?from=<N>[&to=<M>]` -> `{ "firstSize", "firstRootHashHex", "secondSize", "secondRootHashHex", "proof": string[], "sth" }`.
- `GET /api/v1/audit/inclusion?index=<I>[&treeSize=<N>]` -> `{ "index", "treeSize", "leafHashHex", "rootHashHex", "proof": string[] }`.

---

## 4. Live Server-Sent Events (`GET /api/v1/events/stream`)

Streams real-time security notifications over standard SSE (`Content-Type: text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`):

- Initial comment on connect: `: connected`
- Keep-alive heartbeat every `25s`: `: heartbeat`
- Named JSON events:
  - `REPORT_CREATED`
  - `REVIEW_VOTED`
  - `APPEAL_UPDATED`
  - `PUNISHMENT_SYNCED`
  - `ANOMALY_ALERT`
  - `SERVER_REGISTERED`

```bash
curl -N http://localhost:18080/api/v1/events/stream
```

---

## 5. Hub CLI Flags & Environment Configuration

### CLI Flags (`SentinelHubMain`)
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--init` | `false` | Initialize `hub.properties`, encrypted Ed25519 keypair, DB schema & bootstrap credentials, then exit |
| `--data-dir <path>` | `./hub-data` | Persistent Hub state directory |
| `--host <addr>` | `0.0.0.0` | HTTP bind interface |
| `--port <N>` | `18080` | HTTP listen port (`0` for ephemeral test port) |
| `--hub-name <name>` | `YunqiSentinel Federation Hub` | Human-readable federation name |
| `--public-url <url>` | `http://localhost:<port>` | Public URL embedded into `/ys join` commands |
| `--no-ip-refresh` | `false` | Offline mode (embedded seed + local cache only) |
| `-h`, `--help` | — | Print CLI usage |

### `hub.properties` & Container Environment Variables (`HubConfig`)
| Property Key | Environment Variable | Default |
| :--- | :--- | :--- |
| `host` | `YS_HUB_HOST` | `0.0.0.0` |
| `port` | `YS_HUB_PORT` | `18080` |
| `hubName` | `YS_HUB_NAME` | `YunqiSentinel Federation Hub` |
| `publicUrl` | `YS_PUBLIC_URL` | `http://localhost:18080` *(path prefix such as `/sentinel` auto-detected for reverse-proxy routing & signature verification)* |
| — | `YS_BASE_PATH` | *(optional explicit reverse-proxy path prefix override, e.g. `/sentinel`)* |
| `dbUrl` | `YS_DB_URL` | `jdbc:sqlite:<dataDir>/hub.db` |
| `dbUser` | `YS_DB_USER` | *(empty; required for PostgreSQL)* |
| `dbPassword` | `YS_DB_PASSWORD` | *(empty; required for PostgreSQL)* |
| `keyPassphrase` | `YS_KEY_PASSPHRASE` | Auto-generated in `.hub-key-passphrase` (`0600`) |
| `autoRefreshIpFeeds` | `YS_AUTO_REFRESH_IP_FEEDS` | `true` |
| `ipFeedRefreshMinutes` | `YS_IP_REFRESH_MINUTES` | `360` (min `5`) |
| `corsAllowOrigin` | `YS_CORS_ALLOW_ORIGIN` | `*` |
| `githubMirrorPrefix` | `YS_GITHUB_MIRROR_PREFIX` | *(empty; e.g. `https://ghfast.top/`)* |
| `enableLargeAsnFeed` | `YS_ENABLE_LARGE_ASN_FEED` | `false` |
| `reviewQuorum` | `YS_REVIEW_QUORUM` | `1` (min `1`) |
