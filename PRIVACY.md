# Privacy Commitment & Data Governance

YunqiSentinel is engineered from the ground up for **commercial networks, proprietary-plugin servers, and privacy-conscious communities**. You remain in complete control of what—if any—data ever leaves your Minecraft server, and you can cryptographically and mechanically verify every byte of outbound traffic locally.

---

## 1. Zero-Trust Privacy Model: Pull-Only Official Signed Intel + Consent Tiers (`0..3`)

Starting in **`v1.1.0`**, fresh Paper and Velocity installations separate **pull-only official risk intelligence reception** from **outbound federation evidence reporting**:

### 1.1 Out-of-the-Box Official Signed Risk Intelligence (`official-intel`, Pull-Only, Zero Upload)
- **What it does:** Periodically fetches a Hub-signed risk snapshot (`GET /api/v1/intel/feed`) and verifies its Ed25519 signature (`YS-INTEL-FEED-V1`) plus RFC 9162 Merkle STH consistency (`GET /api/v1/audit/sth`, `GET /api/v1/audit/consistency`) against a locally pinned Hub public key (`official-intel-trust-pin.json`, HTTPS TOFU or explicit config pin).
- **Zero invite code, zero embedded secrets:** Uses public anonymous `GET` requests only.
- **Zero player or server data uploaded:** `OfficialIntelClient` holds **no server keypair**, **no server key ID**, and **no player lookup endpoint**. Every player login check runs 100% locally in RAM (`< 1 µs`) against the verified snapshot; **zero player UUIDs, usernames, IPs, or server metadata ever leave your server**.
- **First-run notice & instant opt-out:** Displays a one-time notice in console and to the first joining owner/admin explaining how to inspect `egress-audit.jsonl` or disable it (`/ys intel off` / `/ysproxy intel off`).
- **Legacy config preservation & self-hosted isolation:** Existing `v1.0.0` configs without `official-intel` keep it disabled (`false`). Servers connected to a self-hosted Federation Hub **never phone home** to `sentinel.yunqimc.cn` or `yunqimc.cn`.
- **100% strictly offline switch:** Setting `official-intel.enabled: false`, `federation.enabled: false`, `ipdb.auto-refresh: false`, and `update-checker.enabled: false` guarantees **zero outbound network requests**.

### 1.2 Outbound Federation Consent Tiers (`ConsentTier` 0..3 — Evidence Reporting Requires Explicit Consent)

Every outbound write/upload call in `FederationClient` passes a **pre-flight `ConsentTier` gate**. Both Paper and Velocity default to **`federation.enabled: false`** and **`TIER_0_LOCAL_ONLY`**; enabling `TIER_2` or `TIER_3` requires explicit owner confirmation (`/ys join` or `/ys wizard tier TIER_2_VERIFIED_EVIDENCE confirm`).

| Tier | Enum Constant | Outbound Data Flow | Permitted Operations |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `TIER_0_LOCAL_ONLY` | **Zero network egress** | Full local `.yqseg` forensics, local IPDB lookups (embedded seed + local cache), local `AdminAbuseDetector`, local `/report` investigation. No HTTP requests ever leave the server. |
| **Tier 1** | `TIER_1_READ_ONLY` | **Read-only queries** | Hub health checks, player risk lookups (`MOJANG_ONLINE` / `BEDROCK_XUID` only), IP intelligence queries, punishment feed sync, and RFC 9162 STH consistency verification. Zero local evidence or telemetry leaves the server. |
| **Tier 2** | `TIER_2_VERIFIED_EVIDENCE` | **Minimized signed incident bundles** | Everything in Tier 1 + server registration, submitting Ed25519-signed `EvidenceBundle` reports, `AnomalyAlert`s, cross-server punishment/revocation events, and player appeals. |
| **Tier 3** | `TIER_3_EVASION_TELEMETRY` | **Explicit opt-in pseudonymized evasion signals** | Everything in Tier 2 + sending rotating 30-day HMAC-SHA256 `ipToken` + coarse ASN/category metadata (`POST /api/v1/evasion/telemetry`) for cross-server ban-evasion correlation. **Raw IP addresses are still strictly forbidden.** |

---

## 2. Hard Zero-Collection Guarantees

YunqiSentinel **NEVER** collects, indexes, uploads, or transmits:

1. **Private Player Communications:** Zero capture of `/msg`, `/tell`, `/w`, `/r`, party/guild chat, private signs/book prose outside explicitly reported incident artifacts, or general chat logs.
2. **Server Intellectual Property & Internals:** Zero scanning or uploading of installed plugin lists, mod JARs, bytecode hashes, `server.properties`, `config.yml`, database credentials, world saves, economy balances, or proprietary plugin code.
3. **Hardware & Invasive Client Fingerprinting:** Zero collection of HWIDs, MAC addresses, OS serial numbers, disk UUIDs, GPU strings, client file listings, or third-party launcher tokens.
4. **Raw IP Addresses to the Federation Hub:** Even under explicit Tier 3 opt-in, `FederationClient.sendEvasionTelemetry` transmits only opaque rotating HMAC tokens. On the receiving side, `HubGovernanceService.submitEvasionTelemetry` **rejects with HTTP `400 Bad Request`** any payload containing `rawIp`, `ip`, or an `ipToken` matching an IPv4/IPv6 literal (`IpAddressUtil.parseOrNull`, `.`, or `:`).
5. **Offline / Cracked Identities:** `IdentityNamespace.OFFLINE_LOCAL` accounts are never queried against or uploaded to a Federation Hub (`!identity.isFederatable()` returns immediately with zero egress).
6. **Hidden Phone-Home Telemetry:** Self-hosted Hubs and plugins send zero analytics, usage metrics, or heartbeat pings to YunqiMC servers. Self-hosted Federation deployments automatically suppress `official-intel` unless explicitly opted in (`allow-with-custom-hub: true`). Turning off `official-intel`, `federation`, `ipdb.auto-refresh`, and `update-checker` guarantees 100% strictly offline operation.

---

## 3. IP Pseudonymization & 30-Day Crypto-Shredding (`IpPseudonymizer`)

When ban-evasion correlation is enabled locally or at Tier 3:

1. **Canonical Normalization:** IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are unwrapped to their 4-byte IPv4 representation; numeric IP literals are parsed without DNS lookups; coarse prefixes normalize to `/24` (IPv4) and `/64` or `/56` (IPv6, RFC 5952).
2. **Domain-Separated Keyed Hashing:**
   - Exact IP token: `HMAC-SHA256(K_epoch, "YS-IP-V1|" || canonicalIpBytes)`
   - Coarse prefix token: `HMAC-SHA256(K_epoch, "YS-IP-PREFIX-V1|" || normalizedPrefixUtf8)`
   - Without the 256-bit epoch secret `K_epoch`, tokens cannot be inverted or rainbow-tabled across the IPv4 space.
3. **Automatic 30-Day Epoch Rotation & Crypto-Shredding:**
   - `K_epoch` rotates automatically every `2,592,000` seconds (30 days; `DEFAULT_EPOCH_DURATION_SEC`).
   - Retired epoch keys are physically overwritten with zeros in RAM (`shredOldKeys()` / `close()` via `CryptoUtils.zeroize`), rendering prior tokens cryptographically unlinkable.
4. **Hard Hub-Side 30-Day TTL Purge:**
   - `HubGovernanceService` purges all `evasion_signals` older than 30 days on startup, on every evasion telemetry ingest, and on a 6-hour scheduled maintenance sweep (`purgeExpiredEvasionSignals()`).
5. **Zero Blind IP Auto-Ban:**
   - `BanEvasionCorrelator` strictly caps network similarity (`S_net <= 35`) and applies cardinality dampening for CGNAT, mobile carriers, and CN game accelerators (`NetEase UU`, `XunYou`, cloud relays). Probabilistic correlation **never** permits automatic IP bans (`autoBanAllowed == false`).

---

## 4. Local Egress Verification (`egress-audit.jsonl`)

Commercial and security-audited server operators can enable `egressAuditEnabled: true` (`EgressTransparencyLogger`) to record a **100% complete local ledger** of every outbound HTTP request sent by `FederationClient` into `<dataDir>/egress-audit.jsonl` (auto-rotated to `.1` at `10 MiB`).

Each JSONL line records:
```json
{
  "timestampUtc": "2026-12-27T12:00:00Z",
  "method": "POST",
  "path": "/api/v1/reports",
  "consentTier": "TIER_2_VERIFIED_EVIDENCE",
  "bodySha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "bodyBytes": 1482,
  "httpStatus": 201,
  "payloadPreview": "{...}"
}
```

### Automatic Secret Scrubbing
Before writing `payloadPreview` (truncated safely to `<= 1024` chars without splitting UTF-16 surrogate pairs), `EgressTransparencyLogger` recursively redacts sensitive JSON keys (`privateKey`, `passphrase`, `password`, `secret`, `enrollmentToken`, `appealToken`, `apiKey`, `authorization`, `accessToken`, `bearerToken`, `encryptedPrivateKeyBase64Url`), PEM private key blocks, `Bearer ...` headers, and sensitive query parameters.

### Independent Operator Audit Commands
Verify zero raw IPv4 addresses or unauthorized endpoints ever left your server:

```bash
# Linux / macOS: inspect every unique outbound endpoint and consent tier
jq -r '[.consentTier, .method, .path, .httpStatus, .bodyBytes] | @tsv' plugins/YunqiSentinel/egress-audit.jsonl | sort | uniq -c

# Linux / macOS: assert zero raw IPv4 literals in evasion telemetry payloads
jq -r 'select(.path | contains("/evasion/")) | .payloadPreview' plugins/YunqiSentinel/egress-audit.jsonl | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' || echo "Verified: 0 raw IPv4s"
```

```powershell
# Windows PowerShell: inspect outbound egress records
Get-Content .\plugins\YunqiSentinel\egress-audit.jsonl | ForEach-Object { $_ | ConvertFrom-Json } | Format-Table timestampUtc, consentTier, method, path, httpStatus, bodyBytes
```

---

## 5. Local Forensic Retention & O(1) Purge

- Local server forensic logs are stored exclusively on your own disk as immutable `.yqseg` segments plus a small SQLite `catalog.db`.
- Default retention is **30 days** (`ForensicConfig.defaults().retentionDays() = 30`), configurable from `1` to `30+` days.
- Expired segments are removed in **O(1)** via atomic file deletion (`Files.delete()`), without SQLite `VACUUM` stalls or lingering dead rows.
- When creating an `EvidenceArtifact` for federation upload, `redactedFields` explicitly documents every field scrubbed before signing.

---

## 6. Regulatory Alignment (GDPR & China PIPL)

YunqiSentinel is self-hosted open-source software; each server owner or Federation Hub operator acts as the independent Data Controller for their deployment. The architecture embeds privacy-by-design controls supporting **EU GDPR** and **PRC Personal Information Protection Law (PIPL)** compliance:

| Principle | GDPR / PIPL Reference | YunqiSentinel Technical Control |
| :--- | :--- | :--- |
| **Data Minimization** | GDPR Art. 5(1)(c) / PIPL Art. 6 | Hard zero-collection boundaries; Consent Tiers `0..3` fail closed to Tier 0; non-federatable `OFFLINE_LOCAL` isolation. |
| **Storage Limitation** | GDPR Art. 5(1)(e) / PIPL Art. 19 | 30-day rotating HMAC keys with in-memory crypto-shredding; hard 30-day Hub evasion TTL purge; exponential risk half-life decay (30d–365d); O(1) `.yqseg` retention purge. |
| **Transparency & Auditability** | GDPR Art. 5(1)(a), 12 / PIPL Art. 7 | Local `egress-audit.jsonl` ledger; public RFC 9162 Merkle Audit Log; human-readable `explanations` on every `RiskProfile`. |
| **Right to Contest & Rectification** | GDPR Art. 16, 22 / PIPL Art. 24, 46 | Zero blind automated IP bans; public token-authenticated self-service appeals (`POST /api/v1/appeals`) requiring no admin account; independent recused adjudication; overturned reports immediately contribute `0.0` risk impact and auto-revoke linked punishments. |
| **Data Residency & Sovereignty** | GDPR Ch. V / PIPL Ch. III | 100% self-hostable single-JAR / Docker Federation Hub deployable in your own region/VPC; no mandatory third-party cloud or cross-border relay. |
