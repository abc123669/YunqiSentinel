# Security Policy & Cryptographic Threat Model

YunqiSentinel is designed for adversarial multi-server Minecraft federations where individual member servers, accounts, network proxies, or even a compromised Federation Hub operator must not be able to forge evidence, silently rewrite history, or weaponize global blacklists.

---

## 1. Supported Versions

| Version | Status | Security Fixes |
| :--- | :--- | :--- |
| `1.0.x` | Supported | Active patches & advisories |
| `< 1.0.0` | Unsupported | Upgrade to latest `1.0.x` |

---

## 2. Vulnerability Disclosure Policy

**Do not open public GitHub issues for suspected security vulnerabilities.**

### Reporting Channels
- **Preferred:** GitHub Private Security Advisories (`Security` tab -> `Report a vulnerability` on `abc123669/YunqiSentinel`).
- **Fallback:** Contact the project maintainers via the security contact published in the repository profile.

### What to Include
1. Affected module (`sentinel-crypto`, `sentinel-hub`, `sentinel-client`, `sentinel-forensics`, `sentinel-risk`, `sentinel-paper`, `sentinel-velocity`, or `webui`) and exact version/commit.
2. Minimal reproduction steps, proof-of-concept request/payload, or JUnit test case.
3. Impact assessment (e.g., signature forgery, replay bypass, RBAC escalation, recusal bypass, consent-tier egress leak, DoS).

### Response Targets
- **Acknowledgement:** Within 48 hours.
- **Triage & Severity Classification:** Within 5 business days.
- **Coordinated Fix & Advisory:** Target 14–30 days depending on severity; credit given to reporters unless anonymity is requested.

### Safe Harbor
Good-faith security research conducted against your own self-hosted YunqiSentinel Hub and test Minecraft servers is welcomed. Never test against third-party production Minecraft servers or federations without explicit written permission.

---

## 3. Cryptographic Threat Model

All cryptography in `sentinel-crypto` uses **pure Java 21 JCA primitives** (no third-party native crypto bindings) with strict domain separation (`domain || 0x00 || payload`) so signatures from one protocol context can never be replayed in another.

| Protocol Context | Domain Separator | Primitive | Implementation |
| :--- | :--- | :--- | :--- |
| HTTP server requests | `YUNQISENTINEL-REQ-V1` | Ed25519 (RFC 8032) + SHA-256 | `RequestSigner` |
| Server registration Proof-of-Possession | `YS-REGISTER-V1` | Ed25519 | `HubGovernanceService` |
| Evidence bundle signing | `YS-EVIDENCE-V1` | Ed25519 + RFC 8785 JCS + RFC 9162 Merkle | `EvidenceBundleCrypto` |
| Review vote attestation | `YS-VOTE-V1` | Ed25519 + RFC 8785 JCS | `HubGovernanceService` |
| Punishment sync events | `YS-PUNISHMENT-V1` | Ed25519 + RFC 8785 JCS | `HubGovernanceService` |
| Audit log entries | `YS-AUDIT-ENTRY-V1` | Ed25519 + RFC 8785 JCS + SHA-256 chain | `MerkleAuditLog` |
| Signed Tree Heads (STH) | `YS-STH-V1` | Ed25519 + RFC 8785 JCS | `MerkleAuditLog` |
| Independent STH Witness Cosigs | `YS-STH-WITNESS-V1` | Ed25519 + RFC 8785 JCS | `MerkleAuditLog` |
| Keypair file self-check | `YS-KEYFILE-SELFCHECK` | Ed25519 | `Ed25519KeyManager` |
| IP pseudonymization | `YS-IP-V1\|` / `YS-IP-PREFIX-V1\|` | HMAC-SHA256 (30-day rotating key) | `IpPseudonymizer` |

### 3.1 Ed25519 Identities & Encrypted Keys at Rest (`Ed25519KeyManager`)
- Every server node and Federation Hub generates an RFC 8032 **Ed25519** keypair.
- Key IDs are deterministically bound to the raw 32-byte public key: `<prefix>_<sha256Hex(raw32PubKey).substring(0, 16)>` (`hub_...`, `srv_...`). During registration (`POST /api/v1/servers/register`), the Hub verifies both the `keyId` fingerprint derivation and a cryptographic Proof-of-Possession signature.
- Private keys are stored encrypted at rest using **PBKDF2-HMAC-SHA256** (`210,000` iterations, 16-byte random salt; refuses `< 10,000` iterations on load) + **AES-256-GCM** (12-byte random IV, 128-bit authentication tag) with AAD binding version, algorithm, KDF, iteration count, and `publicKeyBase64`.
- Files are written atomically via temp file + `0600` POSIX permissions; raw PKCS#8 bytes and derived AES keys are explicitly zeroized in `finally` blocks (`CryptoUtils.zeroize`).

### 3.2 Deterministic Canonicalization (`CanonicalJson` — RFC 8785 JCS)
- All structured objects signed or hashed across Hub and nodes (`EvidenceBundle`, `AuditLogEntry`, `SignedTreeHead`, `ReviewVote`, `PunishmentSyncEvent`) are serialized via **RFC 8785 JSON Canonicalization Scheme (JCS)** (UTF-16 code-unit lexicographical key sorting, canonical ES6 number formatting, zero whitespace).
- Prevents JSON whitespace, field-reordering, and parser-differential malleability attacks.

### 3.3 DoS-Safe Anti-Replay Request Guard (`RequestSigner` + `ReplayGuard`)
Server-to-Hub authenticated requests sign the canonical 7-line string:

```text
YUNQISENTINEL-REQ-V1
<METHOD>
<PATH>
<KEY_ID>
<TIMESTAMP_SEC>
<NONCE>
<BODY_SHA256_HEX>
```

`ReplayGuard` enforces a strict **4-stage verification order** designed to prevent unauthenticated cache-flooding DoS:
1. **Timestamp Window (`±60s`):** O(1) clock-skew rejection with zero crypto or heap allocation.
2. **Body SHA-256 Digest:** Constant-time comparison (`CryptoUtils.constantTimeEquals`) against `X-YS-Body-SHA256` before asymmetric verification.
3. **Ed25519 Signature Verification:** Lazy public-key lookup and signature check.
4. **Post-Auth Bounded Replay Cache:** **Only after** stages 1–3 succeed is `(keyId, nonce)` atomically recorded in a bounded `ConcurrentHashMap` (max `100,000` entries, `120s` TTL). Unauthenticated attackers cannot fill or poison the replay cache. Duplicate nonces return `409 Conflict` (`REPLAY_DETECTED`); capacity exhaustion fails closed with `429 Too Many Requests` (`REPLAY_CACHE_FULL`).

### 3.4 Tamper-Evident Evidence Bundles (`EvidenceBundleCrypto`)
- Each `EvidenceArtifact` carries its exact UTF-8 byte length and SHA-256 hex digest.
- `EvidenceBundle` binds all artifacts under an **RFC 9162 domain-separated Merkle root** (`0x00` leaf / `0x01` internal node), links to `prevServerBundleSha256`, and carries an Ed25519 `serverSignature` over the canonical JCS body.
- On submission (`POST /api/v1/reports` or `POST /api/v1/anomalies`), the Hub re-verifies every artifact's size, SHA-256, Merkle root, and signature. Any tampering immediately triggers the **Tamper Circuit Breaker**, permanently revoking the offending server's credibility (`slashFactor = 0.0`, `slashed = true`) and appending `EVIDENCE_TAMPER_DETECTED` to the transparency log.

### 3.5 RFC 9162 Transparency Audit Log & Hub Anti-Equivocation (`MerkleAuditLog` + `SthPinStore`)
- Every governance action (`HUB_INITIALIZED`, `SERVER_REGISTERED`, `EVIDENCE_SUBMIT`, `REVIEW_VOTE`, `APPEAL_OPENED`, `APPEAL_VERDICT`, `PUNISHMENT_ISSUED`, `PUNISHMENT_REVOKED`, `ANOMALY_ALERT`, `EVIDENCE_TAMPER_DETECTED`, `CIRCUIT_BREAKER_SLASH`) is recorded in an append-only **RFC 9162 Merkle Transparency Log** combined with a linear `prevEntryHash` SHA-256 chain.
- The Hub serves signed checkpoints (`GET /api/v1/audit/sth`), O(log n) inclusion proofs (`GET /api/v1/audit/inclusion`), and append-only consistency proofs (`GET /api/v1/audit/consistency`), with optional independent witness co-signatures (`YS-STH-WITNESS-V1`).
- Member servers persist their last verified `SignedTreeHead` in `<dataDir>/sth-pin.json` (`SthPinStore`). On every sync (`FederationClient.fetchAuditHeadAndVerifyConsistency`), the client verifies the Hub's Ed25519 STH signature and RFC 9162 consistency proof. Any tree rollback (`TREE_ROLLBACK`), split-view rewrite (`ROOT_MISMATCH_SAME_SIZE`), invalid signature (`INVALID_SIGNATURE`), or invalid/missing proof raises `HubEquivocationAlert` and **never overwrites the local pin**.

---

## 4. Governance & Anti-Weaponization Safeguards

| Threat | Structural Defense | Enforcement Site |
| :--- | :--- | :--- |
| **Single rogue server weaponizing global bans** | Per-operator-cluster impact cap `M_cap = 26.0`, saturation `tau = 45.0` -> max `R_fed = 100 * (1 - exp(-26/45)) = 43.89 < 60`. Hard-gated Wanted Levels structurally cap any uncorroborated single server at `L2_CAUTION`. | `RiskScoringEngine`, `GovernanceParameters` |
| **Sybil server cluster farming weight** | Multiple server keys sharing an `operatorClusterId` collapse via `max`, never `sum`. New servers undergo a 30-day maturity ramp (`maturityRampDays = 30.0`). Anchored EigenTrust (`alpha = 0.20`) pulls trust back toward pre-trusted stewards. | `CredibilityGovernanceEngine` |
| **Mass-report brigading** | Burst reports within a 10-minute window are logarithmically compressed by `log2(1 + k)`. Reporter voting weights use quadratic Beta-Binomial accuracy `v_r = max(0, 2 * A_r - 0.8)^2`. | `CredibilityGovernanceEngine` |
| **Rogue admin / owner retaliation or self-review** | Reports targeting a privileged actor (`targetIsPrivileged = true`) or same-cluster affiliate automatically escalate to `ESCALATED_STEWARD`. Reviewers from the issuing `operatorClusterId` or `serverKeyId` receive `403 Forbidden` on both `/vote` and `/appeals/{id}/resolve`. | `HubGovernanceService`, `CredibilityGovernanceEngine.checkConflictOfInterest` |
| **Persistent false-positive / abusive server** | **Rogue-Owner Circuit Breaker**: Appeal overturn rate `> 20%` over `>= 10` adjudicated cases slashes server credibility (`0.05..0.32x`); spam floods (`z >= 3.5 && rejection >= 35%`, or `z >= 2.0 && rejection >= 50%`) slash and throttle; evidence/hash-chain tampering permanently revokes credibility (`0.0x`). | `CredibilityGovernanceEngine.evaluateRogueOwnerCircuitBreaker`, `HubGovernanceService` |
| **Cracked / offline UUID spoofing** | `IdentityNamespace.OFFLINE_LOCAL` identities are non-federatable: `FederationClient` refuses egress, and `RiskScoringEngine` forces `federatedRisk = 0.0`, `velocityRisk = 0.0`, `corroboratingClusters = 0`. | `PlayerIdentity`, `FederationClient`, `RiskScoringEngine` |
| **Shared-IP / CGNAT / Game Accelerator collateral bans** | `BanEvasionCorrelator` caps network score `S_net <= 35` with cardinality dampening `25 / (1 + 0.6 * max(0, N - 2)^1.2) * m_asn` (CN accelerators `m_asn = 0.10`, CN cloud relays `0.12`, CGNAT `0.25`). `autoBanAllowed` is **always `false`** unless `exactHardLink == true`. | `BanEvasionCorrelator`, `BuiltInAsnRegistry` |

---

## 5. Experimental Emergency Brake Safeguards

YunqiSentinel includes an **opt-in Experimental Emergency Brake** for halting active catastrophic attacks (e.g., compromised admin spawning thousands of Mannequins/NPCs or chaining TNT while server MSPT spikes).

- **Disabled by default:** Requires explicit operator opt-in (`enabled: false` out of the box).
- **Benign moderation exclusion:** `AdminAbuseDetector` distinguishes routine staff actions (`/ban`, `/kick`, `/mute`, `/tp`, small block edits, `<= 3` TNT, `<= 5` entities, `<= 50` blocks, `<= 2` containers) via `looksLikeNormalModeration`, suppressing false anomaly triggers.
- **High activation bar:** `recommendBrake` only fires when `abuseScore >= 80.0`, OR `abuseScore >= 65.0` combined with severe tick degradation (`serverMspt >= 55.0 ms`).
- **Reversible & auditable:** Every activation records a non-coalesced `ForensicAction.EMERGENCY_BRAKE` event locally and emits a signed `AnomalyAlert` (when Consent Tier >= 2) rather than silently issuing irreversible bans.

---

## 6. Deployment Hardening Checklist

1. **Terminate TLS at a reverse proxy** (Caddy, Nginx, Traefik, Cloudflare Tunnel) in front of the Federation Hub (`18080`), and configure `YS_PUBLIC_URL=https://hub.yourdomain.example` so `/ys join` commands always enforce HTTPS + HTTP/2. Disable proxy buffering on `/api/v1/events/stream` (`X-Accel-Buffering: no` is already sent by the Hub).
2. **Restrict `YS_CORS_ALLOW_ORIGIN`** from `*` to your exact WebUI origin when exposing the Hub publicly.
3. **Protect Hub credentials & key material:** Back up `/data/hub-identity.key.json` and `/data/.hub-key-passphrase` (or inject `YS_KEY_PASSPHRASE` from a secrets manager), and move `/data/bootstrap-credentials.txt` into a password manager after initial setup. Remember that the Hub stores only SHA-256 hashes of Bearer and enrollment tokens.
4. **Run as non-root:** The official `docker/Dockerfile` runs as UID `10001` (`sentinel`) with `cap_drop: [ALL]` and `no-new-privileges:true`.
5. **Prevent MiniMessage injection & GUI exploits:** Server plugins bind all untrusted usernames/reasons via `Placeholder.unparsed(...)` and cancel both `InventoryClickEvent` and `InventoryDragEvent` on custom `InventoryHolder` GUIs.
