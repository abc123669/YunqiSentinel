# YunqiSentinel Federation Hub (Rust Standalone Backend)

Ultra-lightweight Rust rewrite of the standalone `sentinel-hub` backend, engineered to run long-term alongside an existing website/reverse proxy on a **1GB RAM VPS** while remaining **100% wire-, crypto-, schema-, and WebUI-compatible** with the original Java Hub, Paper/Folia/Velocity plugins (`sentinel-client`), and React admin panel (`webui/`).

## Highlights

- **100% Drop-In Compatibility**:
  - Identical 28 REST + SSE endpoints under `/api/v1/*` (including v1.1.0 `GET /api/v1/intel/feed` Ed25519-signed risk snapshot with `ETag`/`304`), root-domain support (`--public-url https://sentinel.yunqimc.cn`) plus built-in `/sentinel/*` legacy path compatibility and custom `--public-url` / `YS_BASE_PATH` prefixes, identical error envelopes, security headers, CORS headers, prefix-aware `/appeals` 302 redirect, and embedded React WebUI (`/`).
  - Identical cryptography: RFC 8032 Ed25519 with exact domain separators (`YUNQISENTINEL-REQ-V1`, `YS-REGISTER-V1`, `YS-EVIDENCE-V1`, `YS-INTEL-FEED-V1`, `YS-VOTE-V1`, `YS-PUNISHMENT-V1`, `YS-AUDIT-ENTRY-V1`, `YS-STH-V1`, `YS-STH-WITNESS-V1`), RFC 8785 JCS (UTF-16 key ordering + ECMAScript number formatting), RFC 9162 Merkle Transparency Log (inclusion & consistency proofs), and 4-stage DoS-safe `ReplayGuard`.
  - **Bidirectional `hub-data/` compatibility**: reads and writes the exact same `hub.properties`, PBKDF2-HMAC-SHA256 + AES-256-GCM `hub-identity.key.json` (PKCS#8 v1 + X.509 SPKI DER), `.hub-key-passphrase`, `bootstrap-credentials.txt`, and 11-table SQLite WAL / PostgreSQL database schema.
- **Tuned for 1GB VPS**:
  - Compact Tokio runtime (`YS_WORKERS=2`, `1 MiB` thread stacks).
  - Bounded SQLite WAL page cache (`cache_size=-2000`, `mmap_size=0`, single-writer serialized pool).
  - Lazy HTTP/TLS client creation for IPDB feed refresh + Linux `malloc_trim(0)` after feed rebuilds.
  - Embedded WebUI served directly from read-only binary `.rodata`.

## Quick Start

```bash
# 1. Build WebUI bundle (required once so Rust embeds webui/dist/)
pnpm --dir webui install --frozen-lockfile
pnpm --dir webui build

# 2. Build optimized standalone binary
cargo build --release --manifest-path sentinel-hub-rs/Cargo.toml

# 3. Initialize or run directly (identical CLI flags & YS_* env vars as Java Hub)
./sentinel-hub-rs/target/release/yunqisentinel-hub \
  --data-dir ./hub-data \
  --host 0.0.0.0 \
  --port 18080 \
  --public-url https://hub.example.com
```

## Verification & Benchmarks

```bash
# Rust unit + integration tests
cargo test --manifest-path sentinel-hub-rs/Cargo.toml

# Real Java OfficialIntelClient + FederationClient <-> Rust Hub behind /sentinel minimal-route reverse proxy
python3 sentinel-hub-rs/e2e/run-v110-e2e.py

# Real Java FederationClient <-> Rust Hub E2E + Java<->Rust hub-data/ migration + before/after memory benchmark
python3 sentinel-hub-rs/e2e/run-e2e-and-bench.py
```
