## Summary / 变更概述

<!-- Briefly explain WHAT changed and WHY. Link related issues (e.g. Closes #123). -->
<!-- 简要说明改动内容与动机，并关联对应 Issue（例如 Closes #123）。 -->

- **Related Issue(s):** Closes #

## Type of Change / 变更类型

- [ ] 🐛 Bug fix / 缺陷修复
- [ ] ✨ New feature / 新功能
- [ ] 🔒 Security or cryptographic hardening / 安全或密码学加固
- [ ] ⚡ Performance optimization / 性能优化
- [ ] ⚖️ IPDB / Risk / False-positive calibration / 情报库或风控误判校准
- [ ] 📚 Documentation, CI, or tooling / 文档、CI 或构建工具

## Affected Modules / 涉及模块

- [ ] `sentinel-api`
- [ ] `sentinel-crypto`
- [ ] `sentinel-ipdb`
- [ ] `sentinel-forensics`
- [ ] `sentinel-risk`
- [ ] `sentinel-client`
- [ ] `sentinel-hub`
- [ ] `sentinel-paper`
- [ ] `sentinel-velocity`
- [ ] `webui`
- [ ] `docker` / `scripts` / `.github` / `docs`

## Verification / 验证记录

<!-- Describe how you tested this change (unit tests, benchmarks, live Paper/Velocity/Hub verification). -->

```bash
# Commands executed locally:
pnpm --dir webui build
./gradlew check packageRelease --no-daemon
```

## Pre-Merge Checklist / 合并前必查清单

### Build & Tests / 构建与测试
- [ ] `./gradlew check packageRelease --no-daemon` passes locally with zero failures and zero new `-Xlint:deprecation` warnings.
- [ ] Added or updated JUnit 5 tests covering happy paths and adversarial/edge cases.
- [ ] If `webui/` changed: `pnpm --dir webui build` (`tsc --noEmit && vite build`) passes cleanly and `YunqiSentinel-Hub-*.jar` embeds `webui/index.html`.

### Folia, Concurrency & Architecture / Folia 与线程安全
- [ ] Zero SQLite, `.yqseg`, or HTTP I/O on Minecraft server or Folia region tick threads.
- [ ] `sentinel-paper` tasks use Paper's `AsyncScheduler`, `GlobalRegionScheduler`, `RegionScheduler`, or `EntityScheduler` (`folia-supported: true`).
- [ ] Zero platform imports (Bukkit/Paper/Velocity/Fabric/NeoForge) leaked into core modules (`sentinel-api` through `sentinel-client`).
- [ ] Native JNI libraries (`org.sqlite`, `com.github.luben.zstd`) are not relocated in Shadow JAR configs.

### Privacy & Zero-PII Compliance / 隐私与零敏感信息合规
- [ ] `ConsentTier.TIER_0_LOCAL_ONLY` preserves **zero** outbound network egress.
- [ ] Raw IP addresses are never transmitted to or stored by the Federation Hub; `egress-audit.jsonl` secret scrubbing remains intact.
- [ ] `IdentityNamespace.OFFLINE_LOCAL` accounts remain non-federatable.
- [ ] Probabilistic ban-evasion correlation keeps `autoBanAllowed == false` (zero blind IP auto-bans).

### Security & Governance Invariants / 安全与治理红线
- [ ] Single-cluster federated risk cap (`L2_CAUTION`), server-side conflict-of-interest recusal (`403`), and `emergency-brake.enabled: false` default remain intact.
- [ ] Untrusted text in MiniMessage uses `Placeholder.unparsed(...)`; custom GUIs cancel both `InventoryClickEvent` and `InventoryDragEvent`.

### Docs & License / 文档与协议
- [ ] Updated relevant docs (`README.md`, `README_EN.md`, `docs/*.md`, `SECURITY.md`, `PRIVACY.md`, `CHANGELOG.md`) if user-facing behavior or APIs changed.
- [ ] I confirm this contribution is original work (or properly licensed) compatible with **MPL-2.0** (`LICENSE`).
