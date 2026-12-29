# Security

| Topic | Where |
|---|---|
| Reporting a vulnerability | [`SECURITY.md`](../../SECURITY.md) |
| On-device security code (index) | [`os/security/`](../../os/security/) |
| Kernel TCB audit | [`os/kernel/SECURITY_AUDIT.md`](../../os/kernel/SECURITY_AUDIT.md) |
| Boot signing identity + key custody | [heqk-signing-identity](../design/heqk-signing-identity.md), ADR 0046 |
| Crypto agility / PQC | ADR 0002 · heqk boot: Ed25519 + SLH-DSA-128s · channel: ML-KEM + X25519 |
| Enforcement separation (legit traffic always passes) | ADR 0023 |
| Adversarial reviews | [`docs/design/`](../design/) (`*adversarial*`, `*peer-review*`) |
| Event database (HSDE) streamed over HTP, relay and mesh: design audit | [hsde-stream-audit-2026-12-29](hsde-stream-audit-2026-12-29.md) |
| Secret scanning | `.gitleaks.toml`, [`tools/build/git-hooks/pre-push`](../../tools/build/git-hooks/pre-push) |
| Pi 4 wireless sensor: findings and per-owner fix plan | [pi4-assessment](pi4-assessment.md) |
| Pi 4 wireless sensor: event schema and field contract | [pi4-wireless-monitoring](pi4-wireless-monitoring.md) |
| Pi 4 wireless sensor: architecture (bench/lab sensor that hardens heqk; receive-only 802.11) | [pi4-architecture](pi4-architecture.md) |
| Pi 4 wireless sensor: what the bench can and cannot detect | [pi4-detection-coverage](pi4-detection-coverage.md) |
| Pi 4 wireless sensor: M0 hardware inventory and visibility report | [pi4-hardware-inventory](pi4-hardware-inventory.md) |
| Pi 4 wireless sensor: day-to-day operation (install, update) | [pi4-operations](pi4-operations.md) |
| Pi 4 wireless sensor: test plan and results | [pi4-test-plan](pi4-test-plan.md) |
