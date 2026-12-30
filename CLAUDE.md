# HookProbe OS — Project Guide (V2: "One System")

> **One operating system. Every platform. Hardware only unlocks capabilities.**
> HookProbe OS is an AI-native security operating system. V2's defining idea is **one system**: a single OS, one data model, one evidence graph, one AI — with every named component being a *module/lens* on the same substrate, never a separate product.

**Positioning sentence (use everywhere):** *HookProbe OS is the operating system. SOC is its default workspace. Hardware only unlocks capabilities.*

The canonical architecture lives in:
- `docs/adr/0047-heqk-everywhere-on-device-mission-control.md` + `os/kernel/ARCHITECTURE.md` — the current product: heqk replaces Linux everywhere, Mission Control served on-device.
- `docs/architecture/MissionControl.md` — **the target dashboard/UI spec.** This is what Mission Control should look like; all UI work adapts to it (workspaces, evidence graph, Telemetry Fabric, route map).
- Status source of truth: `docs/design/heqk-parity-gaps.md` (gap register) + `docs/design/heqk-decisions-2026-11-08.md` (decision register). Gates: `os/kernel/validate.sh` (QEMU) + `os/kernel/tools/mc-e2e.sh` (API + browser).
- The **legacy Linux-tier** OS architecture (bootc, Podman, cosign) was `docs/architecture/Readme.md`, removed 2026-11-20 (#1386); read it from history with `git show 2600afdb3^:docs/architecture/Readme.md`. Historical; not canon for heqk.

When these docs and this file disagree, **the docs win** — update this file to match.

---

## The three load-bearing decisions (#1 and #2 are LEGACY Linux-tier; see the ADR 0047 banner)

> 🛑 **ADR 0047 (ratified 2026-10-09) supersedes the tier split below.** **heqk replaces Linux on EVERY platform** (QEMU/VM, CM5, RK3588, N100/x86_64, cloud), and **Mission Control (UI + API) is served by heqk on the device**: browser → device, no Linux in the path, standalone by default. The bootc/Debian/Podman/Quadlet/systemd material below is the **transitional Linux tier**: bug and security fixes only, **no new feature work**. New capability lands in `os/kernel`. Linux is acceptable only as a build/dev host. The `legacy/linux-tier/crates/hookprobe-api` contract is now the *interface spec* the on-device server implements. Port order and real scale: `docs/design/heqk-everywhere-report-2026-10-09.md`. Do not plan or build product features on the Linux tier.
>
> ⚠️ **Substrate pivot (ADR 0043 + ADR 0044, ratified 2026-07-25)** *(scope widened by ADR 0047 above)*. HookProbe OS now runs on **two substrates**, and decisions #1/#2 below are **tier-scoped, not universal — "don't relitigate" applies only to the Linux/UEFI tier.** On the **UEFI + amd64/N100/cloud** tier: bootc/Debian, Wasm+Podman, exactly as written (canonical + permanent). On the **rpi-native tier (CM5 only, ADR 0044 D2)**: Linux is being **replaced entirely by the heqk microkernel** — a from-scratch Rust aarch64 capability microkernel as substrate **and** app-host (**zero Linux on CM5, not even a guest**, ADR 0044 D1). See `docs/roadmap/BuildPlan.md` **Track C** and `docs/architecture/MIGRATION-heqk.md`. **Do not read #1/#2 as universal.**

1. **[LEGACY, Linux tier only] The OS is a Containerfile — on the Linux/UEFI tier.** One signed OCI image is the source of truth; build with `podman build`, ship to a registry. The *update mechanism* splits by boot model (**ADR 0019**): on **UEFI** platforms (amd64/N100/VM/cloud, arm64-virt) bootc performs `upgrade`/`rollback` against a self-built Debian-bootc base; on **Raspberry-Pi-native Linux** an OCI-derived **A/B image-sync** delivers equivalent transactional update + rollback — bootc architecturally cannot manage the Pi's MBR/`config.txt`/SoC-firmware boot. Base distro **Debian/Ubuntu**; composefs-native backend pinned + tracked (experimental). mkosi/make-pi4 remains the factory first-flash. **⚠️ Superseded on the CM5/rpi-native tier (ADR 0043/0044):** heqk is a **third boot model** — bare-metal aarch64, `config.txt kernel=heqk8.img`, A/B tryboot + `hboot` — **no bootc/OCI/composefs/systemd/Debian.** *(Linux/UEFI: refined + accepted, not reopened. CM5: replaced by heqk.)*
2. **Logic & detection are Wasm components (WASI 0.2/0.3, WIT).** *(heqk today: signed Wasm via wasmi in an EL0 excursion; the Podman/Quadlet/sysext half of this item is LEGACY Linux tier.)* One `.wasm` runs on arm64/amd64/riscv64; capability-sandboxed by default; ~1–5 ms cold start; inference via WASI-NN (no GPU drivers). Heavy stateful services run as **rootless Podman containers (Quadlet)**; host-integral pieces (OVS, kernel bits) layer into the bootc image (`sysext`). **⚠️ On the CM5/heqk tier (ADR 0044):** the on-device Wasm host is a build target (Track C M5); detection rules are portable via the **RFC 9669 BPF ISA** (ADR 0043 D2, not Linux eBPF); and heavy services run **native-on-heqk or hosted off-device (ADR 0044 D3) — NOT in Podman/Quadlet and NOT in a Linux guest.**
3. **Operated by intent, not configured.** The operator declares *what they want*; **AEGIS** reconciles it. Config is a generated artifact, never the interface.

## Architecture — three layers

```
HookProbe OS (experience)  — operated by INTENT · Mission Control · AEGIS
LOGIC: Wasm (WASI)  +  SERVICES: Podman (rootless, Quadlet)   [Linux/UEFI tier]
        Wasm host on heqk  +  services native-on-heqk / off-device [CM5/heqk tier, ADR 0044]
SUBSTRATE:  UEFI/amd64 → HookProbe Base (Containerfile · bootc · Debian)
            CM5/rpi-native → heqk microkernel (bare-metal aarch64, zero Linux — ADR 0043/0044)
Hardware: Pi 5 · RK3588 · N100 · VM · Cloud · HP appliances   |   CM5 (heqk)
```
Everything above "Substrate" is identical **from the operator's view** on every platform (capability-gated off the Platform Manifest). Hardware differences are absorbed by the Base image + the **Platform Manifest**; on CM5 the substrate itself differs (heqk), but the swap is designed to be **invisible** to Mission Control (ADR 0044 M6).

## Core invariants

- **Detect once, query forever.** Bootstrap probes hardware *once* at first boot and writes the signed **Platform Manifest** (`/var/lib/hookprobe/manifest.json`, schema 2). Nothing else re-probes hardware. The manifest carries capabilities **and** crypto posture.
- **Capabilities, not branches.** Code never asks "is this a Pi?" — it asks "is `wifi7`/`openvswitch`/`edge_ai` granted?" The UI renders, greys-with-reason, or hides purely from the manifest.
- **Standalone by default.** A device runs a full local SOC with **no account, no cloud, air-gapped**. Cloud/account is an *additive* enrollment layer (MSSP or self-hosted control plane), never a precondition. Device identity (TPM-bound keypair) exists before any account.
- **AEGIS = deterministic reconciler (always local, no model needed) + AI planner (BYO LLM, assistive, never in the enforcement path).** Model is the operator's choice: any OpenAI-compatible endpoint, or local Ollama/llama.cpp/vLLM.
- **Bounded & honest retention.** Local retention is capped by storage and the real window is shown to the operator; tiered (pcap → events → alerts/evidence); offload to SIEM/object store to exceed local capacity. Data lives on a persistent partition separate from the immutable rootfs.
- **Data plane out-of-band by default**, inline opt-in; per-interface fail-open (default) / fail-closed (policy choice).
- **Enforcement separation — observe by default; drop only a genuine attack or resource-exhaustion event (ADR 0023).** A legitimate customer connection must ALWAYS pass. Detectors emit alerts; a single `decide()` enforces, graduated by confidence into a tri-state verdict (`Observed` → `RateLimit` (bounded, self-reverting) → `Quarantine`/`FrameDrop` (confirmed, ADR 0018)), plus a management-safety `Allowlisted` floor. The **only** inline drops keyed on suspicion-free facts are: a confirmed port scan, a truly-malformed frame, a real L1/L2 flood, and the new **resource-shed** (per-source new-conn cap + PSI CPU/mem pressure — self-reverting, keyed on RESOURCE REALITY, never identity; a nearly full connection table is reported and drops nothing). Beaconing/lateral/UDP-slow-ICMP-scan/host-EDR are observe-only by construction. Enforced by the release-blocking `0.7-separation-matrix` gate (33 rows: 22 verdict-level + 11 frame-level, legit-passes + attacks-caught, both directions).
- **Trust nothing unsigned.** **heqk (current):** boot/image signing is hybrid **Ed25519 + SLH-DSA-SHA2-128s** (FIPS 205), signed by `hboot`/`heqk-sign` (`os/build/heqk-sign`), verified fail-closed against the trust root in `os/kernel/boot-abi/src/verify.rs`. **ML-KEM is shipped:** ML-KEM-768 via RustCrypto `ml-kem =0.3.4` (`kem 0.3.0` final) in `securechannel` (Noise IK PQ-hybrid control channel) and `tlsprov` (TLS `X25519MLKEM768`, served by the EL0 TLS host). Crypto-agile per ADR 0002; the CBOM reports implemented-vs-roadmap honestly, never fabricated. *(Legacy Linux tier only: cosign-keyless ECDSA-P256 image signing, ML-DSA-65 + Ed25519 module signing, SBOM/SLSA via `builder/`.)*

## Components (all modules on one base — none is a separate product)

| Component | Role | Mission Control workspace |
|---|---|---|
| **Senzorium** | Observation: capture, flows, host/eBPF telemetry, log ingest → common event schema | **Observe** |
| **NAPSE** | Network IDS/IPS sensor | **Detect** |
| **AEGIS** | Deterministic reconciler + pluggable AI planner | **Investigate** (and the intent layer everywhere) |
| **HYDRA** | Threat-intelligence & enrichment pipeline (IOC/STIX/TAXII/MISP, CVE, anomaly, predictor — the production 11-service `ids-hydra-*` stack) | **Intelligence** |
| **QSecBit** | Composite cyber-resilience score (Mahalanobis + ML attack prob. + entropy) | Security Score / the **Organism Status** orb |
| **Platform Manifest** | Signed source of truth (capabilities, crypto posture, modules) | — |
| **Supervisor** | Resolves module `requires`/`grants`/`provides` vs manifest; reconciles modules; *is* the Marketplace backend | — |
| **Mission Control** | Manifest-driven operator UX | — |

> ⚠️ **Mapping corrected against production (2026-06-29; see `docs/research/v2-reconciliation.md`).** **HYDRA = threat-intelligence / enrichment** → the **Intelligence** workspace (confirmed 4× on real devices: `fortress-ids`, `guardian-hydra-lite "Threat Feed Sync"`, and the cloud's 11-service `ids-hydra-*` pipeline). The **Automate** workspace is a *net-new* automation/SOAR concern — no V1 "HYDRA automation" engine exists; seed it from the proven reconcilers (`sdn_autopilot`/`organism_selfheal`/`nac-policy-sync`) under AEGIS. The earlier "HYDRA = automation" resolution was wrong against reality and is reverted.

## Mission Control — one app, many lenses

One platform, one data model, one **evidence graph** (`Device → Interface → Packet → Connection → Session → Application → User → … → Threat → Incident → Response → Report`), one **Telemetry Fabric** (the elevated "logs"), one omnipresent **AI Copilot** (`⌘/Ctrl-K`). Workspaces are *views* over the shared kernel + core services, not separate apps.

Workspaces: Mission Control · Workspace · Observe · Detect · Investigate · Protect · Network/Gateway · Automate · Intelligence · Customers · Business · Knowledge · Administration · AI Copilot.

Lifecycle maps onto workspaces: **Build/Deploy** → Administration (Builder, Images, Modules, Provisioning, Enrollment, Edge Nodes); **Run** → Mission Control/Observe/Detect/Investigate/Protect/Automate/Intelligence; **Manage** → Administration/Customers/Business/Knowledge.

UX rules: capability-gated rendering · everything clickable (drills to evidence graph) · AI explanation panel everywhere (*why · confidence · evidence · model · related events*) · intent bar produces a **plan as a diff** the reconciler applies & verifies · mode-aware (standalone hides fleet/tenant/business). Route map is in `docs/architecture/MissionControl.md` appendix.

## Deployment modes

| Mode | Account? | For |
|---|---|---|
| **Standalone** (default) | none | Community, single-site, air-gap, sovereignty |
| **Cloud-linked (MSSP)** | `mssp.hookprobe.com` tenant | Fleets, multi-tenant, billing |
| **Self-hosted control plane** | your own endpoint | Enterprise/gov fleet ops without our cloud |

**Recursive multi-tenancy** (AWS-Organizations-style): `HookProbe → MSSP → Customer → Customer → …` by tenant inheritance, unlimited depth, no code changes. Hard per-tenant isolation (segregated data, scoped RBAC, separate keys). **Fleet** = pull-based GitOps; desired state (`hookprobe.yaml`) in Git; drift self-heal; staged rollout rings (canary → ring → fleet, health-gated). **Business model: source-available + commercial (ADR 0086, 2026-12-14, in force 2026-12-14)** — all software is under the **HookProbe Home and Research License 1.0** (`LicenseRef-HookProbe-HRL-1.0`): free only for home users protecting their own household and non-commercial university research; businesses, governments, MSSP/OEM/SaaS need a **commercial licence**; competing use is never licensed. Copyright **FORENSICS SRL** (HookProbe is its brand). Published **hardware designs stay CERN-OHL-S-2.0** + commercial. Trademark reserved; no outside contributions until the CLA is counsel-approved; third-party components keep their own licences; no copyleft dependencies (deny.toml). New crates/packages declare `license = "LicenseRef-HookProbe-HRL-1.0"`. See `LICENSING.md`.

## Naming

Software name is **always HookProbe OS**. *Guardian / Fortress / Virtual / Cloud* are marketing SKU names (hardware/target), never separate software.

**Current release: HookProbe OS v0.0-26 "Zamolxis"** (operator, 2026-11-14; ADR 0012 D1 amendment). Display form `v<major>.<minor>-<n>` + codename; SemVer form `0.0.26` in every HookProbe Cargo.toml / package.json / local Cargo.lock entry. The single source is `os/kernel/hal/src/release.rs` (`VERSION`, `CODENAME`, `SEMVER`, compile-time checked against its own Cargo version); `tools/ci/release_check.py` (gate g0) fails on drift. A new release changes `release.rs`, every version (re-run the alignment), and adds `docs/releases/v<version>.md`. Tagging and signing a release stay operator (Red) steps.

## Repository layout (merged repo `hookprobe`, 2026-11-07)

This repo is `github.com/hookprobe/hookprobe`. HookProbe OS is the top level, and the old V1
repo lives under `legacy/v1/`. Old → new paths: `docs/PATHS.md`.

```
os/kernel/          heqk: ONE self-contained nightly no_std Cargo workspace (never split it)
os/mission-control/ the UI, embedded into heqk by os/kernel/kernel/build.rs
os/build/           image build engine (make-cm5-heqk-image.sh / -disk.sh, heqk-sign)
os/{drivers,networking,security,device-identity,provisioning}/   index READMEs into os/kernel
                    (os/drivers/firmware/ holds the CYW43455 blobs)
appliance/{cm5,waveshare-dual-eth,hookprobe-sbc,nanopi-m5,nanopi-zero2}/   hardware profiles
                    (how the OS sees a board; the two NanoPi profiles are bench / candidate, not products)
hardware/           HookProbe board designs, public, CERN-OHL-S-2.0 + commercial (ADR 0064 D2/D6).
                    hookprobe-sbc/ = own RK3588 board, rev A (KiCad from generator scripts; unrouted).
                    Edit the scripts, never the .kicad_* output. Gated behind CM5 validation (H0).
onboarding/{wifi,enrollment,setup-ui}/  enrollment/responder-sim = host control-plane responder
docs/{architecture,getting-started,security,roadmap,adr,design,research}/
tools/{build,flash,diagnostics}/
legacy/v1/          the original Python/Zig HookProbe (frozen)
legacy/linux-tier/  V2 bootc/Debian tier: its own Cargo workspace (crates/, modules/, base/,
                    builder/, platforms/…); bug + security fixes only (ADR 0047)
```
New capability lands in `os/` (ADR 0047). **The design test:** adding new hardware = one profile
in `appliance/`. No UI, installer, or API change.

---

## Project agents (`.claude/agents/`) — the Product Cortex, Ring 1

Eleven personas drive the V2 lifecycle (**ADR 0011 — Product Cortex**: agentic PLM as a lens on the evidence graph; roster **capped at 11 (ADR 0013)** — the requirement→retirement extension; new roles need an ADR). Delegate by role:
- **`product-steward`** — PLM brain: `docs/roadmap/BuildPlan.md` status truth, ADR hygiene, cross-doc reconciliation, traceability, roadmap reviews. Canon: `docs/roadmap/BuildPlan.md` + `docs/adr/0011-product-cortex.md`.
- **`ux-architect`** — interaction design, flows, wireframes, navigation, "fewer-steps" simplification, competitive UX positioning. Canon: `docs/architecture/MissionControl.md` (the target dashboard).
- **`os-architect`** — OS/RTOS architecture: heqk substrate (legacy: bootc image), Wasm module model, Platform Manifest, supervisor/reconciler, data plane, retention, supply chain/PQC, fleet. Canon: ADR 0047 + `os/kernel/ARCHITECTURE.md` (legacy tier: the removed `docs/architecture/Readme.md`, in git history).
- **`code-developer`** — implements Mission Control + modules; benchmarks the stack before committing (see below).
- **`security-auditor`** — adversarial reviews: threat models, supply chain (cosign/SBOM/CBOM/SLSA), PQC posture, eBPF/Wasm privilege boundaries, RBAC/encryption.
- **`verification-engineer`** — the gates (`os/kernel/validate.sh` QEMU + `os/kernel/tools/mc-e2e.sh` API/browser → CM5 metal; legacy Linux tier: `builder/gate-ladder.sh`), CI, benchmark honesty.
- **`release-engineer`** — `os/build/` pipeline (legacy: `builder/`), signing/trust store, image variants, rollout rings, changelog discipline.
- **`telemetry-analyst`** — field/test evidence → lifecycle feedback: perf regressions, capability-tier truth per platform, evidence-graph queries (read-only on live devices).
- **`ideation-scout`** — upstream signal → candidate requirements: market/CVE/MITRE-ATT&CK/competitor/GitHub-issue scanning, proposes `idea`/`requirement` nodes (ADR 0013 D3).
- **`market-intelligence`** — positioning & competitive tracking, the hookprobe.com narrative; owns `docs/research/product-cortex-competitive.md` (ADR 0013 D3/D5).
- **`retirement-agent`** — downstream EOL: finds dead APIs/features/stale rules/unsupported hardware → proposes `retirement` events (ADR 0013 D3).

Cortex governance (all agents): **AI proposes, the deterministic gates enforce** (contract C9). Green = docs/analysis; Amber = code/ADR/roadmap changes (operator reviews); Red = commits, releases, flashing — never autonomous.

## The application stack (LOCKED)

Mission Control's stack is **locked: Astro + SolidJS** (ADR 0001, 2026-06-27). The UI lives in `os/mission-control/` and is embedded into heqk; the backend/API is **served by heqk on the device** (ADR 0047 D2), not by a Linux-tier Rust/Axum service (that was the legacy-tier backend). Do not relitigate.

## Design north star (V2)

**Customer-first, less-is-more, fewer steps.** Position as a **"SOC on a budget" that is ahead of FortiSOC / Microsoft Sentinel / Defender XDR** — zero-setup SOC from first boot, intent/natural-language instead of query languages, one unified console instead of many, capability-gated simplicity. `docs/architecture/MissionControl.md` is the guiding spec.

## Brand rules (every UI, page, document, diagram and message)

- Read `DESIGN.md` first. Take values from `tokens.json` through `var(--hp-...)`; never write a raw colour, font or size.
- Use only the logo files in `brand/assets.json`, and the names and approved text in `brand/rules.json`.
- Give each capability its true claim status (`brand/02-voice.md`). Planned work is never written in the present tense.
- If a brand decision is missing, stop, say what is missing and propose an answer. The operator decides.
- After a change run `python3 tools/brand/build.py`, then `python3 tools/brand/lint.py` (gate g0). Never edit generated files.

## Working conventions for this repo

- Treat ADR 0047 + `docs/architecture/MissionControl.md` as canonical (the legacy Linux-tier doc was removed; see the canon list above); keep them and this file in sync, and flag (don't silently resolve) any new contradictions.
- Capability-gate, don't hardware-branch. Manifest is the single source of truth.
- Default to `runtime: wasm` for detection/policy/enrichment. *(Legacy Linux tier only: `container` for heavy stateful services, `sysext`/image layer for host-integral pieces; on heqk, heavy services are native-on-heqk or off-device per ADR 0044 D3.)*
- Everything signed (heqk: Ed25519 + SLH-DSA via `os/build/heqk-sign`; legacy Linux tier: cosign); every image carries a CBOM; crypto choices are policy, not hardcoded.
- Never gate the device on an account; cloud features are additive.
