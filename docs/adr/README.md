# Architecture Decision Records

Numbered, never renumbered. The current product is heqk everywhere (**ADR 0047**); ADRs written for the
bootc/Debian Linux tier remain as dated records and apply only to `legacy/linux-tier/` (path map:
[`docs/PATHS.md`](../PATHS.md)). Each ADR's own **Status** line is authoritative; this index is a summary
(as of 2026-11-09; statuses reconciled 2026-11-12 — see the note below the table). Current gap/decision status: [`heqk-parity-gaps.md`](../design/heqk-parity-gaps.md),
[`heqk-decisions-2026-11-08.md`](../design/heqk-decisions-2026-11-08.md).

| # | Title | Status | Superseded by |
|---|---|---|---|
| [0001](0001-mission-control-stack.md) | Mission Control technology stack (Astro + SolidJS) | Accepted, locked | backend hosting: 0047 D2 |
| [0002](0002-crypto-agility-pqc.md) | Crypto-agility & post-quantum (PQC) layer | Accepted (amended 2026-11-09) | — |
| [0003](0003-platform-manifest-schema.md) | The Platform Manifest schema | Accepted | — |
| [0004](0004-secure-edge-transport.md) | Secure edge-to-edge transport: evolve HTP / NEURO / DSM | Accepted (amended 2026-11-09) | — |
| [0005](0005-unified-ebpf-detection.md) | Unified eBPF detection across the fleet | Accepted (Linux tier) | — |
| [0006](0006-os-hardening.md) | OS hardening posture + roadmap (immutable bootc appliance) | Accepted (Linux tier) | — |
| [0007](0007-data-at-rest-encryption.md) | Signed releases + data-at-rest encryption | Accepted (Linux tier) | — |
| [0008](0008-rbac-admin-operator.md) | Admin/operator RBAC | Accepted | — |
| [0009](0009-soc-brain-edge-cloud.md) | The SOC brain: two-tier detect→track→trace→display | Accepted | — |
| [0010](0010-zero-touch-provisioning.md) | Zero-touch provisioning: the captive portal | Accepted (portal not built; 2026-07-17 amendment Proposed) | — |
| [0011](0011-product-cortex.md) | Product Cortex: agentic PLM on the evidence graph | Accepted | — |
| [0012](0012-release-definition-cortex-pass.md) | What a release is: versioning, channels, rings | Accepted; D1 amended 2026-11-14 (operator): named releases `v<major>.<minor>-<n>` + codename, first is v0.0-26 "Zamolxis" (was calendar versioning) | — |
| [0013](0013-cortex-evolution-apis.md) | Product Cortex evolution | Accepted | — |
| [0014](0014-continuous-improvement-detection-lifecycle.md) | Continuous-improvement detection lifecycle | Accepted (2026-07-15 amendment Proposed) | — |
| [0015](0015-registry-driven-module-inclusion.md) | Registry-driven module inclusion | Accepted (Linux tier) | — |
| [0016](0016-artifact-hash-signing.md) | Artifact-hash signing | Accepted (Linux tier) | — |
| [0017](0017-authenticated-aot-cache.md) | Authenticated AOT cache | Accepted (Linux tier) | — |
| [0018](0018-inline-quarantine-safety.md) | Inline quarantine safety: confirm before you drop | Accepted | — |
| [0019](0019-bootc-debian-substrate.md) | The bootc/Debian substrate | Accepted (Linux tier) | in part by 0047 |
| [0020](0020-adversarial-resilience-harness.md) | Adversarial resilience harness | Accepted with conditions | — |
| [0021](0021-multiarch-native-artifact-digests.md) | Multi-arch native-artifact digests | Accepted (Linux tier) | — |
| [0022](0022-behavioral-quarantine-vs-static-allowlists.md) | Dynamic behavioral quarantine replaces static allowlists | Accepted | — |
| [0023](0023-enforcement-separation.md) | Enforcement separation | Accepted; D4 gains the RF finding classes, observe-only (2027-01-02) | — |
| [0024](0024-exploitability-vex-pipeline.md) | Exploitability & VEX pipeline | Accepted | — |
| [0025](0025-aegis-byo-llm-planner.md) | AEGIS BYO-LLM planner | Accepted | — |
| [0026](0026-sigma-yara-detection.md) | Sigma + YARA rule ingestion | Accepted | — |
| [0027](0027-hydra-ioc-threat-intel-enrichment.md) | HYDRA's IOC/threat-intel lens | Accepted | — |
| [0028](0028-rbac-enforcement.md) | RBAC enforcement | Accepted | — |
| [0029](0029-unified-pi-fatboot-dual-kernel.md) | Unified Raspberry Pi fat-boot image | Superseded | 0043 / 0047 |
| [0030](0030-single-kernel-convergence-bridge.md) | Fat-boot improvements + single-kernel convergence bridge | Superseded | 0043 / 0047 |
| [0031](0031-dataplane-performance-strategy.md) | Data-plane performance strategy | Accepted (Linux tier) | — |
| [0032](0032-custom-edge-kernel-btf-mainline-rp1.md) | BTF-enabled edge kernel | Superseded | 0043 / 0047 |
| [0033](0033-dns-sinkhole-rpz.md) | DNS sinkhole / RPZ enforcement | Accepted (Linux tier) | — (heqk counterpart: 0052) |
| [0034](0034-adaptive-wifi-regdomain-and-calibration.md) | Adaptive Wi-Fi: regdomain + calibration | Accepted (Linux tier) | — |
| [0035](0035-substrate-ownership-underlay-overlay.md) | HookProbe Linux: substrate ownership & underlay/overlay | Retired (operator 2026-11-12) | 0043 (D3) / 0047 |
| [0036](0036-verifiable-supply-chain-reproducible-bootstrappable.md) | Verifiable supply chain | Retired (operator 2026-11-12) | — (R1 gate now in 0063) |
| [0037](0037-zero-touch-onboarding-flasher-provisioning.md) | Zero-touch onboarding & flasher-as-factory | Retired (operator 2026-11-12) | in part 0051 / 0054 / 0058 / 0059 |
| [0038](0038-ai-tiers-bpf-lsm-process-trust.md) | AI tiers & BPF-LSM process trust | Retired (operator 2026-11-12) | 0047 (BPF-LSM part) |
| [0039](0039-system-minimization-image-cleaning.md) | System minimization & image cleaning | Retired (operator 2026-11-12) | 0044 / 0047 |
| [0040](0040-experience-ux-ui-scope-gui-features.md) | The experience layer: UX, UI scope, GUI features | Retired (operator 2026-11-12) | — |
| [0041](0041-container-vm-overlay-management.md) | The container & VM overlay | Retired (operator 2026-11-12) | 0044 D1 / 0047 |
| [0042](0042-wifi-security-surface-wids-and-radio-tiers.md) | Wi-Fi as a security surface (WIDS) | Retired (operator 2026-11-12) | — |
| [0043](0043-heqk-microkernel-substrate.md) | The heqk microkernel substrate | Ratified | in part by 0047 |
| [0044](0044-zero-linux-rpi-native-cm5.md) | Zero-Linux on CM5 | Ratified | in part by 0047 (D2) |
| [0045](0045-default-dev-test-credentials.md) | Default dev/test credentials | Accepted (operator 2026-11-12) | — |
| [0046](0046-github-migration-and-key-custody.md) | GitHub migration & key custody | Accepted (operator 2026-11-12) — migration done 2026-11-07 | — |
| [0047](0047-heqk-everywhere-on-device-mission-control.md) | heqk replaces Linux everywhere; Mission Control on device | Ratified | — |
| [0048](0048-RESERVED.md) | Reserved: BOI / HookProbe Behavioural Genome | Reserved, not cut | — |
| [0049](0049-wan-policy-authority-and-ipv6-source-identity.md) | WAN policy authority, IPv6 source identity | Accepted | — |
| [0050](0050-heqk-parser-placement-el1-vs-el0.md) | heqk parser placement: EL1 vs EL0 | Accepted | — |
| [0051](0051-mission-control-https.md) | Mission Control HTTPS | Accepted | — |
| [0052](0052-shield-v2-dns-protection-on-heqk.md) | Shield v2: DNS protection on heqk | Accepted (operator 2026-11-12); implemented, metal-proven (G22) | — |
| [0053](0053-operator-write-actions-on-device.md) | Operator write actions in on-device Mission Control | Accepted with modifications | — |
| [0054](0054-ap-provisioning-per-device-credential.md) | Wi-Fi AP provisioning: per-device setup credential | Accepted (increment 1 built) | — |
| [0055](0055-owner-policy-journal.md) | Owner policy journal: durable owner settings from Mission Control | Proposed contract (direction approved 2026-11-09); amends 0053 D1/S7 | — |
| [0056](0056-device-upload-interface.md) | Device-side upload interface (signed artifacts over HTTPS) | Proposed contract (direction approved 2026-11-09); flasher countersign pending | — |
| [0057](0057-shield-protection-levels.md) | Shield protection levels (categories + relaxed/balanced/strict) | Implemented, metal-proven | — |
| [0058](0058-owner-signed-runtime-config.md) | Owner-signed configuration on a running device (WAN, Wi-Fi, policy) | Accepted (operator 2026-11-10: configuration journey + eight rules; reconciled 2026-11-12) | 0056 (extends D2, answers open item 2) |
| [0059](0059-secure-configuration-management.md) | Secure configuration management: signed-bytes-only rule, HQCFG1 bundle, cfgd trial/commit/revert, key hierarchy, hsh at EL0, recovery | Accepted (operator 2026-11-12: D1–D8, D10 as written; D9 R6 = D; MVP order 2026-11-10); evidence: `docs/design/secure-config-assessment-2026-11-10.md`, `docs/design/adr0059-implementation.md` | 0049 D1, 0056, 0058 (amends D2/D3/Consequences) |
| [0060](0060-heqk-smp-execution-model-core-roles-bkl.md) | heqk SMP execution model, core roles (DP/CP/MG), admission-time allocation, transitional BKL with gates | Proposed (2026-11-11; operator direction recorded, review pending); amendment 2026-11-26 proposed: worker cores first (S0a–S4), start path per tier, S3 resolved on metal | Replaces `os/kernel/ARCHITECTURE.md` single-core contract (after D3) |
| [0061](0061-heqk-memory-budgets-and-admission.md) | heqk memory discovery, budgets and admission (every byte budgeted, no overcommit) | Proposed (2026-11-11) | — |
| [0062](0062-heqk-microarchitectural-isolation-multi-tenant-pop.md) | Microarchitectural isolation and verified security eligibility for multi-tenant SASE PoPs (V0: eligibility verified, never configured) | Proposed (2026-11-11; operator decisions recorded, review pending) | Amends `HEQK_REMEDIATION_PLAN.md` §4.4, `SECURITY.md` CNTPCT residual, ADR 0050 |
| [0063](0063-autonomous-cicd-gate-spine-and-heal-loop.md) | Autonomous CI/CD: one deterministic gate spine, five lifecycle loops (renumbered from the duplicate 0052 on 2026-11-12) | **Accepted (operator, 2026-12-13)**; gates implemented on main (PR #738); the heal loop has not yet completed a live run | — |
| [0064](0064-hookprobe-hardware-program.md) | HookProbe hardware program: from CM5 to a HookProbe board (RK3588), after CM5 is validated (gates H0–H5; intermediate same-SoC board first; QCN9274 Wi-Fi 7 + EM9293 5G; design files private) | Proposed (2026-11-14); D6 decided: CERN-OHL-S-2.0 + commercial, design published in `hardware/` as work in progress | Extends 0047 D1/D4 |
| [0065](0065-heqk-wifi-driver-out-of-kernel.md) | The CYW43455 Wi-Fi driver moves out of the heqk kernel; the kernel keeps only bus plumbing (device mapping, frame rings, supervision, chip reset, crash record) | Proposed (2026-11-14); D3 approved (2026-11-15); each step gate is the operator's; step 1 measured on metal: 388 ns per EL0 round trip, 1.2 µs with a full frame; implementation reconciled 2026-12-07; D8 decided 2026-12-07: a faulty driver is contained, not a hostile one (accepted limit) | Next step of 0050 D4 #5; extends 0044 D4 #7 |
| [0066](0066-sealed-evidence-export.md) | Sealed evidence export: replay the sealed evidence log over the enrolled PQ channel (HQX3, cursor + cumulative acks, privacy boundary in the codec) | Proposed (2026-11-17); host library written, 31/31 tests pass in CI g1 (#1272); control-plane receiver in responder-sim; not wired into heqk | Extends 0044 D3 (B2) |
| [0067](0067-heqk-efficiency-programme-and-ip-hygiene.md) | heqk efficiency programme: work-counter and PMU-timing gates with a performance ratchet, single-core fixes before SMP, hardware crypto in EL0 only, policy-specialised path, sign-time native detection modules, verdict tokens, evidence-recorded inspection shedding, thermal budget; firmware and GPL-derived code out of the image; publish-or-patent before push | Proposed (2026-11-19), amended the same day (D12 disclosure record for D5–D9, D13 as three counsel reviews, D10 learning is a direction only); not ratified: licensing- and patent-sensitive decisions stay subject to counsel; plan and status in `docs/roadmap/heqk-efficiency-build-plan.md` | Extends 0063 D3 and 0061 D5; sequences 0060 |
| [0070](0070-webusb-flasher-heqk-flash-stub.md) | Browser flasher: WebUSB rpiboot loads a heqk flash stub (no Linux) that verifies the signed image with the OTA/boot verifier, then writes the eMMC over a vendor-class USB protocol (HQFL) and reads it back; replaces the write path of retired 0037 | Proposed; operator decision 2026-11-24 option (a); browser side built and tested offline (`tools/flash/web`), stub and its DWC2 device driver not built, nothing metal-verified | Replaces 0037 Decision 1 (write path) |
| [0071](0071-heqk-conductor-directed-execution.md) | heqk Conductor: directed execution. The device keeps authority (HP-EXEC v1 single-use capabilities, kernel-held delegation key, ledger as egress audit, five verifier statuses); compute is interchangeable and never trusted (providers P0 native engine … P5 external API, provable confinement, data classes per tier); the explainer contract has one source of truth (Neuro's) | Accepted (operator, 2026-12-01; leases undecided) (2026-11-24); C0 and the native engine built (host + emulated A76, not metal); C1 onward accepted; D12 decided publish; amendment 2026-11-26: heqk-native only (P4, P5 removed, operator), fleet aggregation across heqk nodes with bit-exact verified redundancy (proposed) | Supersedes x86 de-Linux plan §4a row (a) |
| [0072](0072-el0-fpsimd-grant.md) | FP/SIMD for one granted EL0 server (Conductor KR-1 = Neuro R2): FPEN only inside that server's excursion, a 528-byte V-register save area owned by it, a second grant fails the build until owner-switch scrubbing exists, `SCTLR_EL1.A` cleared explicitly; R0 from metal: A76 r4p1, DotProd = 1, SVE = 0 | Accepted (operator, 2026-11-30); the G46 review before shipping; after the 72 h soak | — |
| [0073](0073-heqk-adaptive-radio-intelligence.md) | Adaptive Radio Intelligence (ARI): the heqk Wi-Fi AP adapts channel and width to measured RF conditions within verified firmware capabilities and an operator-confirmed regulatory guard; policy in EL0, radio operations in the port; CSA only if verified, else idle-window restart with rollback (proposed) |
| [0074](0074-heqk-signed-workload-loader.md) | Signed workloads (HQW1) in the A/B artifact store, admitted once at boot: EL0 servers into their own address space, the worker-core engine image into the engine window; replaces include_bytes! for the Conductor harness and engine (KR-2 steps a + b) (accepted 2026-11-30; kind-1 signed by the vendor root only) |
| [0075](0075-hookprobe-storage-subsystem.md) | HookProbe Storage: storage as a first-class heqk subsystem (umbrella for 0076 to 0082; specifications in `docs/storage/`). Replaces the first text under this number, a proposed SMB-first NAS record merged in #2177 and overruled the same day | **Accepted (operator, 2026-12-08)** as architecture baseline v0.1.0; not implemented; kernel interfaces are requirements for review | |
| [0076](0076-hookprobe-storage-e2ee-mandatory.md) | HookProbe Storage: end-to-end encryption is mandatory; the node holds ciphertext only; recovery is the owner's | **Accepted (operator, 2026-12-08)**; not implemented | |
| [0077](0077-hookprobe-storage-hybrid-nvme-usb.md) | HookProbe Storage: NVMe primary and a separately managed USB secondary; not RAID | **Accepted (operator, 2026-12-08)**; not implemented | |
| [0078](0078-hookprobe-storage-hsp-only.md) | HookProbe Storage: HSP is the only application protocol (carried inside HTP v2 since amendment 1, 2026-12-16; QUIC withdrawn); Finder, Files and Explorer through native client integrations; no SMB/NFS/WebDAV/SFTP; Time Machine excluded from v1 | **Accepted (operator, 2026-12-08)**; not implemented | |
| [0079](0079-hookprobe-storage-hpsf.md) | HookProbe Storage: HPSF, copy-on-write transactional storage; crash consistency is a gate before personal data | **Accepted (operator, 2026-12-08)**; first slice in `os/conductor/hpsf`; amendment 1 (persistent allocation map, 2026-12-12) | |
| [0080](0080-hookprobe-storage-isolated-services.md) | HookProbe Storage: the protocol server and the storage engine run as isolated services; no unrestricted block access for a network-facing service | **Accepted (operator, 2026-12-08)**; kernel interfaces for review | |
| [0081](0081-hookprobe-storage-crypto-agility.md) | HookProbe Storage: versioned suites and formats; suite 1 = SHA-256, HKDF, X25519, HPKE, ChaCha20-Poly1305 | **Accepted (operator, 2026-12-08)**; not implemented | |
| [0082](0082-hookprobe-storage-durable-acknowledgement.md) | HookProbe Storage: no acknowledgement before durability; drives are qualified by power-cut test; two separate gates | **Accepted (operator, 2026-12-08)**; first gate shown for the commit machinery only | |
| [0083](0083-htp-v2-native-remote-access.md) | Remote access is HTP v2 only (Noise IK + ML-KEM-768, built in heqk), carried to user devices only by the HookProbe app; no IKEv2 path; one pairing for VPN and storage | **Accepted (operator, 2026-12-12)**; amendment 1 (2026-12-13): device keys ECDSA P-256 in hardware. Handshake and records built (QEMU); session layer, control and pairing in `htp-wire` | |
| [0084](0084-software-factory-and-lessons.md) | The HookProbe software factory: a lit factory ahead of the gate spine (one run contract, one agent per task type, issues as the queue, the ADR 0063 three-job split for every type), with lessons as reviewed files in `docs/factory/lessons/` | **Accepted (operator, 2026-12-13)**. Lessons reach the heal prompt and are checked in g0 (#2332); the `docs-fix` workflow with an independent review step (#2341, #2357), cost recording with a monthly cap (#2342), the path-overlap check, `lesson` events and a local drill (#2356) are on main; **nothing has run on GitHub yet** | Extends 0011, 0013, 0063 |
| [0085](0085-factory-trace-contract.md) | Factory trace contract: one trace per run (derived `trace_id`), a versioned event envelope `hookprobe.factory.event/1` with a schema-1 projection, content-digest artifacts, every model-provider transfer recorded, cost with a status (`free_unmetered` is not `measured`), real turn and tool-call limits (`--max-turns` + stream), hash-chained traces with the head digest in the record comment; live view and graph store deferred | 🟡 **Proposed 2026-12-13** (operator set the direction after two external reviews). Build T0–T5 |
| [0086](0086-source-available-licensing.md) | Source-available licensing: software moves from HRL-1.0 to the HookProbe Home and Research License 1.0 (free for home users and non-commercial university research; everyone else commercial; competing use never) + commercial licence; FORENSICS SRL copyright; pre-0086 versions stay HRL; published hardware stays CERN-OHL-S; no copyleft deps; one public repository (protection by licence + HookProbe marks) | 🟡 **Proposed 2026-12-13**; model chosen 2026-12-14; licence text in force 2026-12-14 |
| [0087](0087-factory-run-view.md) | Factory run view: one self-contained HTML page per trace (`tools/factory/view.py render/index/watch`), no network request, honest about uncaptured steps; "live" is job by job; not in Mission Control; hosted view and graph store deferred | 🟡 Proposed (2026-12-14) |
| [0089](0089-evidence-graph-and-service-contracts.md) | One evidence graph with stated evidence classes (Declared / Observed / Verified / Inferred, class fixed by the writer's capability; an Inferred edge never alerts or enforces), service contracts in the supervisor (`needs`, service-level probe, verify, `Blocked` with a cause), a 1 MiB graph budget to be measured before the schema, owner labels as the learning record, passive application identity (no interception; BSD JA4 only); kernel work = requests KN-1 to KN-8 | ✅ Accepted (operator, 2026-12-17), with Amendment A1; Amendment A9 (RF records, 2027-01-02) accepted; budget numbers, label reasons and D3FEND naming still open |
| [0090](0090-brand-factory.md) | Brand work runs inside the software factory: one source (`tokens.json`, `brand/rules.json`), one direction, briefs rendered by the build, the brand files protected, drift paid down by the existing task types; no second orchestrator and no new task type | ✅ Accepted by the operator 2026-12-28 |
| [0091](0091-brand-brain.md) | The brand brain: claims, assets, productions and pages as reviewed records in git; one format and one check for this repository and the website's; a run proposes and a person approves; no database, no new service, no brand screen in Mission Control | ✅ Accepted by the operator 2026-12-28 |
| [0092](0092-identity-and-access-on-heqk.md) | Identity and access on heqk: an isolated `el0-iam` server, passkeys and no passwords, the owner key kept for standalone devices, the roles of ADR 0008, rights for a limited time; and every component states how it is watched, or the build fails | ✅ Accepted by the operator 2026-12-28 |
| [0093](0093-renewed-lists-over-htp-by-quorum.md) | A renewed Shield list reaches a device over HTP v2 or on a stick; it loads only with the owner's list signature and the statements of two of three witnesses that built the same list | 🟢 Accepted (2026-12-29); message formats built in `htp-wire`, nothing on a device; witnesses, keys and server open |
| [0094](0094-device-secrets-and-attestation-key.md) | No shared attestation key in a production HBoot; the security version rises with every security release, from SVN 2; device secrets tied to it only after a verified first stage | ✅ Accepted (operator, 2026-12-29); D1 built, D3 waits for TC-02/TC-03 |
| [0095](0095-rights-of-installed-programs.md) | What an installed program may do: five rights in the signed manifest, none by default; its web page is a stranger to Mission Control; an update that wants more waits for the owner | ✅ Accepted (operator, 2026-12-29); not enforced yet |
| [0096](0096-story-first-creative-work-and-motion.md) | The story comes first: every film and moving picture starts with an idea, a storyboard that says what each scene becomes, and an animatic; the studio draws nothing without them; each scene says what kind of truth it shows; one language of motion for every program; a person answers the last five questions | 🟡 Proposed 2026-12-29, at the operator's direction |
| [0097](0097-root-secret-of-a-cloud-machine.md) | The root secret of a cloud machine without a vTPM is drawn at its first start and lives on its own disk, in a partition of its own, never in an image; a copy of the disk is a copy of the key; the first certificate comes in over the serial console | 🟡 Proposed 2026-12-29; the place of the secret and the first certificate's way decided by the operator, nothing built |
| [0098](0098-motion-library.md) | The motion library: a way of moving is a brand record that says what it communicates, when to use it and how it is drawn; four states, and only the operator approves; a seal and a fingerprint keep an approved one from changing quietly; Blender first with one small kit; a new program or a model is a decision of its own; skills, not more agents | ✅ Accepted by the operator 2026-12-29, D1 to D7; also: everything in Blender, notes drawn over it when a film explains, no AI model. No technique is approved by this |
| [0099](0099-receive-only-rf-sensing.md) | Receive-only RF sensing, network-attached first | Accepted 2027-01-02 (operator); open items at its end, D1 and D6 before counsel | — |
| [0100](0100-knowing-load-before-adding-machines.md) | Knowing the load before adding machines: counts at the source, a recommendation, a person who acts | Proposed 2027-01-02; D3 (figures stay on our own machines) decided the same day (operator) | — |
| [0101](0101-evidence-time.md) | Evidence time carries its uncertainty and its trust: unknown, own, network or confirmed; nothing is deleted, expires or lets somebody in by a time that is not confirmed | Accepted 2027-01-02 (operator); the drift figure needs a run on a CM5, the estimator's place and the second source HomePods' agreement | — |
| [0102](0102-two-deployment-profiles.md) | One system, two deployment profiles: `heqk-only` carries the mechanism, `hookprobe-full` the judgement as well; the manifest is in the signed image, and protection is never lost in silence | Accepted 2027-01-02 (operator); `heqk-only` is a candidate in the emulator until D8 holds | — |

**Duplicate number 0052 — resolved 2026-11-12 (operator decision).** Two files carried 0052: Shield v2 (2026-11-07)
keeps 0052; the autonomous CI/CD ADR (2026-11-08) is now **[0063](0063-autonomous-cicd-gate-spine-and-heal-loop.md)**.
Every reference that meant the CI/CD record was updated (`tools/ci/**`, `.github/**`, `.gitignore`, `.gitleaks.toml`,
the crate `Cargo.toml` `publish = false` comments, one comment in `os/kernel/kernel/src/main.rs`,
`docs/compliance/cra-matrix.md`); references meaning Shield v2 keep 0052. Older commits / issues / PRs that say
"ADR 0052" about the gate spine or heal loop mean 0063.

**Status reconciled 2026-11-12 (A12 doc hygiene).** Status lines changed: 0029, 0030, 0032 (Proposed → Superseded,
matching this index and their banners); 0052 Shield (Proposed → Implemented, metal-proven; ratification to confirm);
0058 (Proposed → Accepted, operator 2026-11-10, `docs/design/adr0058-implementation.md`); 0059 (Proposed → Proposed,
partly decided). Dated notes only (no status change): 0052 CI/CD, 0055, 0056, and the Linux-tier ADRs 0005, 0006,
0007, 0015, 0016, 0017, 0021, 0031, 0033, 0034. No decision text was changed. Still awaiting the operator: 0045,
0046 (migration done 2026-11-07), 0052 CI/CD (+ renumber), 0055 / 0056 contracts, 0059 (rest), 0060–0062, and the
retirement of 0035–0042. `docs/design/heqk-audit-2026-11-10.md` §2 also lists 0003, 0008, 0014, 0024–0026, 0028,
0035, 0038, 0039, 0041 as Linux-tier; this index does not (left for the operator).

**Operator decisions 2026-11-12 (later the same day, PR #1020 follow-up).** Accepted: 0052 Shield v2, 0059 (D1–D8 and
D10 as written; R6 = D already recorded), 0045, 0046. Retired: 0035–0042 (superseding ADR in the last column where one
exists; each file carries a dated note, incl. the clauses live tooling still cites). CI/CD ADR renumbered 0052 → 0063.
Still awaiting the operator: 0055 / 0056 contracts, 0060–0062. (0063 CI/CD accepted 2026-12-13.)

Implementation status per ADR, with code evidence and deviations: `docs/design/heqk-audit-2026-11-10.md` §2.
