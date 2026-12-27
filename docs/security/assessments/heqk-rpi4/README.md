# heqk defensive security assessment from a Raspberry Pi 4

This assessment asks one question: do heqk's security boundaries hold under realistic and
adversarial network conditions? The answer has to rest on evidence someone else can reproduce.
The goal is not a long list of findings.

| | |
|---|---|
| Status | Static audit done; three live windows on the CM5 (2026-12-25, -26 and -27), all on bench images. 14 findings: 9 fixed on main, 4 open, 1 accepted for now. One design gap (D-01). No open hypotheses. |
| Source commit | `8aa47b83f4fbbe1812d77be42665b62bdc4f35dd` (origin/main, 2026-12-24) |
| Started | 2026-12-24 |
| Kind | Authorized defensive assessment of HookProbe's own code and bench hardware |

## Scope

**In scope:**
- heqk source and build artefacts.
- The bench CM5 running heqk.
- The bench LAN and its interfaces.
- QEMU test environments.
- The bench Raspberry Pi 4, used as the assessment workstation.

**Out of scope:**
- Third-party infrastructure, public addresses, and unrelated networks or devices.
- Credential theft, persistence, destructive exploits, data exfiltration, and denial of service.
- Changing secure-boot fuses, OTP, EEPROM boot configuration or trust roots.
- Flashing, rebooting, power cycling, or changing network configuration without the operator's approval.

**Bench rules that apply here:**
- 802.11 is receive-only: no injected management frames.
- Relay and flashing go only through the kernel session.
- The Pi 4 takes one SSH session at a time.
- Active tests on the CM5 need the operator's approval first.

## Architecture

```
dev host (source, QEMU, evidence archive)
   │ mgmt LAN
   ▼
Raspberry Pi 4  ── eth0: <ws-mgmt-ip>  (management)
 "assessment     ── wlan0: <ws-lan-ip> ── Wi-Fi ──►  CM5 running heqk
  workstation"                                        <target-lan-ip> (AP / LAN gateway)
                                                      <target-mgmt-ip> (Mission Control, mgmt VLAN)
```

The Pi 4 is an independent observer and test client. It has no privileged access to the target.

## Method

1. **Reconnaissance:** pin the commit, inventory the workstation, identify the target, confirm it is reachable.
2. **Static audit:** map the security-critical paths in the source and record hypotheses. Each hypothesis carries a file, function, line range and commit.
3. **Plan the dynamic tests:** each test states its hypothesis, code path, expected safe behaviour, exact input, and rate and resource limits. The operator approves the plan before anything runs.
4. **Passive, then low-rate active tests from the Pi 4**, run only in agreed windows.
5. **Findings:** each finding goes to [findings.json](findings.json) and to the kernel session.

Every result says where it came from: **source analysis**, **QEMU**, or **CM5 metal**. A QEMU pass is
never reported as a metal pass, and a hypothesis is never called a vulnerability.

## Identifiers

The repository is public, so no bench address, MAC address or SSID appears here. These documents use
the placeholders `<ws-mgmt-ip>`, `<ws-lan-ip>`, `<target-lan-ip>`, `<target-lan-mac>`,
`<target-mgmt-ip>` and `<target-ssid>`. The real values, the raw packet captures and the logs are kept
in the operator's local evidence archive outside the repository. [evidence/](evidence/) lists each
artefact by SHA-256.

## Documents

| File | Contents | Status |
|---|---|---|
| [environment.md](environment.md) | Workstation, target, network and software versions | Phase 1 |
| [attack-surface.md](attack-surface.md) | Attack surface (source, shipping features) | Phase 1 |
| [source-audit.md](source-audit.md) | Static audit findings | Phase 1 |
| [network-assessment.md](network-assessment.md) | Layer 2/3 and device policy | Findings merged except D-01 |
| [protocol-assessment.md](protocol-assessment.md) | DNS, TLS, TCP, UDP and QUIC | Includes the ways around Shield that remain |
| [trust-chain.md](trust-chain.md) | Boot, identity and crypto | Phase 1 |
| [service-resilience.md](service-resilience.md) | Watchdog, supervisor and recovery | Phase 1 |
| [findings.json](findings.json) | Machine-readable finding register | Live |
| [dynamic-test-plan.md](dynamic-test-plan.md) | Proposed QEMU, passive and active tests | Rows approved one by one; results in metal-results.md |
| [remediation-plan.md](remediation-plan.md) | Prioritized fixes | Live |
| [design-proposals.md](design-proposals.md) | Designs for D-01, F-06, F-02/F-13, F-07; decision on F-08 | Written 2026-12-27 |
| [executive-summary.md](executive-summary.md) | Posture and open risks | Live |
| [assessment-log.md](assessment-log.md) | Running log of every action taken | Live |
- [metal-results.md](metal-results.md): live rows on the CM5, 2026-12-25 to 2026-12-27.
