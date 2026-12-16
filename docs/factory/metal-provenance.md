<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Metal provenance: what a metal result states about where it ran

Phase 9 of [the build plan](gaps-and-build-plan-2026-12.md) (section 7, requirement M5). A metal result is worth
what it says about the hardware, the image and the test that produced it. This page lists the fields every metal
result carries, which of them `metal.yml` fills today, and what the bench has to report for the rest. The last
section is a request for the kernel/metal session; the operator can forward it as it stands.

Built 2026-12-16: `tools/factory/trace.py metal-emit` writes the fields, `trace.py validate` checks them, `view.py`
shows them (the run page and the explorer), and `trace.py lineage` prints them on its metal link. Tests:
`tools/factory/tests/test_metal_provenance.py`.

## The fields

A `metal` run's `gate.ran` has `attrs.substrate: metal` (the D9 class, unchanged) and every key below. A value
nobody reported is the literal `not_recorded`, never a guess, and `attrs.not_recorded` lists exactly those keys.
`attrs.recorded_by` says, per recorded key, who gave it: `bench` or `runner`. When both give a value, the bench's
wins.

| Key | Form (else `not_recorded`) | Meaning |
|---|---|---|
| `device` | one line, at most 100 characters; never a MAC address or a serial-number shape | the bench's name for the board under test (`cm5-bench-1`) |
| `board_revision` | one line, at most 100 characters | the board's revision (`1.0`, `rev 1.4`) |
| `firmware` | one line, at most 100 characters | the boot firmware the board ran (the EEPROM / bootloader version) |
| `image_digest` | `sha256:<64 hex>` (bare 64 hex is accepted and prefixed) | the digest of the image that was flashed and booted |
| `kernel_commit` | 40 hex | the commit the image (heqk) was built from |
| `fixture` | `{name, version}`, two one-line strings | the test that judged it: its path or name and its version |
| `operator` | `person:<login>` | the person who ran or attended the bench; never inferred |
| `started_at`, `ended_at` | ISO 8601 UTC (`…Z`); a time with an offset is converted; one without a zone is refused | when the test started and ended; `ended_at` is never before `started_at` |
| `raw_evidence` | `{digest: sha256:<64 hex>, path and/or artifact}` | the raw log the verdict came from: its digest and where it is kept |
| `metal_substrate` | `metal:<board>` (`metal:cm5`), lower case; never containing `qemu` | the bench's own statement of the hardware class it ran on |
| `hardware_id` | `hwid:<16 hex>` | the board's identifier, hashed (below); never the identifier |

The schema (`tools/factory/schema/factory-event-1.json`) requires the keys and checks each form. `trace.py
validate` also checks what the schema cannot say: no MAC address in `device`, `board_revision` or `firmware`, no
serial-number shape in `device`, the times in order, and `attrs.not_recorded` naming exactly the unrecorded keys.

## Hardware identity

A serial number or MAC address is never recorded in clear. If the bench reports one (key `serial`, `board_serial`,
`device_serial`, `mac` or `mac_address`, first found in that order; or a `device` that is itself a MAC or a
serial), the trace holds only

    hardware_id = "hwid:" + sha256("hookprobe-hardware-id:" + <repository> + ":" + <identifier>)[:16 hex]

The identifier is lower-cased first; a MAC's `-` separators become `:` and a leading `0x` is dropped, so the same
board gives the same id however the bench writes it. The salt is the repository name: the id tells two boards
apart and lets someone who already holds the identifier check it. It does not hide a guessable identifier: a
Raspberry Pi serial or a MAC from a known vendor prefix can be searched, because the salt is public. So the id is a
pseudonym, not a secret. A bench that wants more should report no identifier and name the board in `device`.

## QEMU is never metal

- `metal-emit` writes nothing when the bench says it ran on QEMU (`substrate` or `metal_substrate` containing
  `qemu`, or a `device` containing it).
- `validate` refuses, in a run of kind `metal`, a `gate.ran` on substrate `qemu` and a `gate.ran` whose actor names
  QEMU. In any run, it refuses a `substrate: metal` claim made by a QEMU actor, or whose `metal_substrate`,
  `device` or `board_revision` names QEMU. `metal_substrate` cannot hold `qemu` at all.
- The explorer shows, for a run that is not metal, only the substrate each gate claims (`host: g0`, `qemu: g2`).
  A QEMU pass is never drawn as metal.

## What `metal.yml` fills today

The runner knows four things without a kernel change. `metal.yml`'s trace step now calls

    trace.py metal-emit --bench out/ci/bench.json --out out/ci/trace \
      --results out/ci/gate-results.json --log out/ci/logs/g6.log --artifact metal-g6 \
      --fixture os/kernel/tools/mc-e2e-metal.sh

| Key | Filled by the runner from |
|---|---|
| `kernel_commit` | the commit the run checked out (`GITHUB_SHA`; `metal.yml` runs on main only). This is the commit of the test code. The image the bench flashed is not proven to be built from it; the bench's `kernel_commit`, when reported, replaces it |
| `started_at`, `ended_at` | g6's window: `gate-results.json`'s `ts` (written when the gate ended) less g6's `seconds` |
| `raw_evidence` | sha256 of `out/ci/logs/g6.log`, artifact `metal-g6`, path `logs/g6.log` inside it |
| `fixture` | `os/kernel/tools/mc-e2e-metal.sh` and its git blob id (what `git rev-parse HEAD:<path>` names) |

g6's existing output was checked for the rest (read only): `mc-e2e-metal.sh` prints the device's `/api/health`
reply, which says `substrate: heqk` (the OS, not the hardware) and no board, firmware, image or version. So
`device`, `board_revision`, `firmware`, `image_digest`, `operator`, `metal_substrate` and `hardware_id` stay
`not_recorded` until the bench reports them. `operator` is never taken from the runner: whoever dispatched the run
or approved the `metal-bench` environment is not, by that, the person at the bench.

## Request to the kernel/metal session (for the operator to forward)

> The factory now records, for every metal result, the fields in `docs/factory/metal-provenance.md`. The runner
> fills the kernel commit, g6's window, the log digest and the fixture. Only the bench can supply the rest. Please
> have the g6 bench run (`gates.sh gate_g6` → `os/kernel/tools/mc-e2e-metal.sh`, or a step after it) write
> `out/ci/bench.json`, a JSON object with:
>
> 1. `result`: `pass` or `fail` (as today), and `gate`: `g6`.
> 2. `substrate`: `metal:cm5` (lower case, `metal:<board>`), stated by the bench about the board it drove.
> 3. `device`: the bench's name for the board under test (e.g. `cm5-bench-1`). Not a serial number or MAC.
> 4. `board_revision`: the board's revision as the bench knows it (the CM5's revision code or the carrier's revision).
> 5. `firmware`: the boot EEPROM / bootloader version the board ran.
> 6. `image_digest`: `sha256:<64 hex>` of the image that was flashed and booted.
> 7. `kernel_commit`: the full 40-hex commit the flashed heqk image was built from.
> 8. `fixture`: `{"name": ..., "version": ...}` when the test is anything other than the checked-out
>    `mc-e2e-metal.sh` (the runner records that one already).
> 9. `operator`: `person:<GitHub login>` of the person who ran or attended the bench, only when a person did;
>    leave it out for an unattended nightly.
> 10. `started_at`, `ended_at`: ISO 8601 UTC with a `Z`, around the test itself, if they differ from g6's window.
> 11. `raw_evidence`: `{"digest": "sha256:<64 hex>", "path": "<path inside the metal-g6 artifact>"}` for the
>     device-side results file (`~/heqk-metal-logs/…`) or serial log, copied under `out/ci/` so it is uploaded.
> 12. Optionally `serial` (or `mac`): it is hashed with the repository salt into `hardware_id` and never stored in
>     clear.
>
> Any key left out is recorded as `not_recorded`, so these can land one at a time. No factory change is needed
> when they do: `metal.yml`'s step already passes `bench.json` to `metal-emit`. The step that writes `bench.json`
> today (a short Python block in `metal.yml` that copies g6's result) would then merge the bench's file instead of
> writing its own; that is a one-line workflow change, made when the bench's file exists.
