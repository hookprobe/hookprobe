#!/usr/bin/env python3
"""Shipping-flavour guard (W4, task #55): no development-only surface can enter the shipping build.

The shipping feature set is `tools/ci/shipping-features.txt` (the one source of truth for CI, release and the
factory). Cargo features are additive and imply others, so a check of the LIST alone is not enough: this resolves
every crate's enabled features for that set (`cargo tree --format '{p} |{f}|'`) and fails when any development-only
feature of ANY crate in the graph is active, or a `kernel` feature outside the allow-list — a bench transport, a debug shell extra, a seeded test path, a
self-rebooting or manufacturing-only build, a bench diagnostic.

    tools/ci/shipping_guard.py                    resolve with cargo (run from anywhere in the repo)
    tools/ci/shipping_guard.py --tree FILE        check a saved `cargo tree --format '{p} |{f}|'` output (tests)
    tools/ci/shipping_guard.py --features a,b     check another set (e.g. a factory override)
    tools/ci/shipping_guard.py --cloud a,b        check the image of a cloud machine: the same rules, and `cloud` instead of `cm5`

Exit 0 = clean, 1 = a forbidden feature is active (each one named, with the path that enables it), 2 = usage /
resolution error (fail-closed: an unresolvable set is never "clean").
"""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# Development-only features (any crate in the kernel's graph). Keep in step with the BENCH ONLY / never-shipped
# notes in os/kernel/kernel/Cargo.toml and os/kernel/arch-aarch64/Cargo.toml.
FORBIDDEN = {
    "hsh-dev": "development shell extras",
    "qemu-itest": "QEMU integration-test profile (virtio-rng entropy)",
    "plainmc": "Mission Control over plain HTTP without a certificate (QEMU tests only)",
    "swifi": "software fault-injection campaign ([P-swifi], QEMU)",
    "wasmhost": "Wasm-host beachhead and its QEMU gate (not in the release product)",
    "mboxdiag": "bench boot print of the firmware clock / throttle queries",
    "securechannel-selftest": "seeded / deterministic secure-channel entropy and test keys",
    "securechannel-host-responder": "seeded responder static (host PoP / responder-sim only)",
    "wpa3probe": "WPA3 feasibility probe (bench)",
    "lanbridge": "wired <-> Wi-Fi LAN bridge and IPv6 on eth1 (audit F5): QEMU proof only, no metal row yet",
    "wifi-pmkid-noexpire": "PMKID never-expire bench mode (REL-08)",
    "p15-bench": "eMMC write self-tests that clobber production LBAs",
    "scsigate": "QEMU gate of the cloud disk: writes a test partition at every start",
    "sitegate": "QEMU gate of a public website: trusts a key that the build made, and puts a test website on the disk",
    "vmgate": "QEMU gates of a cloud machine: the root secret is made from the clock",
    "crashtest": "deliberate kernel panic (metal test J10)",
    "wdtest": "deliberate watchdog hang (PS-36 metal: the journal across a watchdog reset)",
    "rngfault": "TRNG fault injection (cleanroom rng200 leaf; returns None or a predictable word while a fault is set)",
    "otaflip": "self-rebooting tryboot proof",
    "rollback-test": "self-rebooting rollback proof",
    "abcommit-metal": "rewrites config.txt/tryboot.txt every boot",
    "rpmb-provision": "irreversible RPMB key write (manufacturing op only)",
    "otp-provision": "irreversible OTP burn (factory only)",
    "txdiag": "GEM TX burst diagnostics",
    "stalldiag": "blocking Wi-Fi TX-stall snapshot",
    "guestprobe": "guest-SSID probe (bench)",
    "rxprof": "RX loop profiler",
    "mipdump": "RP1 MIP register dump",
    "txsram": "superseded TX-through-SRAM experiment",
    "txsweep": "GEM TX size/alignment sweep",
    "sepdiag": "Gate-R metal observability",
    "apsepdiag": "Gate-R metal observability on the Wi-Fi AP bench image (PS-13)",
    "segmetal": "segmentation arming bench (responder-sim)",
    "dnssink": "DNS sinkhole first-light",
    "dhcp": "smoltcp DHCP first-light",
    "netmetal": "GEM<->smoltcp first-light bridge",
    "stajoin": "WPA2 STA join proof (build-time credentials)",
    "detbench": "detection benchmark corpus replay (QEMU)",
    "ctlwatch": "Mirai control-channel signs, bench counters (Neuro docs 113/114)",
    "wlstat": "Wi-Fi leave and connected-time counters on the console (Neuro doc 120)",
    "listkey": "a renewed Shield list under a key of its own, no floor under its number yet (Neuro doc 135)",
    "conn6": "new IPv6 connections counted against the IPv4 limit, report only, until traffic is measured (rule 154)",
    "devcounts": "missing names and answered places per device, bench counters (Neuro docs 123 to 125)",
    "devnum": "lasting device numbers for the event store, not yet proven on the CM5 (KR-15)",
    "hsdekeys": "the keys that seal the event store's pages; the store in an image is a decision of the operator's (KR-16)",
    "evqueue": "detections as records for the event store, which does not run on a device yet (KR-15)",
    "srvgraph": "what a server on the internet began by itself: a test build only; an image with it is a decision of the operator's (ADR 0089 A8)",
    "actlog": "the lasting record of who did what, not yet proven on the CM5 (ADR 0092 D8)",
    "newplace": "uploads to a place a device never used, bench counters (Neuro doc 122)",
    "wifiheal-bench": "Wi-Fi self-heal metal trigger (injects a synthetic TX freeze / FWHALT)",
    "wifi-inject": "ADR 0065 S4 bench fault injection over /api/bench/wifi-inject (Wi-Fi, el0-neuro, evidence-log bursts)",
    "artstore-bench": "artifact-store metal trigger (tampers the ACTIVE store half on the eMMC, ADR 0059 0.4)",
    "wifi-diag": "ARI capability audit (raw firmware GETs, CSA / country / monitor / AP restart on the web console)",
    "fwcon-fast": "firmware console read every beat + full trap / stack dump (vendor test-firmware diagnostics, REL-08)",
    "t0inv": "ADR 0062 T0 inventory (hboot: ID registers, DTB, mailbox GET tags, gated SMCCC probe — bench only)",
    "flashstub": "ADR 0070 flash stub: whole-eMMC write gate (the USB flasher image only, never a device image)",
    "smp-probe": "ADR 0060 S1b QEMU gate: worker probe ops (unchecked raw read/write, MMU-boundary proof)",
    "mmu-probe": "ADR 0060 S1b QEMU gate: heqk-worker unchecked raw read/write ops (MMU-boundary proof)",
    "soctemp": "M2.4 bench: SoC temperature read from EL1; an engine job takes its helpers from the worker-core budget (enclosure run and the operator decide)",
    "heatrow": "M2.4 bench: back-to-back engine jobs with the real SoC sensor read every 10 s ([P-model-heat])",
    "attn15": "bench: the Conductor's experimental 15-bit attention scores in the engine image (changes the numbers); one timing row",
    "prof": "bench: the Conductor's stage timer in the engine image ([P-model-prof]); one timing row",
    "shedmid": "M2.4 bench: the faked temperature goes hot and cool in the middle of an engine job ([P-model-shed])",
    "soctemp-fake": "M2.4 bench: a build-time fake temperature reading, to walk the shed path on a cool board",
    "el0lend": "M3.5e internal: lending code for a stream core (bench and gate builds only)",
    "smplend-gate": "M3.5e QEMU gate [P-el0srv-lend]: a job on the stream core while frames cross",
    "wifi-lend": "M3.5e bench: the Wi-Fi server core runs jobs while the server waits (own worker vector table; metal rows and the operator decide)",
    "wifi-core": "M3.5d bench: el0-wifi as a stream on a worker core (metal rows and the operator decide; the engine loses one core)",
    "smpstream-gate": "M3.5c QEMU gate [P-el0srv-stream]: starts a worker core for the stream self-test",
    "smp-gates": "ADR 0060 SMP gates shared by the QEMU (smpboot) and CM5 (smpmetal) forms",
    "smpmetal": "ADR 0060 P3 CM5 metal batch 1: worker cores + SMP gates on the A76 (bench only)",
    "smpengine": "ADR 0060 P4: smpmetal + the engine gate on the A76 with its embedded signed test model (bench only)",
    "smpboot": "ADR 0060 QEMU SMP gates (semihosting exits, the build host's model TEST key)",
    "framefree": "ADR 0061 M3/D3 frame-pool free (bitmap, scrub, use-after-unmap walker) and its [P-frame-free] gate (bench until metal-proven)",
    "fpgrant": "ADR 0072 EL0 FP/SIMD grant (CPACR_EL1.FPEN in one server's excursion) and its [P-fpsimd-*] gates (bench until the G46 review)",
    "ctdudect": "PS-31 dudect timing test of the SAE P-256 code from the AP loop (bench measurement only)",
    "emmchs-withhold": "bench storage safety net: probe before the A/B confirm and withhold it unless an eMMC bus rung verified",
    "kr2": "ADR 0074 KR-2 workload store types + verifier (QEMU/bench until PR-4 after the soak; the MVP image is frozen)",
    "kr2-degrade": "ADR 0074 KR-2 K4 QEMU gate: the built-in workloads are not used and the store holds a refused engine",
    "wlmetal": "ADR 0074 kind 2 on CM5 metal (bench): the engine admitted from the real artifact store",
    "wl-nobuiltin": "ADR 0074 bench: the image carries no engine, the store package is the only one",
    "apengine": "bench: the AP image's worker cores load the store engine (no dispatcher, no model)",
    "apengine-trial": "bench: an apengine image that never commits its slot",
    "bench-nocommit": "bench: reboots to the previous slot where a healthy trial would commit",
    "condmetal": "bench: the Conductor signer on the CM5 (durable counters + ledger records in the evidence ring)",
    "apjoin": "bench: one Conductor job joined from the access point loop (never commits; no model)",
    "apmodel": "bench: apjoin with a model read from the eMMC while the access point serves (test key)",
    "condreset": "bench: zeroes the Conductor counter, epoch and anchor and erases its ledger records (operator-approved reset)",
    "kr3": "KR-3 (1)-(4) Conductor C1 sealed counter + epoch regions, the delegation keys and conductor_sign, [P-cond-ctr] / [P-cond-sign] (QEMU/bench until the eMMC wiring and the G46 review)",
    "modelup": "P4 phase 2 bench model upload (streamed 64 KiB chunk route, eMMC model gate, HQMSIG1 interim boot-root key)",
    "modelup-core": "P4 phase 2 model-upload logic + [P-model-up] QEMU gate (via smpboot)",
    "modelsig": "hal::modelsig (HQMSIG1 + the model gate), pulled only by modelup / modelup-core",
    "modelreal": "[P-model-real] bench gate: the real language model's A76 tokens/s and byte identity against the build host (embeds a golden window/answer)",
    "enginepair": "KR-5 bench: one engine job on two worker cores; the helper core maps the lead core's stack and arena read-write (gives up worker separation between the two)",
    "sdio-cardint": "BCM2712 plan M3.2 bench: el0-wifi RX polls gated on the SDHCI CARD_INT bit; shipping waits for the metal A/B (throughput, missed interrupts)",
    "coarse-bench": "[P-model-coarse] bench: the engine job under the Conductor's cheaper matrix product (the operator decides a switch; needs new golden files and a signed header bit)",
    "aheadbench": "[P-model-ahead] bench: the engine job timed at each cache hint (pulls coarse-bench)",
    "apgolden": "[AP-GOLDEN] bench: the golden window answered from an access point image (embeds the golden window and answer; pulls apmodel)",
    "apgoldjob": "[AP-GOLDJOB] bench: the golden window as a Conductor job from an access point image (pulls apgolden)",
    "planner": "[PLANNER] bench: the incident view's explanation by the device's own model (pulls apmodel, the test-key model)",
    "apps": "[APPS] bench: programs that people install (ADR 0095), run with exactly the rights of their signed package",
    "httplens": "[HTTPLENS] bench: Neuro's web rules v5 over request heads in el0-httplens, observe-only (operator go 2026-12-09: bench only)",
    "iamsrv": "[IAM] bench: el0-iam, the isolated sign-in server, with its self-test at every boot; nobody signs in with it (ADR 0092 D1, operator 2026-12-29)",
    "storsvc": "[STORSVC] bench, QEMU only: the EL0 storage service ABI (K6 / K7 / K8 step 1) with the exerciser el0-stor (operator go 2026-12-11)",
    "htpwire": "bench, QEMU only: HTP v2 session layer (htp-wire) beside the kernel record layer, seeded test keys (operator 2026-12-13: bench only first)",
    "htpframe": "bench: HTP v2 framing on the built record layer and handshake (operator 2026-12-13: bench only first)",
    "ridtap": "[RIDTAP] bench: Bluetooth and Wi-Fi scan events to el0-ridtap (os/rf/rid-ingest), counts only (backlog R0-1 / R0-3; owner decides on shipping)",
    "httplens-replay": "doc 100 §3.2 replay of exported capture frames through the bench lens (QEMU semihosting reads)",
    "helplost": "[P-model-lost] bench: core 0 changes a running worker's tables to make a helper fault inside a piece",
    "arena-kq": "QEMU gate only: 8 MiB worker arenas for the K-quant gate model of [P-model-product] (32 MiB of .bss)",
    "lendhelp": "[P-model-lend] bench: an engine helper on a core that hosts the EL0 probe task",
    "hsdeprobe": "KR-13 bench: the event store's speed test at the start of an access point image",
    "membw": "[P-model-membw] bench: sustained read bandwidth on the worker cores; adds a worker read job with no window check",
    "modeltwo": "KR-6 bench: two resident models and one arena on the lead worker (second model window and volume); rides on the enginepair pair",
    "txasync-bench": "ADR 0067 E2 bench: the [P-txasync] measurement, a 2x2000-frame inert broadcast burst on the WAN 150 s after boot",
    "gem-bna-test": "MVP plan B4 bench: holds the WAN GEM RX ring 3 s on a trigger frame and bounces NCR.RE (BNA injection)",
}

# Allow-list for the `kernel` crate: the features of the shipping set and of `prod-mc` (with what they imply), and
# `p10bt` (the documented Bluetooth sensor add-on of `prod`). Any other kernel feature is refused until it is named
# here, so a new bench feature cannot ship by being left out of FORBIDDEN.
ALLOWED_KERNEL = {
    "apmc", "apmode", "appersist", "ari", "cleanroom-drivers", "cm5", "conring", "credit-probe", "ctl-kick-fast",
    "el0stream", "emmchs", "eth1-rx-ack", "gem-async-tx", "graphsrv", "hboot", "hsh", "idle-deep", "mcserve", "mctls", "netsvc",
    "neuro", "p10bt", "p15-write", "prod", "prod-full", "prod-mc", "securechannel", "smp", "wifi-bigrx",
    "wifi-bigtx", "wifi-pmkid-fix", "wpa3",
}

# The image of a cloud machine has these instead of `cm5`. `programs` runs the website's page server, which is part of the image; installing
# programs (`apps`) stays refused. `framefree` is allowed there and nowhere else: when a new website takes over, the page server's memory comes
# back; the mmu.rs side is proven in QEMU only, an A1 run is owed.
CLOUD_KERNEL = ALLOWED_KERNEL - {"cm5"} | {"cloud", "sitepages", "visitors", "programs", "framefree"}
CLOUD_TOO = {"framefree"}

LINE = re.compile(r"^([A-Za-z0-9_\-]+) v\S+.*?\|([A-Za-z0-9_,\-]*)\|")


def shipping_features(path=None):
    path = path or os.path.join(ROOT, "tools/ci/shipping-features.txt")
    with open(path) as f:
        lines = [l for l in f if not l.lstrip().startswith("#") and l.strip()]
    # Readers (make-cm5-heqk-image.sh, build-heqk.yml) join every non-comment line: a second line glues its first
    # feature onto the last one of the line before (#1959 + #1960 produced `emmchshboot`). Exactly one line.
    if len(lines) != 1:
        raise ValueError(f"{path}: {len(lines)} feature lines, want exactly one (readers concatenate them)")
    feats = lines[0]
    feats = re.sub(r"\s+", "", feats)
    if not feats or not re.fullmatch(r"[A-Za-z0-9_\-]+(,[A-Za-z0-9_\-]+)*", feats):
        raise ValueError(f"{path}: not a comma-separated feature list: {feats!r}")
    return feats


def resolve(features):
    cmd = ["cargo", "tree", "-p", "kernel", "--features", features, "-e", "normal,build",
           "--target", "aarch64-unknown-none-softfloat", "--prefix", "none", "--format", "{p} |{f}|"]
    p = subprocess.run(cmd, cwd=os.path.join(ROOT, "os/kernel"), capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"cargo tree failed ({p.returncode}): {p.stderr.strip()[-2000:]}")
    return p.stdout


def active(tree_text):
    """The set of (crate, feature) pairs a `cargo tree --format '{p} |{f}|'` output shows as enabled."""
    out = set()
    for line in tree_text.splitlines():
        m = LINE.match(line.strip())
        if m:
            out.update((m.group(1), f) for f in m.group(2).split(",") if f)
    return out


# The build host's HNX TEST key (engine_gate::PK) and the kernel trust policy that accepts it must only exist in
# the bench/QEMU builds: every cfg in front of these items may name no feature but these.
TEST_KEY_ITEMS = ("mod engine_gate", "struct KernelModelTrust", "impl neuro_hnx::Platform for KernelModelTrust")
# `apmodel` (bench, 2026-12-08): the access point image that loads a bench model. It is in FORBIDDEN, so no shipping
# feature set can hold it; `test_key_gating` checks that for every feature named here beyond the two gate builds.
TEST_KEY_FEATURES = {"smpboot", "smpengine", "apmodel"}
TEST_KEY_GATE_BUILDS = {"smpboot", "smpengine"}


def test_key_gating(main_rs):
    """Every test-key item in kernel/src/main.rs sits behind a cfg naming only bench features (design note,
    architect condition: a shipping build can never verify a model under the test key)."""
    import re
    src = open(main_rs).read()
    bad = [f"{f}: may hold the test key but is not a forbidden shipping feature" for f in sorted(TEST_KEY_FEATURES - TEST_KEY_GATE_BUILDS) if f not in FORBIDDEN]
    for item in TEST_KEY_ITEMS:
        hits = [m.start() for m in re.finditer(re.escape(item), src)]
        if not hits:
            bad.append(f"{item}: not found (the guard must be updated with the code)")
        for at in hits:
            line_start = src.rfind("\n", 0, at) + 1
            prev = src[:line_start].rstrip("\n").rsplit("\n", 1)[-1].strip()
            feats = set(re.findall(r'feature = "([^"]+)"', prev))
            if not prev.startswith("#[cfg(") or not feats or not feats <= TEST_KEY_FEATURES or "not(" in prev:
                bad.append(f"{item}: gated by {prev!r}, which is not only {sorted(TEST_KEY_FEATURES)}")
    return bad


def violations(pairs, cloud=False):
    allowed, too = (CLOUD_KERNEL, CLOUD_TOO) if cloud else (ALLOWED_KERNEL, set())
    return sorted((c, f) for c, f in pairs if f in FORBIDDEN and f not in too or (c == "kernel" and f not in allowed))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tree", help="a saved `cargo tree -e features` output instead of running cargo")
    ap.add_argument("--features", help="check this comma-separated set instead of shipping-features.txt")
    ap.add_argument("--cloud", metavar="FEATURES", help="check this set as the image of a cloud machine")
    a = ap.parse_args(argv)
    try:
        feats = a.cloud or a.features or shipping_features()
        text = open(a.tree).read() if a.tree else resolve(feats)
    except (OSError, ValueError, RuntimeError) as e:
        print(f"shipping-guard: ERROR {e}")
        return 2
    pairs = active(text)
    if not any(c == "kernel" for c, _ in pairs):
        print("shipping-guard: ERROR the resolved graph shows no kernel features — refusing to call it clean")
        return 2
    bad = violations(pairs, cloud=bool(a.cloud))
    for c, f in bad:
        print(f"shipping-guard: FAIL {c} feature \"{f}\" is active in the shipping flavour — {FORBIDDEN.get(f, 'not on the release allow-list')}")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    key_bad = test_key_gating(os.path.join(root, "os/kernel/kernel/src/main.rs"))
    for b in key_bad:
        print(f"shipping-guard: FAIL model test key reachable outside the bench builds: {b}")
    if bad or key_bad:
        return 1
    kern = sorted(f for c, f in pairs if c == "kernel")
    print(f"shipping-guard: OK {feats} — {len(pairs)} active crate features, none development-only "
          f"(kernel: {', '.join(kern)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
