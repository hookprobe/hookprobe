#!/usr/bin/env bash
# =============================================================================
# tools/ci/gates.sh — THE single entrypoint of the HookProbe gate spine (ADR 0063).
#
# CI workflows call this script verbatim and a developer runs the identical
# command locally, so "green on my box" and "green in CI" can never diverge
# (same DRY rule as build-heqk.yml → validate.sh). Gates are deterministic and
# fail-closed; AI never decides a gate (C9: AI proposes, gates enforce).
#
#   tools/ci/gates.sh g0 g1          run specific gates
#   tools/ci/gates.sh pr             g0 g1 g4        (fast PR set)
#   tools/ci/gates.sh full           g0 g1 g2 g3 g4  (everything QEMU can prove)
#   tools/ci/gates.sh nightly        full + g4r      (+ reproducibility)
#   tools/ci/gates.sh --changed g0 g1   only the steps your commits can affect, as a pull request does (much faster)
#   tools/ci/gates.sh --list         describe gates
#
# Gate ladder:
#   g0  hygiene + CI wiring meta-gate + CI-tooling self-tests
#   g1  static + unit: clippy ratchet, host unit tests, validate.sh phase ratchet
#   g2  QEMU boot gate (os/kernel/validate.sh, all implemented phases)
#   g3  Mission Control: UI typecheck + UI behaviour suite (os/mission-control/tests/ui) +
#       end-to-end in QEMU (os/kernel/tools/mc-e2e.sh)
#   g4  supply chain: cargo-deny (RustSec) on every lockfile, npm audit, SBOM
#   g4r reproducibility: build the SHIPPING flavour (tools/ci/shipping-features.txt) twice, hashes must match
#   g6  metal (self-hosted CM5 runner only): mc-e2e-metal.sh
#
# Output: $CI_OUT (default out/ci)/gate-results.json + logs/<gate>.log — the
# input of the heal loop (tools/ci/heal/) and the envelope traces (tools/factory/trace.py ci-emit).
# Env:   CI_SCOPE_BASE=<commit> (pull requests only) skips the steps the change cannot affect (tools/ci/pr_scope.py).
#        CI_STRICT=1 (default under CI) turns "tool missing" into FAIL, not SKIP.
# =============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
[ -d "$HOME/.local/node/bin" ] && export PATH="$HOME/.local/node/bin:$PATH"

CI_OUT="${CI_OUT:-$ROOT/out/ci}"
LOGS="$CI_OUT/logs"
mkdir -p "$LOGS"
RESULTS="$CI_OUT/gate-results.jsonl"
STRICT="${CI_STRICT:-${CI:-0}}"
[ "$STRICT" = "true" ] && STRICT=1

ALL_GATES="g0 g1 g2 g3 g4 g4r g6"
declare -A DESC=(
  [g0]="hygiene + CI wiring meta-gate + CI-tooling self-tests"
  [g1]="static + unit (clippy ratchet, host unit tests, phase ratchet)"
  [g2]="QEMU boot gate (validate.sh)"
  [g3]="Mission Control: typecheck + UI suite + end-to-end in QEMU (mc-e2e.sh)"
  [g4]="supply chain (cargo-deny/RustSec, npm audit, SBOM)"
  [g4r]="reproducible build of the shipping flavour kernel"
  [g6]="metal gate on the self-hosted CM5 bench"
)

# ---------------------------------------------------------------- helpers
FAILFILE="$CI_OUT/.step-fails"
fail_inc() { echo x >> "$FAILFILE"; }   # survives the `| tee` subshell the gate runs in
step() {            # step <label> <cmd...>  — run one sub-check, never abort the gate early
  local label="$1"; shift
  echo "::group::$label"
  echo "+ $*"
  # stdin from /dev/null: a sub-check that reads stdin (e.g. `podman run -i`) must never swallow
  # the `while read` loop feeding it — that once silently cut the SBOM loop to 1 of 9 lockfiles.
  if "$@" </dev/null; then echo "  [ok]   $label"; else echo "  [FAIL] $label"; fail_inc; fi
  echo "::endgroup::"
}
# CI_SCOPE_BASE (ci.yml sets it on a pull request, never on main): the steps of an area the change cannot affect are
# skipped (tools/ci/pr_scope.py says which; an answer it cannot work out is "all"). Unset = everything runs.
SCOPE=""
in_scope() {        # in_scope <area> <label> — false = this step is not needed for this pull request
  [ -n "${CI_SCOPE_BASE:-}" ] || return 0
  [ -n "$SCOPE" ] || SCOPE="$(python3 -I tools/ci/pr_scope.py --root "$ROOT" --base "$CI_SCOPE_BASE")"
  case " ${SCOPE:-$1} " in *" $1 "*) return 0 ;; esac
  echo "  [ok]   not needed: $2 (this pull request changes nothing in '$1'; main runs it)"
  return 1
}
need() {            # need <tool> — missing tool = SKIP locally, FAIL under CI_STRICT
  command -v "$1" >/dev/null 2>&1 && return 0
  if [ "$STRICT" = 1 ]; then echo "  [FAIL] required tool '$1' not installed (CI_STRICT)"; fail_inc;
  else echo "  [skip] '$1' not installed — install it to run this check locally"; fi
  return 1
}
steps_together() {  # steps_together <label> <command line> [...] — independent steps at the same time in CI, in turn elsewhere
  local d pids=() i=0 args=("$@")
  if [ -z "${CI:-}" ]; then
    while [ $# -gt 0 ]; do step "$1" bash -c "$2"; shift 2; done
    return
  fi
  d="$(mktemp -d)"
  while [ $# -gt 0 ]; do
    ( bash -c "$2" </dev/null >"$d/$i" 2>&1; echo $? >"$d/$i.rc" ) & pids+=($!)
    i=$((i + 1)); shift 2
  done
  wait "${pids[@]}"
  # A command that left no result fails: `exit ""` is an error.
  for ((i = 0; i < ${#pids[@]}; i++)); do
    step "${args[i * 2]}" bash -c 'cat "$1"; exit "$(cat "$1.rc")"' _ "$d/$i"
  done
  rm -rf "$d"
}
lockdirs() { grep -vE '^\s*(#|$)' tools/ci/lockfiles.txt | awk -v e="$1" '$1==e{print $2}'; }

# ---------------------------------------------------------------- gates
gate_g0() {
  step "CI wiring meta-gate"            python3 -I tools/ci/g0_wiring.py --root "$ROOT"
  step "release identity (versions)"    python3 -I tools/ci/release_check.py --root "$ROOT"
  step "SPDX headers (heqk sources + repo-wide: HookProbe licence only)" python3 -I tools/ci/spdx_check.py --root "$ROOT"
  step "driver provenance register"     python3 -I tools/ci/provenance_check.py --root "$ROOT"
  step "every component is watched (ADR 0092)" python3 -I tools/ci/component_watch.py --root "$ROOT"
  step "the evidence graph only observes (ADR 0089 D2)" python3 -I tools/ci/graph_observe_check.py --root "$ROOT"
  step "factory lessons (ADR 0084)"     python3 -I tools/factory/lessons.py check
  step "factory task types (ADR 0084)"  python3 -I tools/factory/run.py types check
  step "factory feature backlog (ADR 0084 A4)" python3 -I tools/factory/plan.py check
  step "what a machine says about itself (ADR 0100)" python3 -I tools/factory/figures.py check
  step "brand (tokens, contrast, names, logo)" python3 -I tools/brand/lint.py --root "$ROOT"
  # ADR 0084 A7: what we say names the code that makes it true. On a pull request also: which claims and films it touches.
  step "connections (code, claims, films)" python3 -I tools/factory/links.py check --root "$ROOT" --base "${CI_SCOPE_BASE:-}"
  if need shellcheck; then
    step "shellcheck tools/ci"          shellcheck -S warning tools/ci/*.sh tools/ci/heal/*.sh
  fi
  # The tooling's own tests take four minutes, the checks above half a minute: a pull request runs them when it can
  # change what they test.
  local tests=()
  in_scope tools "CI and factory tooling self-tests" && tests+=(
    "CI tooling self-tests" "python3 -I -m unittest discover -s tools/ci/tests -t tools/ci -q"
    "factory tooling self-tests" "python3 -I -m unittest discover -s tools/factory/tests -t tools/factory -q")
  in_scope brand "brand tooling self-tests" && tests+=(
    "brand tooling self-tests" "python3 -I -m unittest discover -s tools/brand/tests -t tools/brand -q")
  if [ ${#tests[@]} -gt 0 ]; then steps_together "${tests[@]}"; fi
}

gate_g1() {
  # CI_TARGET_ROOT (optional): one shared build dir for drills / heal re-runs in fresh worktrees.
  local T="${CI_TARGET_ROOT:-}"
  tdir() { if [ -n "$T" ]; then echo "$T/$1"; else echo target/ci; fi; }
  step "PR scope: ${CI_SCOPE_BASE:-everything}" python3 -I tools/ci/pr_scope.py --root "$ROOT" --base "${CI_SCOPE_BASE:-HEAD}"
  local K=0
  in_scope kernel "clippy ratchet and the host tests of the kernel, onboarding and os/build" && K=1
  if [ $K = 1 ]; then
  step "clippy ratchet (heqk kernel workspace)" python3 -I tools/ci/clippy_ratchet.py --root "$ROOT"
  step "validate.sh phase ratchet"     python3 -I tools/ci/phase_ratchet.py --root "$ROOT"
  # W4: the resolved feature graph of the SHIPPING flavour carries no development-only feature (any crate)
  if need cargo; then
    step "shipping-flavour guard (no dev/bench features)" python3 -I tools/ci/shipping_guard.py
    step "overflow checks: every crate of ours in the kernel" python3 -I tools/ci/overflow_checks.py
  fi
  fi
  # Host unit tests on STABLE: nightly build-std of std for the host broke on a newer nightly in CI
  # (E0152 duplicate lang item `sized`, 2026-11-08) and host tests need no build-std at all.
  # --target overrides os/kernel's bare-metal default target; use the HOST triple so the same gate runs on
  # x86_64 (GitHub-hosted, unchanged: resolves to x86_64-unknown-linux-gnu) and aarch64 (arm-gates.yml) hosts.
  local HOST_TRIPLE
  HOST_TRIPLE="$(rustc +stable -vV 2>/dev/null | sed -n 's/^host: //p')"
  HOST_TRIPLE="${HOST_TRIPLE:-x86_64-unknown-linux-gnu}"
  if [ $K = 1 ]; then
  step "host tests: heqk hal (policy / ACS / routing units)" bash -c "cd os/kernel/hal && CARGO_TARGET_DIR=$(tdir hal) cargo +stable test --release --target $HOST_TRIPLE"
  # Neuro doc 97: the bench HTTP lens must equal http_rules_v5.py. Per request on 20,000 generated payloads and per
  # file on a synthetic pcap corpus (both sides' JSON compared as objects); Neuro runs the same tool on its dev data.
  step "HTTP lens v5 parity (hal::httplens vs http_rules_v5.py, synthetic)" bash -c "cd tools/build/httplens-parity && CARGO_TARGET_DIR=$(tdir httplens-parity) cargo +stable build --release -q && python3 -I check/req_fuzz.py $(tdir httplens-parity)/release/httplens-parity 20000 97 && python3 -I check/pcap_corpus.py $(tdir httplens-parity)/release/httplens-parity 64"
  step "HBoot byte-identity (OTA prefix pin, tools/ci/hboot_pin.txt)" python3 -I tools/ci/hboot_identity.py --root "$ROOT" --target-dir "$(tdir hboot-pin)"
  step "host tests: heqk boot-abi (fdt, SMP CPU_ON validation)" bash -c "cd os/kernel/boot-abi && CARGO_TARGET_DIR=$(tdir boot-abi) cargo +stable test --release --target $HOST_TRIPLE"
  step "host tests: htp-noise (the HTP v2 handshake, records, framing)" bash -c "cd os/kernel/htp-noise && CARGO_TARGET_DIR=$(tdir htp-noise) cargo +stable test --release --features test-seeds --target $HOST_TRIPLE"
  step "host tests: htp-noise suite 2 (msg1 with device signature suites, P-256)" bash -c "cd os/kernel/htp-noise && CARGO_TARGET_DIR=$(tdir htp-noise) cargo +stable test --release --features test-seeds,suite2 --target $HOST_TRIPLE suites"
  step "host tests: heqk-worker (SMP worker rings + jobs)" bash -c "cd os/kernel/worker && CARGO_TARGET_DIR=$(tdir worker) cargo +stable test --release --target $HOST_TRIPLE"
  step "host tests: the record of acts on a device (ADR 0092 D8)" bash -c "cd os/kernel/actlog && CARGO_TARGET_DIR=$(tdir actlog) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir actlog) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: page server for a public website, and its package" bash -c "(cd os/kernel/site && CARGO_TARGET_DIR=$(tdir site) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir site) cargo +stable test --release --locked --target $HOST_TRIPLE) && cd tools/build/sitepack && CARGO_TARGET_DIR=$(tdir site) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir site) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: certificate request, the same bytes as OpenSSL" bash -c "cd os/kernel/certreq && CARGO_TARGET_DIR=$(tdir certreq) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir certreq) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: root secret of a cloud machine, a power cut at every step" bash -c "cd os/kernel/rootsecret && CARGO_TARGET_DIR=$(tdir rootsecret) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir rootsecret) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: messages from a form on a website, a power cut at every step" bash -c "cd os/kernel/inbox && CARGO_TARGET_DIR=$(tdir inbox) cargo +stable clippy --release --locked --all-targets --features keys --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir inbox) cargo +stable test --release --locked --features keys --target $HOST_TRIPLE"
  step "host tests: heqk-tlsprov"      bash -c "cd os/kernel/tlsprov && CARGO_TARGET_DIR=$(tdir tlsprov) cargo +stable test --release --target $HOST_TRIPLE"
  # ADR 0092 step 3: the passkey check; its lints (no indexing, no unwrap, no unchecked arithmetic) are in the crate.
  step "host tests: passkey check (W3C examples + attacks)" bash -c "cd os/kernel/passkey && CARGO_TARGET_DIR=$(tdir passkey) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir passkey) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: signed identity changes (ADR 0092 D9)" bash -c "cd os/kernel/idlog && CARGO_TARGET_DIR=$(tdir idlog) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir idlog) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: signing in, sessions, approvals (ADR 0092 D1, D5, D6)" bash -c "cd os/kernel/iam && CARGO_TARGET_DIR=$(tdir iam) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir iam) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: one customer's sign-in as a whole, power cut at every step" bash -c "cd os/kernel/idhost && CARGO_TARGET_DIR=$(tdir idhost) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir idhost) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: the isolated sign-in server's commands (ADR 0092 D1)" bash -c "cd os/kernel/idsrv && CARGO_TARGET_DIR=$(tdir idsrv) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir idsrv) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: what the sign-in page asks for, with the real sign-in server behind it (ADR 0092)" bash -c "cd os/kernel/idweb && CARGO_TARGET_DIR=$(tdir idweb) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir idweb) cargo +stable test --release --locked --target $HOST_TRIPLE"
  # Neuro and the evidence graph's tables are linked into the shipping image (ADR 0089 A6.3c); a few seconds each.
  step "host tests: the evidence graph's tables and server, and Neuro's memory (ADR 0089)" bash -c "cd os/neuro/neuro-core && CARGO_TARGET_DIR=$(tdir neuro-core) cargo +stable clippy --release --locked --all-targets --features graphtab --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir neuro-core) cargo +stable test --release --locked --features graphtab --target $HOST_TRIPLE"
  step "host tests: Neuro's reading of frames" bash -c "cd os/neuro/neuro-dp && CARGO_TARGET_DIR=$(tdir neuro-dp) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir neuro-dp) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: Neuro's hourly model (not in an image)" bash -c "cd os/neuro/neuro-l1 && CARGO_TARGET_DIR=$(tdir neuro-l1) cargo +stable clippy --release --locked --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir neuro-l1) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: responder-sim"     bash -c "cd onboarding/enrollment/responder-sim && CARGO_TARGET_DIR=$(tdir responder-sim) cargo +stable test --release"
  step "host tests: evidence-export"   bash -c "cd onboarding/enrollment/evidence-export && CARGO_TARGET_DIR=$(tdir evidence-export) cargo +stable test --release"
  step "host tests: identity store protocol (ADR 0092 D9)" bash -c "cd os/kernel/idstore && CARGO_TARGET_DIR=$(tdir idstore) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir idstore) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "host tests: the owner's tool for identity changes (ADR 0092 D9)" python3 -I tools/owner-sign/test_identity_sign.py
  step "host tests: heqk-sign"         bash -c "cd os/build/heqk-sign && CARGO_TARGET_DIR=$(tdir heqk-sign) cargo +stable test --release"
  fi
  # ADR 0085 A1.2: tools/factory/checkpoint.py against the real signer (throwaway keys in a temp dir). g0 never builds
  # Rust, so these tests are opt-in by HEQK_SIGN and run here.
  if [ $K = 1 ] || in_scope factory "factory checkpoints against a real heqk-sign"; then
  step "factory checkpoints against a real heqk-sign" bash -c "cd os/build/heqk-sign && CARGO_TARGET_DIR=$(tdir heqk-sign) cargo +stable build --release --locked -q && B=\$(cd $(tdir heqk-sign) && pwd)/release/heqk-sign && cd \"$ROOT\" && HEQK_SIGN=\$B python3 -I -m unittest discover -s tools/factory/tests -t tools/factory -p test_checkpoint.py"
  fi
  if [ $K = 1 ]; then
  # ADR 0070: the heqk flash stub — DWC2 device driver against a register-level model, HQFL server with the real
  # boot verifier (mirrors tools/flash/web/test/stub.test.mjs), full exchange over the mock USB core.
  step "host tests: heqk flash stub (DWC2 + HQFL)" bash -c "cd os/kernel/flashstub && CARGO_TARGET_DIR=$(tdir flashstub) cargo +stable test --release --target $HOST_TRIPLE"
  fi
  # The Conductor workspace (ADR 0071): its own pinned toolchain (os/conductor/rust-toolchain.toml), host target. Its drift
  # gates read Neuro's Python sources in tools/neuro-research, so a Neuro change the mirror has not followed fails here.
  # Its test programs run side by side: one after another they took 11 minutes.
  if in_scope conductor "host tests: heqk Conductor (os/conductor)"; then
  step "host tests: heqk Conductor (os/conductor)" bash -c "cd os/conductor && CARGO_TARGET_DIR=$(tdir conductor) python3 -I '$ROOT/tools/ci/cargo_test_parallel.py' -- --workspace --release --locked --target $HOST_TRIPLE"
  step "host tests: the evidence graph filled from the event store (ADR 0089 A6)" bash -c "cd os/neuro/graph-refill-check && CARGO_TARGET_DIR=$(tdir graph-refill) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir graph-refill) cargo +stable test --release --locked --target $HOST_TRIPLE"
  step "the Conductor's libraries build for heqk's processor" bash -c "CARGO_TARGET_DIR=$(tdir conductor) python3 -I '$ROOT/tools/ci/heqk_target.py' os/conductor"
  fi
  # Receive-only RF sensing decision cores (os/rf): Remote ID and DJI DroneID parsers, the ExpressLRS burst-list
  # detector, and the evidence hand-off type. no_std, no dependencies, not wired into the kernel; host tests, and a build check for heqk's processor.
  if in_scope rf "host tests: RF sensing decision cores (os/rf)"; then
  step "host tests: RF sensing decision cores (os/rf)" bash -c "cd os/rf && CARGO_TARGET_DIR=$(tdir rf) RUSTUP_TOOLCHAIN=stable python3 -I '$ROOT/tools/ci/cargo_test_parallel.py' -- --workspace --release --locked --target $HOST_TRIPLE"
  step "the RF libraries build for heqk's processor" bash -c "CARGO_TARGET_DIR=$(tdir rf) python3 -I '$ROOT/tools/ci/heqk_target.py' os/rf"
  step "host tests: a copied Wi-Fi network, over the band plan (not in an image)" bash -c "cd os/neuro/neuro-ownnet && CARGO_TARGET_DIR=$(tdir neuro-ownnet) cargo +stable clippy --release --locked --all-targets --target $HOST_TRIPLE -- -D warnings && CARGO_TARGET_DIR=$(tdir neuro-ownnet) cargo +stable test --release --locked --target $HOST_TRIPLE"
  fi
  # ADR 0070: the browser flasher's rpiboot + HQFL host code against mock devices (no dependencies, no npm).
  if need node; then
    step "host tests: browser flasher (WebUSB rpiboot, node --test)" bash -c "node --test tools/flash/web/test/*.test.mjs"
  fi
}

gate_g2() {
  need qemu-system-aarch64 || return 0
  # The P15 OTA / A-B phases build a real FAT32 disk; without these tools validate.sh SKIPS them and
  # then reports them as "missing marker" — a phantom kernel regression (CI, 2026-11-08). Under
  # CI_STRICT a missing tool fails here, by name.
  local t; for t in mkfs.vfat mcopy sfdisk; do need "$t" || return 0; done
  # The QEMU log is kept for the performance ratchet (ADR 0067 D1/D2): the [PERF] work counters the
  # boot self-tests print are compared with tools/ci/baselines/perf.json.
  local qlog="$LOGS/validate-qemu.log"
  : > "$qlog"
  step "heqk validate.sh (QEMU)"       bash -c "cd os/kernel && VALIDATE_KEEP_LOG='$qlog' ./validate.sh"
  step "performance ratchet (work counters)" python3 -I tools/ci/perf_ratchet.py --log "$qlog" --out "$CI_OUT/perf.json"
}

ensure_ui() {
  [ -f os/mission-control/dist/index.html ] && return 0
  need npm || return 1
  (cd os/mission-control && npm ci --no-audit --no-fund && PUBLIC_API_BASE='' npm run build)
}

ui_typecheck() {
  need npm || return 0
  (cd os/mission-control && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npx astro check)
}

run_mce2e() {
  local rc
  (cd os/kernel && ./tools/mc-e2e.sh) > "$CI_OUT/mc-e2e.out" 2>&1; rc=$?
  cat "$CI_OUT/mc-e2e.out"
  return $rc
}

ensure_browser() {   # the real-browser leg (HTTP + HTTPS pinned to the device key + PQ hybrid KEX)
  [ -d os/kernel/tools/mc-e2e/node_modules/playwright ] && return 0
  need npm || return 1
  (cd os/kernel/tools/mc-e2e && npm ci --no-audit --no-fund && npx playwright install chromium)
}

gate_g3() {
  local UI=0 DEVICE=0
  in_scope ui "Mission Control typecheck, unit tests and UI suite" && UI=1
  in_scope device "Mission Control on the device (QEMU, browser)" && DEVICE=1
  [ $((UI + DEVICE)) -gt 0 ] || return 0
  need qemu-system-aarch64 || return 0
  need mcopy || return 0
  step "build Mission Control UI"      ensure_ui
  ensure_browser || echo "  [skip] Playwright Chromium unavailable — browser/HTTPS leg will be skipped"
  if [ $UI = 1 ]; then
  # The UI's own proofs, before the device e2e: types, then behaviour in preview mode (shell,
  # capability gating, drawers, PlanDiff states, filters, exports, phone layouts).
  step "Mission Control typecheck (astro check)" ui_typecheck
  # Store logic under Node's own test runner (tests/unit): explain, proposal, Wi-Fi region/calibration, key backup.
  # They existed but no gate ran them until the key-backup flake (#2007).
  step "Mission Control unit tests (node --test)" bash -c "cd os/mission-control && npm run -s test:unit"
  if [ -d os/kernel/tools/mc-e2e/node_modules/playwright ]; then
    # In CI three specs at a time: one after another they took 7 minutes, most of it waiting for pages.
    step "Mission Control UI suite (preview, Playwright)" env UI_JOBS="${UI_JOBS:-${CI:+3}}" os/mission-control/tests/ui/run.sh
    step "Mission Control pictures, before and after (a record, never fails)" os/mission-control/tests/ui/pictures.sh
  elif [ "$STRICT" = 1 ]; then
    echo "  [FAIL] Mission Control UI suite: Playwright unavailable (CI_STRICT)"; fail_inc
  else
    echo "  [skip] Mission Control UI suite: Playwright unavailable"
  fi
  fi
  [ $DEVICE = 1 ] || return 0
  step "mc-e2e (heqk serves Mission Control, QEMU)" run_mce2e
  # A skipped browser leg must never pass as green in CI: it is the only proof of the device TLS
  # stack (ECDSA P-256 cert key + X25519MLKEM768) against a real browser.
  if [ "$STRICT" = 1 ] && grep -q "SKIP  browser leg" "$CI_OUT/mc-e2e.out" 2>/dev/null; then
    echo "  [FAIL] browser leg skipped under CI_STRICT"; fail_inc
  fi
}

gate_g4() {
  # A pull request that changes no manifest or lock file adds no dependency; a new advisory is found on main and nightly.
  in_scope deps "advisories, licences and SBOM of every lock file" || return 0
  if need cargo-deny; then
    local d
    while read -r d; do
      step "cargo-deny $d" bash -c "cd '$d' && cargo deny --log-level error --config '$ROOT/tools/ci/deny.toml' check"
    done < <(lockdirs cargo)
  fi
  if need npm; then
    while read -r d; do
      # high+ fails unless a reviewed, unexpired, still-unpatched exception covers it (tools/ci/npm-audit-exceptions.txt)
      step "npm audit (prod deps, high+) $d" python3 "$ROOT/tools/ci/npm_audit_gate.py" "$d"
    done < <(lockdirs npm)
  fi
  if need syft; then
    rm -rf "$CI_OUT/sbom"; mkdir -p "$CI_OUT/sbom"
    while read -r d; do
      step "SBOM $d" syft scan "dir:$d" -q -o "cyclonedx-json=$CI_OUT/sbom/$(echo "$d" | tr / _).cdx.json"
    done < <(lockdirs cargo; lockdirs npm)
    # Completeness self-check: one SBOM per registered lockfile, or the gate did less than it claims.
    local want got
    want=$( (lockdirs cargo; lockdirs npm) | wc -l)
    got=$(find "$CI_OUT/sbom" -name '*.cdx.json' -size +0 | wc -l)
    step "SBOM completeness ($got/$want lockfiles)" test "$got" -eq "$want"
  fi
}

gate_g4r() {
  need sha256sum || return 0
  # the shipping flavour (apmc) embeds the Mission Control UI: build it once, both builds read the same dist
  step "build Mission Control UI"      ensure_ui
  step "reproducible shipping kernel (2 clean builds, identical hash)" tools/ci/repro.sh
}

gate_g6() {
  if [ -z "${HEQK_METAL:-}" ]; then
    echo "  [skip] g6 needs the self-hosted CM5 bench (HEQK_METAL=1 + serial/usbboot wired)"
    if [ "$STRICT" = 1 ] && [ "${GITHUB_WORKFLOW:-}" = "metal" ]; then fail_inc; fi
    return 0
  fi
  step "mc-e2e on CM5 metal"           bash -c 'cd os/kernel && ./tools/mc-e2e-metal.sh'
}

# ---------------------------------------------------------------- driver
run_gate() {
  local g="$1" t0 t1 status
  echo "================ $g — ${DESC[$g]}"
  : > "$FAILFILE"
  t0=$(date +%s)
  "gate_$g" 2>&1 | tee "$LOGS/$g.log"
  t1=$(date +%s)
  STEP_FAILS=$(wc -l < "$FAILFILE")
  if [ "$STEP_FAILS" -eq 0 ]; then status=pass; else status=fail; fi
  if grep -q '\[skip\]' "$LOGS/$g.log" && ! grep -q '\[ok\]' "$LOGS/$g.log" && [ "$status" = pass ]; then status=skip; fi
  printf '{"gate":"%s","desc":"%s","status":"%s","seconds":%d,"failed_steps":%d,"log":"%s"}\n' \
    "$g" "${DESC[$g]}" "$status" "$((t1-t0))" "$STEP_FAILS" "$LOGS/$g.log" >> "$RESULTS"
  echo "================ $g: ${status^^} ($((t1-t0))s)"
  [ "$status" != fail ]
}

expand() {
  for a in "$@"; do
    case "$a" in
      pr)      echo g0 g1 g4 ;;
      full)    echo g0 g1 g2 g3 g4 ;;
      nightly) echo g0 g1 g2 g3 g4 g4r ;;
      all)     echo "$ALL_GATES" ;;
      *)       echo "$a" ;;
    esac
  done
}

# --changed: what a pull request with the commits of this branch would run. Changes that are not committed would not
# count, so with any of those it stops instead of passing over them.
if [ "${1:-}" = "--changed" ]; then
  shift
  dirty="$(git status --porcelain)" || exit 2
  [ -z "$dirty" ] || { echo "--changed looks at commits only. Not committed yet:"; echo "$dirty"; exit 2; }
  CI_SCOPE_BASE="$(git merge-base origin/main HEAD)" || { echo "--changed: no common commit with origin/main"; exit 2; }
  export CI_SCOPE_BASE
fi

if [ "${1:-}" = "--list" ] || [ $# -eq 0 ]; then
  for g in $ALL_GATES; do printf '  %-4s %s\n' "$g" "${DESC[$g]}"; done
  echo "  aliases: pr | full | nightly | all"
  [ $# -eq 0 ] && exit 2 || exit 0
fi

: > "$RESULTS"
FAILED=()
for g in $(expand "$@"); do
  [ -n "${DESC[$g]:-}" ] || { echo "unknown gate: $g (try --list)"; exit 2; }
  run_gate "$g" || FAILED+=("$g")
done
python3 -I tools/ci/results.py --in "$RESULTS" --out "$CI_OUT/gate-results.json" || true
if [ ${#FAILED[@]} -gt 0 ]; then
  echo "GATES FAILED: ${FAILED[*]}   (logs: $LOGS) — classify: python3 tools/ci/heal/classify.py $CI_OUT/gate-results.json"
  exit 1
fi
echo "ALL GATES PASSED: $(expand "$@" | tr '\n' ' ')"
