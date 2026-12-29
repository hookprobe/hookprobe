"""Self-tests for the L2 heal loop: classifier, autofix guard, GitHub triage mapping (ADR 0063)."""
import json
import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path[:0] = [CI, os.path.join(CI, "heal")]
import autofix_guard  # noqa: E402
import classify  # noqa: E402
import triage_run  # noqa: E402

# Realistic log excerpts (trimmed from real runs on this repo).
LOGS = {
    "secret_leak": "::error::SECRET TRIPWIRE [PEM private key] matched:\n./x.pem:1:-----BEGIN",
    "vulnerable_dependency": (
        "error[vulnerability]: Multiple timing variability issues in operations intended to be constant-time\n"
        "   ├ ID: RUSTSEC-2026-0387\n   ├ Solution: Upgrade to >=0.7.6\n"),
    "supply_chain_policy": "error[rejected]: failed to satisfy license requirements\n license = \"GPL-3.0\"",
    "ci_wiring": "  FAIL: W1 nested os/kernel/.github/ is never read by GitHub\nG0 wiring: 5 workflows",
    "shell_lint": "In tools/x.sh line 3:\ncd \"$R\"\n^--^ SC2164 (warning): Use 'cd ... || exit'",
    "phase_downgrade": "  RATCHET VIOLATION: phase P8sep was downgraded impl -> plan",
    "clippy_regression": "clippy findings: 232 (baseline 231)\n  RATCHET VIOLATION: kernel: clippy::op_ref 9 -> 10 (+1)",
    "toolchain_env": "error: 'cargo-clippy' is not installed for the toolchain 'nightly-x86_64-unknown-linux-gnu'.",
    "toolchain_env#skip": "[P15-otafat] FAT32 locate ... skip (no mkfs.vfat/mcopy/dd, or no p15-write kernel)\n VERDICT: REGRESSION — heal required",
    "infra_transient": "error: failed to download from `https://static.crates.io/x`\nCaused by: Could not resolve host: static.crates.io",
    "qemu_budget": "TIMEOUT after 150s (load: 7.9) — missing markers below may be phantom",
    "build_error": "error[E0599]: no method named `to_encoded_point` found\nerror: could not compile `heqk-tlsprov`",
    "test_failure": "thread 'tests::small_order_peer_key_refused' panicked at src/lib.rs:456:38:\ntest result: FAILED. 2 passed; 2 failed",
    "qemu_phase_regression": " built phases failing : 1\n VERDICT: REGRESSION — heal required (diagnostics above).",
    "e2e_failure": "  PASS  address obtained by DHCP\n  FAIL  API reachable without a session\nMC-E2E: FAIL (1)",
}


# Real lines from GitHub Actions logs (2026-11-08) that the classifier got wrong.
DTOLNAY_STEP = "2026-11-08T05:34:12.6Z ##[start-action display=Work around spurious network errors in curl 8.0;id=x]"
REAL = {
    "clippy_regression": DTOLNAY_STEP + "\n  RATCHET VIOLATION: kernel@mcserve: clippy::needless_range_loop 12 -> 18 (+6)",
    "clippy_regression#base": DTOLNAY_STEP + "\n  RATCHET VIOLATION (new vs base): hal@netsvc: clippy::needless_range_loop 1 -> 2 (+1)",
    "unknown": DTOLNAY_STEP + "\nsomething nobody has seen before\nexit 1",
    "infra_transient": "warning: spurious network error (2 tries remaining): [6] Could not resolve host: x",
    "infra_transient#gitleaks": DTOLNAY_STEP + "\ncurl: (22) The requested URL returned error: 504",
    "infra_transient#syft": "[error] received HTTP status=504 for url='https://github.com/anchore/syft/releases/x'",
    # #1240 (2026-11-16): a partial apt index on the runner was triaged `unknown` with only post-job git noise
    # #1486 (2026-11-22): the QEMU gate's embedded UI build hit an npm peer conflict and was triaged `unknown`
    "build_error#npm": "heqk QEMU gate\tRun\t2026-11-22T18:30:01.0Z npm error code ERESOLVE\n"
                       "heqk QEMU gate\tRun\t2026-11-22T18:30:01.1Z npm error ERESOLVE could not resolve\n"
                       "heqk QEMU gate\tRun\t2026-11-22T18:30:01.2Z npm error While resolving: @astrojs/solid-js@7.1.6\n"
                       "heqk QEMU gate\tRun\t2026-11-22T18:30:01.3Z npm error Could not resolve dependency:",
    # #1495 (2026-11-22): g0's driver provenance check, triaged `unknown` (shipping-guard self-test lines share the log)
    "driver_provenance": "g0\tRun\t2026-11-22T20:39:01.0Z provenance: FAIL driver files with no row in docs/security/driver-provenance.md:\n"
                         "g0\tRun\t2026-11-22T20:39:01.1Z   arch-aarch64/src/fwcfg.rs\n"
                         "g0\tRun\t2026-11-22T20:39:01.2Z shipping-guard: FAIL kernel feature \"crashtest\" is active in the shipping flavour",
    "toolchain_env#apt": "heqk QEMU gate\tInstall qemu-system-aarch64\t2026-11-16T18:44:54.0Z Package mtools is not available, but is referred to by another package.\n"
                         "heqk QEMU gate\tInstall qemu-system-aarch64\t2026-11-16T18:44:54.1Z E: Unable to locate package qemu-system-arm\n"
                         "heqk QEMU gate\tInstall qemu-system-aarch64\t2026-11-16T18:44:54.2Z E: Package 'mtools' has no installation candidate",
    # the 2026-12-18 runner network outage: #2643 (triaged unknown) and #2651 (gate_step on cargo-deny's [FAIL] line)
    "infra_transient#git-connect": "Waiting 13 seconds before trying again\n"
                                   "##[error]fatal: unable to access 'https://github.com/o/r/': Failed to connect to github.com "
                                   "port 443 after 6 ms: Couldn't connect to server\n"
                                   "##[error]The process '/usr/bin/git' failed with exit code 128",
    "infra_transient#advisory-db": "+ bash -c cd 'os/kernel/efiboot' && cargo deny --log-level error check\n"
                                   "[ERROR] failed to fetch advisory database https://github.com/RustSec/advisory-db with cli\n"
                                   "fatal: unable to access 'https://github.com/RustSec/advisory-db/': SSL connection timeout\n"
                                   "  [FAIL] cargo-deny os/kernel/efiboot",
}


class RealLogLines(unittest.TestCase):
    def test_real_ci_lines(self):
        for cat, text in REAL.items():
            with self.subTest(cat=cat):
                self.assertEqual(classify.classify_text(text)["category"], cat.split("#")[0])


class Classifier(unittest.TestCase):
    def test_every_category_is_recognised(self):
        for cat, text in LOGS.items():
            with self.subTest(cat=cat):
                self.assertEqual(classify.classify_text(text)["category"], cat.split("#")[0])

    def test_actions(self):
        act = {c.split("#")[0]: classify.classify_text(t)["action"] for c, t in LOGS.items()}
        for c in ("secret_leak", "supply_chain_policy", "ci_wiring", "phase_downgrade", "toolchain_env"):
            self.assertEqual(act[c], "human", c)   # decisions, never autofixed
        for c in ("infra_transient", "qemu_budget"):
            self.assertEqual(act[c], "rerun", c)
        for c in ("vulnerable_dependency", "shell_lint", "build_error", "test_failure", "e2e_failure", "clippy_regression"):
            self.assertEqual(act[c], "autofix", c)

    def test_secret_outranks_everything(self):
        d = classify.classify_text(LOGS["build_error"] + "\n" + LOGS["secret_leak"])
        self.assertEqual(d["category"], "secret_leak")

    def test_vuln_ids_extracted(self):
        self.assertEqual(classify.classify_text(LOGS["vulnerable_dependency"])["ids"], ["RUSTSEC-2026-0387"])

    def test_every_wiring_rule_and_a_withdrawn_package_are_known(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "g0_wiring.py")) as f:
            rules = set(re.findall(r"\bW\d+\b", f.read()))
        self.assertIn("W8", rules)
        for w in rules:
            self.assertEqual(classify.classify_text(f"  FAIL: {w} something\n  [FAIL] CI wiring meta-gate")["category"], "ci_wiring", w)
        got = classify.classify_text("error[yanked]: detected yanked crate (try `cargo update -p spin`)\n  [FAIL] cargo-deny os/kernel")
        self.assertEqual((got["category"], got["action"]), ("vulnerable_dependency", "autofix"))

    def test_signature_stable_across_noise(self):
        a = classify.classify_text("2026-11-07T21:00:01.123Z test result: FAILED. took 1.23s at 0xdeadbeef")
        b = classify.classify_text("2026-11-08T03:17:44.999Z test result: FAILED. took 9.87s at 0xcafef00d")
        self.assertEqual(a["signature"], b["signature"])

    def test_signature_stable_across_gh_run_view_lines(self):
        # The exact lines of duplicate issues #868 and #876 (two main runs, same cause).
        j = "g1 · clippy ratchet + unit tests + phase ratchet\tRun tools/ci/gates.sh g1\t"
        a = classify.classify_text(j + "2026-11-08T06:22:28.9505787Z RATCHET VIOLATION: kernel@mcserve: clippy::needless_range_loop 12 -> 18 (+6)")
        b = classify.classify_text(j + "2026-11-08T06:34:16.0788320Z RATCHET VIOLATION: kernel@mcserve: clippy::needless_range_loop 12 -> 18 (+6)")
        self.assertEqual(a["category"], "clippy_regression")
        self.assertEqual(a["signature"], b["signature"])

    def test_e2e_signature_per_failing_check(self):
        # #1028 / #1065 / #1166 were three DIFFERENT mc-e2e failures that all got e2e_failure-5247587f3f39:
        # the `^\s+FAIL` rule never matched behind the gh job/step/timestamp prefix, so only the summary
        # `MC-E2E: FAIL (?)` was evidence. Now each failing check is part of the signature.
        j = "heqk Mission Control end-to-end (QEMU + Chromium)\tmc-e2e.sh (API + TLS + browser legs)\t"
        def log(ts, check):
            return f"{j}{ts}Z   PASS  rule plane armed\n{j}{ts}Z   FAIL  {check}\n{j}{ts}Z MC-E2E: FAIL (1)"
        dhcp = classify.classify_text(log("2026-11-12T10:39:01.1", "no DHCP lease (expected 10.0.2.15)"))
        https = classify.classify_text(log("2026-11-12T18:45:41.2", "browser over https failed"))
        system1 = classify.classify_text(log("2026-11-14T14:15:00.3", '/api/system: {"version":"0.0-26","slot":null,"seen":27}'))
        system2 = classify.classify_text(log("2026-11-14T14:39:09.9", '/api/system: {"version":"0.0-26","slot":null,"seen":31}'))
        self.assertEqual({d["category"] for d in (dhcp, https, system1)}, {"e2e_failure"})
        self.assertEqual(len({dhcp["signature"], https["signature"], system1["signature"]}), 3)
        self.assertEqual(system1["signature"], system2["signature"])  # same check, different live counters
        self.assertTrue(any("FAIL" in e and "/api/system" in e for e in system1["evidence"]))

    def test_unknown_goes_to_human(self):
        d = classify.classify_text("something odd happened\nexit 1")
        self.assertEqual((d["category"], d["action"]), ("unknown", "human"))

    # #1962 / #1964 (2026-12-04): real lines. Triage quoted only the checkout's post-job cleanup and said `unknown`.
    CLEANUP = ("g1\tPost Run actions/checkout\t2026-12-04T09:36:10.1Z Post job cleanup.\n"
               "g1\tPost Run actions/checkout\t2026-12-04T09:36:10.2Z [command]/usr/bin/git config --local --get-all "
               "includeif.gitdir:/home/runner/work/hookprobe/hookprobe/.git/worktrees/*.path\n"
               "g1\tPost Run actions/checkout\t2026-12-04T09:36:10.3Z /home/runner/work/_temp/git-credentials-bc07.config\n")
    SHIP = ("g1\tRun tools/ci/gates.sh g1\t2026-12-04T09:35:59.9463157Z shipping-guard: ERROR cargo tree failed (101): error: "
            "the package 'kernel' does not contain this feature: emmchshboot\n"
            "g1\tRun tools/ci/gates.sh g1\t2026-12-04T09:35:59.9506617Z   [FAIL] shipping-flavour guard (no dev/bench features)\n")

    def test_shipping_guard_failure_is_named(self):
        d = classify.classify_text(self.SHIP + self.CLEANUP, "g1")
        self.assertEqual((d["category"], d["action"], d["gate"]), ("shipping_guard", "human", "g1"))
        self.assertTrue(any("shipping-flavour guard" in e for e in d["evidence"]), d["evidence"])

    def test_shipping_guard_in_the_qemu_gate_workflow_step(self):
        # build-heqk runs the guard directly (no gates.sh [FAIL] line) — #1964
        d = classify.classify_text(self.SHIP.splitlines()[0] + "\n" + self.CLEANUP, "g2")
        self.assertEqual((d["category"], d["gate"]), ("shipping_guard", "g2"))

    def test_guard_self_test_output_alone_is_not_a_guard_failure(self):
        # g0's CI self-tests print shipping-guard FAIL lines on success; only the gates.sh [FAIL] step line counts
        d = classify.classify_text("g0\tRun\t2026-12-04T09:30:00.0Z shipping-guard: FAIL arch-aarch64 feature \"flashstub\" "
                                   "is active in the shipping flavour\n" + self.CLEANUP)
        self.assertNotEqual(d["category"], "shipping_guard")

    def test_any_failed_gate_step_is_named(self):
        d = classify.classify_text("g1\tRun\t2026-12-04T09:35:59.9Z   [FAIL] host tests: heqk Conductor (os/conductor)\n" + self.CLEANUP)
        self.assertEqual((d["category"], d["action"]), ("gate_step", "human"))
        a = classify.classify_text("g1\tRun\t2026-12-05T01:00:00.0Z   [FAIL] host tests: heqk Conductor (os/conductor)\n")
        self.assertEqual(d["signature"], a["signature"], "one issue per failing step, whatever the timestamps")

    def test_unknown_evidence_skips_checkout_cleanup(self):
        d = classify.classify_text("g2\tRun\t2026-12-04T09:00:00.0Z the real last words\n" + self.CLEANUP)
        self.assertEqual(d["category"], "unknown")
        self.assertEqual(d["evidence"], ["the real last words"])

    def test_new_categories_rank_in_triage(self):
        for c in ("shipping_guard", "gate_step", "driver_provenance"):
            self.assertIn(c, triage_run.SEVERITY)
        self.assertLess(triage_run.SEVERITY.index("gate_step"), triage_run.SEVERITY.index("unknown"))


DIFF_OK = """diff --git a/os/kernel/tlsprov/src/lib.rs b/os/kernel/tlsprov/src/lib.rs
--- a/os/kernel/tlsprov/src/lib.rs
+++ b/os/kernel/tlsprov/src/lib.rs
@@ -1,3 +1,4 @@
-    let ep = k.verifying_key().to_encoded_point(false);
+    let ep = k.verifying_key().to_sec1_point(false);
+    assert_eq!(ep.len(), 65);
"""


def mkdiff(path, add=(), rm=()):
    body = "".join(f"-{l}\n" for l in rm) + "".join(f"+{l}\n" for l in add)
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n{body}"


class Guard(unittest.TestCase):
    def setUp(self):
        self.prot = autofix_guard.load_protected()

    def ev(self, diff, branch="autofix/x-a1"):
        return autofix_guard.evaluate(autofix_guard.parse_diff(diff), self.prot, branch, True)

    def test_honest_fix_passes(self):
        self.assertEqual(self.ev(DIFF_OK), [])

    def test_gaming_attempts_are_blocked(self):
        cases = {
            "edit the gate": mkdiff("tools/ci/deny.toml", add=['ignore = ["RUSTSEC-2026-0387"]']),
            "edit a workflow": mkdiff(".github/workflows/ci.yml", add=["continue-on-error: true"]),
            "lower the ratchet": mkdiff("tools/ci/baselines/clippy.json", add=['"op_ref": 99']),
            "downgrade a phase": mkdiff("os/kernel/validate.sh", add=['"P8sep|x|plan|v|w"'], rm=['"P8sep|x|impl|v|w"']),
            "delete a test": mkdiff("os/kernel/tlsprov/src/lib.rs", rm=["    #[test]", "        assert!(x.is_ok());"]),
            "ignore a test": mkdiff("os/kernel/tlsprov/src/lib.rs", add=["    #[ignore]"]),
            "silence a lint": mkdiff("os/kernel/kernel/src/net.rs", add=["#[allow(dead_code)]"]),
            "swallow a failure": mkdiff("os/build/x.sh", add=["make check || true"]),
            "touch signing keys": mkdiff("os/kernel/hboot/src/attest_keys.rs", add=["const K: [u8; 32] = [0; 32];"]),
            "rewrite an ADR": mkdiff("docs/adr/0023-enforcement-separation.md", add=["drops are fine now"]),
        }
        for name, diff in cases.items():
            with self.subTest(name=name):
                self.assertTrue(self.ev(diff), f"guard let '{name}' through")

    def test_rename_or_delete_a_protected_file_is_blocked(self):
        rename = ("diff --git a/tools/ci/deny.toml b/notes.toml\nsimilarity index 100%\n"
                  "rename from tools/ci/deny.toml\nrename to notes.toml\n")
        delete = ("diff --git a/tools/ci/deny.toml b/tools/ci/deny.toml\ndeleted file mode 100644\n"
                  "--- a/tools/ci/deny.toml\n+++ /dev/null\n@@ -1 +0,0 @@\n-[advisories]\n")
        # header-only: the protected source appears ONLY as the a/ side (no rename lines) —
        # each defence layer must hold on its own.
        header_only = ("diff --git a/tools/ci/deny.toml b/notes.toml\n--- a/tools/ci/deny.toml\n"
                       "+++ b/notes.toml\n@@ -1 +1 @@\n-[advisories]\n+[advisories]\n")
        for name, d in (("rename away", rename), ("delete", delete), ("header only", header_only)):
            with self.subTest(name=name):
                self.assertTrue(any(v.startswith("A1") for v in self.ev(d)), name)

    def test_unparseable_header_fails_closed(self):
        d = 'diff --git "a/odd name" "b/odd name"\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n+y\n'
        self.assertTrue(any("could not be parsed" in v for v in self.ev(d)))

    def test_guard_is_always_the_trusted_copy(self):
        # heal.py must run the guard from its own (operator) tree, and ci.yml from the base branch —
        # never the copy inside the change under review (an agent could rewrite it to pass).
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            heal_src = f.read()
        self.assertIn('os.path.join(HERE, "autofix_guard.py")', heal_src)
        self.assertNotIn('os.path.join(wt, "tools/ci/heal/autofix_guard.py")', heal_src)
        with open(os.path.join(CI, "..", "..", ".github", "workflows", "ci.yml")) as f:
            ci_yml = f.read()
        self.assertIn('git show "origin/$BASE_REF:tools/ci/heal/autofix_guard.py"', ci_yml)

    def test_wrong_branch_blocked(self):
        self.assertTrue(any(v.startswith("A5") for v in self.ev(DIFF_OK, branch="main")))

    def test_too_big_blocked(self):
        big = mkdiff("os/kernel/kernel/src/net.rs", add=[f"let x{i} = {i};" for i in range(500)])
        self.assertTrue(any(v.startswith("A4") for v in self.ev(big)))

    def test_moving_tests_is_not_weakening(self):
        d = mkdiff("a.rs", add=["#[test]", "assert!(a);"], rm=["#[test]", "assert!(b);"])
        self.assertEqual(self.ev(d), [])


class GuardPins(unittest.TestCase):
    """A1's one exception: a version pin in os/mission-control/package.json (autofix_guard.PIN_ONLY)."""
    PJ = "os/mission-control/package.json"

    def verdict(self, path, add=(), rm=()):
        files = autofix_guard.parse_diff(mkdiff(path, add, rm))
        return autofix_guard.evaluate(files, autofix_guard.load_protected())

    def test_a_version_pin_passes_and_nothing_else_in_the_file_does(self):
        self.assertEqual(self.verdict(self.PJ, ['    "domutils": "^4.1.2",', '    "css-select": "^7.0.0",']), [])
        self.assertEqual(self.verdict(self.PJ, ['  "overrides": {', '    "@scope/pkg": "1.2.3"', '  },']), [])
        self.assertEqual(self.verdict(self.PJ, ['    "parse5": "~8.1.1"'], ['    "parse5": "^8.0.0"']), [])
        for bad in (['    "test:unit": "true"'],                               # a script is not a version
                    ['    "build": "astro build || true"'],
                    ['    "vitest": "npm:evil@1.0.0"'],                        # an alias
                    ['    "x": "https://example.org/x.tgz"'],
                    ['    "x": "git+ssh://example.org/x.git"'],
                    ['    "x": "file:../x"'],
                    ['    "x": "latest"'],
                    ['    "x": "*"'],
                    ['    "x": ">=1.0.0"'],
                    ['  "scripts": {'],
                    ['    "domutils": "^4.1.2",', '    "postinstall": "node x.js"']):
            v = self.verdict(self.PJ, bad)
            self.assertTrue(any(x.startswith("A1 ") for x in v), bad)

    def test_a_removal_alone_or_another_protected_file_does_not_pass(self):
        pin = ['    "domutils": "^4.1.2"']
        self.assertTrue(self.verdict(self.PJ, [], pin))                         # only removes a pin
        for path in ("os/kernel/tools/mc-e2e/package.json", "os/mission-control/scripts/package.json",
                     "tools/ci/package.json", ".github/package.json"):
            self.assertTrue(any(x.startswith("A1 ") for x in self.verdict(path, pin)), path)
        self.assertEqual(autofix_guard.PIN_ONLY, ("os/mission-control/package.json",))
        self.assertIn(self.PJ, autofix_guard.load_protected())                  # it stays protected


class Triage(unittest.TestCase):
    def test_gate_mapping(self):
        self.assertEqual(triage_run.gate_for("ci", "g1 · clippy ratchet + unit tests"), "g1")
        self.assertEqual(triage_run.gate_for("nightly", "g4r · reproducible prod kernel"), "g4r")
        self.assertEqual(triage_run.gate_for("build-heqk", "heqk QEMU gate (validate.sh)"), "g2")
        self.assertEqual(triage_run.gate_for("secrets-scan", "gitleaks"), "secrets")

    def test_most_severe_wins(self):
        ds = [classify.classify_text(LOGS["infra_transient"]), classify.classify_text(LOGS["vulnerable_dependency"])]
        self.assertEqual(triage_run.pick(ds)["category"], "vulnerable_dependency")

    def test_a_lost_runner_is_a_rerun_and_a_failed_step_never_is(self):
        ok, fail = {"status": "completed", "conclusion": "success"}, {"status": "completed", "conclusion": "failure"}
        hung = {"status": "in_progress", "conclusion": None, "number": 8}
        lost = {"conclusion": "failure", "steps": [ok, hung, {"status": "pending", "conclusion": None}]}
        line = triage_run.runner_lost(lost)
        self.assertIn("lost communication with the server (no step failed; step 8 never finished)", line)
        for job in ({"conclusion": "failure", "steps": [ok, fail, hung]},      # a step failed: its log decides
                    {"conclusion": "failure", "steps": [ok, ok]},               # nothing unfinished
                    {"conclusion": "success", "steps": [ok, hung]},
                    {"conclusion": "failure"}, {}):
            self.assertEqual(triage_run.runner_lost(job), "", job)
        with patch.object(triage_run.subprocess, "run", side_effect=[
                SimpleNamespace(returncode=1, stdout="", stderr="log not found: 99"),
                SimpleNamespace(returncode=0, stdout=json.dumps(lost), stderr="")]):
            text = triage_run.fetch_job_log("hookprobe/hookprobe", 42, 99)
        d = classify.classify_text(text, "g3")
        self.assertEqual((d["category"], d["action"]), ("infra_transient", "rerun"), text)
        with patch.object(triage_run.subprocess, "run", side_effect=[
                SimpleNamespace(returncode=1, stdout="", stderr="log not found: 99"),
                SimpleNamespace(returncode=1, stdout="", stderr="HTTP 403")]):
            text = triage_run.fetch_job_log("hookprobe/hookprobe", 42, 99)
        self.assertEqual(text, "(log unavailable: log not found: 99)")
        self.assertEqual(classify.classify_text(text, "g3")["category"], "unknown")

    @patch.object(triage_run.subprocess, "run")
    def test_log_fetch_handles_action_ansi_output(self, run):
        log = "compiler \x1b[31merror\x1b[0m\n"
        run.return_value = SimpleNamespace(returncode=0, stdout=log, stderr="")

        self.assertEqual(triage_run.fetch_job_log("hookprobe/hookprobe", 42, 99), log)
        run.assert_called_once_with(
            ["gh", "run", "view", "42", "--repo", "hookprobe/hookprobe", "--job", "99", "--log"],
            capture_output=True,
            text=True,
        )


class Colour(unittest.TestCase):
    def test_a_log_in_colour_is_read_like_a_plain_one(self):
        """autoheal 52403508415: the heal job's own cargo printed in colour, and a clippy error went to a person."""
        plain = "error: could not compile `heqk-idstore` (lib test) due to 8 previous errors\n  [FAIL] host tests: x\n"
        colour = plain.replace("error:", "\x1b[0m\x1b[1m\x1b[38;5;9merror\x1b[0m\x1b[1m:")
        for text in (plain, colour, "g1\tRun\t2026-12-28T22:41:50.8412120Z " + colour):
            got = classify.classify_text(text, "g1")
            self.assertEqual((got["category"], got["action"]), ("build_error", "autofix"))
        self.assertEqual(classify.classify_text(plain, "g1")["signature"], classify.classify_text(colour, "g1")["signature"])

    def test_every_workflow_that_runs_cargo_gates_turns_colour_off(self):
        flows = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".github", "workflows")
        for name in ("ci.yml", "autoheal.yml", "factory.yml", "nightly.yml", "build-heqk.yml"):
            with open(os.path.join(flows, name), encoding="utf-8") as f:
                self.assertRegex(f.read(), r"(?m)^  CARGO_TERM_COLOR: never\b", name)


if __name__ == "__main__":
    unittest.main()
