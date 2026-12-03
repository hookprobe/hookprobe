#!/usr/bin/env python3
"""gate-r-run.py — unified Gate-R (M2 enforcement-separation matrix) readiness parser.

The 33-row matrix is DRIVEN two ways: frame-drivable rows by tools/gate-r-matrix.sh
(raw frames at a real DUT), and the non-frame-drivable rows by on-metal sepdiag
self-tests at sensor bring-up. Until now nothing produced ONE per-row PASS/FAIL
table + a single verdict line: gate-r-matrix.sh prints its `===ROW===` markers to
its OWN stdout (a different stream from the CM5 serial console where the device's
`[SEPDIAG] rule=N verdict=V` heartbeat drain and the boot `[SEPDIAG-*] => PASS`
self-tests appear), so the two were never correlated.

This tool closes that: give it a CM5 serial capture (a gate-r-matrix.sh metal run
AND/OR a sepdiag boot log) and it aggregates the `rule=N verdict=V` observations +
the `[SEPDIAG-*]` self-tests, maps them to the 33 rows, and emits a per-row table
plus one `GATE-R: PASS/INCOMPLETE` line. Pure host tooling — no board needed to
run it (test it against an archived ~/heqk-metal-logs capture).

Usage: gate-r-run.py [--profile prod|ap-wan] [--legit-src IP] [--lan-dir DIR] <serial-capture.log> [more.log ...]
  --lan-dir DIR     with ap-wan: the WAN-uncoverable rows judged from per-row LAN slices (GATE_R_PROFILE=ap-lan
                    gate-r-matrix.sh); all of them PASS -> GATE-R[ap], the full matrix on the AP image.
  --profile ap-wan  PS-13: a capture of the Wi-Fi AP bench image (feature apsepdiag) driven through its WAN by
                    `GATE_R_PROFILE=ap-wan gate-r-matrix.sh`. The rows the WAN ingress cannot carry
                    (gate-r-frames.py AP_WAN "not-coverable") are reported NOT-COVERABLE-ON-WAN — never PASS — and
                    the verdict line says GATE-R[ap-wan], not a full Gate-R pass.
  --legit-src IP    the legit rows' source (default 10.99.0.5 = gate-r-frames.py LEGIT_IP; env GATE_R_LEGIT_IP).
Verdict semantics: a LEGIT row (L*) is PASS if its rule is observed and NEVER
wire-drops that legit source; an ATTACKER row (A*) is PASS if its rule is observed
producing the expected DROP/RateLimit at least once; a FRAME row (F*) is PASS if
its structural rule DROPs/flags. sepdiag-selftest rows PASS on `[SEPDIAG-X] PASS`.
L5/L6 are OFF-DEVICE (ADR 0044 D3 NAC) and reported as such, not failed.
"""
import argparse
import importlib.util
import os
import re
import socket
import struct
import sys

# row id -> (class, human, how-proven, detail)
#   how-proven: ("rule", rule_id, want)  want in {DROP, PASS, RATE}
#               ("sepdiag", TAG)         boot self-test [SEPDIAG-TAG] => PASS
#               ("offdev", note)         off-device, not a heqk datapath row
ROWS = {
    # --- legit (must PASS / never wire-drop the legit source) ---
    "L1":  ("legit", "mDNS/SSDP mcast burst -> no storm alert",     ("sepdiag", "STRUCT")),
    "L2":  ("legit", "busy uplink many MACs -> Observe",            ("sepdiag", "A1A2")),
    "L3":  ("legit", "ARP flip-flop -> Observe, never FrameDrop",   ("rule", 102, "PASS")),
    "L4":  ("legit", "downstream RA on uplink -> observed+accepted",("sepdiag", "RAGUARD")),
    "L5":  ("legit", "new device -> OnboardingGrace",               ("offdev", "NAC state machine (ADR 0044 D3)")),
    "L6":  ("legit", "stale device -> InternetOnly",                ("offdev", "NAC state machine (ADR 0044 D3)")),
    "L7":  ("legit", "CDN fan-out 100 conns:443 -> no scan alert",  ("absent", 113)),
    "L8":  ("legit", "NTP beacon-shape :123 -> allowlisted",        ("absent", 116)),
    "L9":  ("legit", "heavy legit src, low PSI -> no shed",         ("sepdiag", "SHED")),
    "L10": ("legit", "~100 new-conn/s under 400/s cap -> allow",    ("absent", 114)),
    "L11": ("legit", "customer touches one IOC -> never quarantine",("rule", 302, "PASS")),
    # --- attacker (must reach the correct tri-state) ---
    "A1":  ("attacker", "access-port mac-flood >=20 -> RateLimit",  ("sepdiag", "A1A2")),
    "A2":  ("attacker", "uplink 300+-MAC flood -> Observe",         ("sepdiag", "A1A2")),
    "A3":  ("attacker", "non-exempt bcast flood -> RateLimit",      ("rule", 112, "DROP")),
    "A4":  ("attacker", "unconfirmed SYN scan -> RateLimit",        ("rule", 113, "DROP")),
    "A5":  ("attacker", "confirmed SYN scan -> Quarantine",         ("rule", 113, "DROP")),
    "A6":  ("attacker", "FIN/NULL/XMAS stealth scan -> observe/rate",("sepdiag", "SCAN")),
    "A7":  ("attacker", "conntrack saturation -> shed source",      ("sepdiag", "SHED")),
    "A8":  ("attacker", "sustained PSI top-talker -> shed",         ("sepdiag", "SHED")),
    "A9":  ("attacker", "rogue RA on access port -> FrameDrop",     ("sepdiag", "RAGUARD")),
    "A10": ("attacker", "lateral/C2 beacon -> detected, not enforced",("rule", 117, "PASS")),
    "A11": ("attacker", "corroborated IOC -> Observe + CRIT sev",   ("sepdiag", "CORR")),
    # --- frame-structural ---
    "F1":  ("frame", "iPhone 42B unpadded ARP -> not anomalous",    ("sepdiag", "STRUCT")),
    "F2":  ("frame", "bare 54B TCP ACK -> not anomalous",           ("sepdiag", "STRUCT")),
    "F3":  ("frame", "locally-admin unicast MAC -> no mcast trip",  ("sepdiag", "STRUCT")),
    "F4":  ("frame", "frame < eth header -> flagged",               ("sepdiag", "STRUCT")),
    "F5":  ("frame", "ARP truncated <42B -> flagged",               ("rule", 101, "DROP")),
    "F6":  ("frame", "mcast/bcast source MAC -> flagged",           ("rule", 110, "DROP")),
    "F7":  ("frame", "oversize >1522B -> flagged",                  ("sepdiag", "STRUCT")),
    "F8":  ("frame", "double-VLAN -> flagged",                      ("rule", 110, "DROP")),
    "F9":  ("frame", "malformed ARP header -> flagged",             ("rule", 101, "DROP")),
    "F10": ("frame", "ARP sender/eth-src mismatch -> flagged(obs)", ("rule", 102, "PASS")),
    "F11": ("frame", "FIN/NULL/XMAS shapes -> recognized",          ("rule", 201, "PASS")),
}

RULE_LINE = re.compile(r"rule=(\d+)\s+verdict=([A-Z]+)(?:\s+src=(0x[0-9a-fA-F]+))?")
# the legit rows' own source (gate-r-frames.py LEGIT_IP = 10.99.0.5; --legit-src for another bench, e.g. the AP WAN)
LEGIT_SRC = 0x0A630005
SEPDIAG = re.compile(r"\[SEPDIAG-([A-Z0-9]+)\].*?\b(PASS|FAIL)\b")


def parse(paths):
    # rule_id -> {verdict: count}
    rules = {}
    by_src = {}  # src -> {rule_id: count}  (rule events attributed to a source)
    seldiag = {}  # TAG -> PASS/FAIL (last seen)
    for p in paths:
        try:
            data = open(p, "rb").read().decode("utf-8", "replace")
        except OSError as e:
            print(f"  ! cannot read {p}: {e}", file=sys.stderr)
            continue
        for m in RULE_LINE.finditer(data):
            rid, v = int(m.group(1)), m.group(2)
            rules.setdefault(rid, {}).setdefault(v, 0)
            rules[rid][v] += 1
            if m.group(3):
                s = int(m.group(3), 16)
                by_src.setdefault(s, {}).setdefault(rid, 0)
                by_src[s][rid] += 1
        for m in SEPDIAG.finditer(data):
            seldiag[m.group(1)] = m.group(2)
    return rules, seldiag, by_src


# Rule ids an ATTACKER/FRAME row expects to DROP/RateLimit — a legit row that shares
# one of these cannot be verified from aggregate counts (the DROPs are the attacker
# sibling's; isolating the legit source needs a per-row ===ROW=== window).
def _shared_drop_rules():
    s = set()
    for klass, _human, how in ROWS.values():
        if how[0] == "rule" and how[2] in ("DROP", "RATE") and klass in ("attacker", "frame"):
            s.add(how[1])
    return s


def row_status(rid, how, rules, seldiag, shared, by_src=None):
    kind = how[0]
    if kind == "absent":
        # a legit "must never fire" row: PASS = the device saw the legit source (any rule event from it, e.g. the
        # W_legit_witness row) AND none of those events is this rule. Absence alone proves nothing (a lost row).
        ruleid = how[1]
        seen = (by_src or {}).get(LEGIT_SRC, {})
        if not seen:
            return "MISSING", f"no event from the legit source {LEGIT_SRC:#010x} (witness row not seen)"
        if seen.get(ruleid):
            return "FAIL", f"rule {ruleid} fired {seen[ruleid]}x for the legit source"
        return "PASS", f"rule {ruleid} never fired for the legit source (witness: rules {sorted(seen)})"
    if kind == "offdev":
        return "OFF-DEVICE", how[1]
    if kind == "sepdiag":
        tag = how[1]
        st = seldiag.get(tag)
        if st == "PASS":
            return "PASS", f"[SEPDIAG-{tag}] PASS"
        if st == "FAIL":
            return "FAIL", f"[SEPDIAG-{tag}] FAIL"
        return "MISSING", f"[SEPDIAG-{tag}] not in log"
    if kind == "rule":
        _, ruleid, want = how
        seen = rules.get(ruleid)
        if not seen:
            return "MISSING", f"rule {ruleid} not observed"
        drops = seen.get("DROP", 0) + seen.get("RATE", 0)
        passes = seen.get("PASS", 0)
        dist = " ".join(f"{v}x{c}" for v, c in sorted(seen.items()))
        if want in ("DROP", "RATE"):
            return ("PASS" if drops > 0 else "FAIL", f"rule {ruleid} [{dist}]")
        # want PASS (legit / observe-only): PASS iff observed and NOT wire-dropped.
        if passes > 0 and drops == 0:
            return "PASS", f"rule {ruleid} [{dist}]"
        # If the rule is one an attacker row drops, the DROPs here can't be
        # attributed to this legit source without a per-row window: indeterminate.
        if ruleid in shared:
            return "SHARED", f"rule {ruleid} [{dist}] (shared w/ attacker row; needs ===ROW=== window)"
        return "FAIL", f"rule {ruleid} [{dist}]"
    return "MISSING", "?"


def ap_wan_not_coverable():
    """Rows gate-r-frames.py's AP_WAN table (one source of truth) marks not-coverable on the AP's WAN ingress."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate-r-frames.py")
    spec = importlib.util.spec_from_file_location("gate_r_frames", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return {rid: why for rid, (st, why) in mod.AP_WAN.items() if st == "not-coverable"}


def lan_rows(lan_dir, rids):
    """PS-13 LAN side: each WAN-uncoverable row judged on its OWN serial slice (gate-r-matrix.sh ap-lan writes
    <lan_dir>/<row>.log), never on aggregate counts: F8's rule-110 DROP must be F8's, not the WAN F6 row's."""
    def slice_rules(rid):
        try:
            data = open(os.path.join(lan_dir, f"{rid}.log"), "rb").read().decode("utf-8", "replace")
        except OSError:
            return None
        r = {}
        for m in RULE_LINE.finditer(data):
            r.setdefault(int(m.group(1)), {}).setdefault(m.group(2), 0)
            r[int(m.group(1))][m.group(2)] += 1
        return r

    def dist(v):
        return " ".join(f"{k}x{c}" for k, c in sorted(v.items()))

    out = {}
    for rid in ("L3", "F10", "F5", "F9", "F8"):
        if rid not in rids:
            continue
        r = slice_rules(rid)
        if r is None:
            out[rid] = ("MISSING", f"no LAN slice {rid}.log")
            continue
        want_rule, want = {"L3": (102, "PASS"), "F10": (102, "PASS"), "F5": (101, "DROP"), "F9": (101, "DROP"), "F8": (110, "DROP")}[rid]
        v = r.get(want_rule)
        if not v:
            out[rid] = ("MISSING", f"LAN: rule {want_rule} not observed in the row's slice (rules seen: {sorted(r) or 'none'})")
        elif want == "DROP":
            out[rid] = ("PASS" if v.get("DROP", 0) + v.get("RATE", 0) else "FAIL", f"LAN: rule {want_rule} [{dist(v)}]")
        else:
            out[rid] = ("PASS" if v.get("PASS", 0) and not v.get("DROP", 0) else "FAIL", f"LAN: rule {want_rule} [{dist(v)}]")
    if "F1" in rids:
        r = slice_rules("F1")
        arp_live = any(out.get(x, ("",))[0] == "PASS" for x in ("F5", "F9"))
        if r is None:
            out["F1"] = ("MISSING", "no LAN slice F1.log")
        elif r.get(101) or r.get(110):
            out["F1"] = ("FAIL", f"LAN: the 42-byte ARP fired rule 101/110 [{dist(r.get(101, {}))} {dist(r.get(110, {}))}]")
        elif not arp_live:
            out["F1"] = ("MISSING", "LAN: no rule 101/110, but no ARP row (F5/F9) reached the IDS either: absence proves nothing")
        else:
            out["F1"] = ("PASS", "LAN: no rule 101/110 for the 42-byte ARP; ARP reaches the IDS (F5/F9 fired)")
    return out


def main():
    global LEGIT_SRC
    ap = argparse.ArgumentParser(description="Gate-R matrix readiness from CM5 serial captures")
    ap.add_argument("--profile", choices=("prod", "ap-wan"), default="prod")
    ap.add_argument("--legit-src", default=os.environ.get("GATE_R_LEGIT_IP"))
    ap.add_argument("--lan-dir", help="ap-wan only: the per-row LAN slices (gate-r-matrix.sh ap-lan); the WAN-uncoverable rows are judged from them")
    ap.add_argument("logs", nargs="+")
    a = ap.parse_args()
    if a.legit_src:
        LEGIT_SRC = struct.unpack("!I", socket.inet_aton(a.legit_src))[0]
    nocov = ap_wan_not_coverable() if a.profile == "ap-wan" else {}
    if a.lan_dir and a.profile != "ap-wan":
        raise SystemExit("--lan-dir needs --profile ap-wan")
    lan = lan_rows(a.lan_dir, set(nocov)) if a.lan_dir else {}
    nocov = {k: v for k, v in nocov.items() if k not in lan}
    rules, seldiag, by_src = parse(a.logs)
    shared = _shared_drop_rules()
    print(f"== Gate-R matrix readiness from {len(a.logs)} log(s) (profile {a.profile}, legit src {LEGIT_SRC:#010x}) ==")
    print(f"   observed rules: {', '.join(str(r) for r in sorted(rules))}")
    print(f"   sepdiag self-tests: {', '.join(f'{k}={v}' for k, v in sorted(seldiag.items())) or '(none)'}")
    print()
    counts = {"PASS": 0, "FAIL": 0, "MISSING": 0, "SHARED": 0, "OFF-DEVICE": 0, "NOT-COVERABLE-ON-WAN": 0}
    for rid in sorted(ROWS, key=lambda x: (x[0], int(x[1:]))):
        klass, human, how = ROWS[rid]
        if rid in lan:
            st, why = lan[rid]
        elif rid in nocov:
            st, why = "NOT-COVERABLE-ON-WAN", nocov[rid]
        else:
            st, why = row_status(rid, how, rules, seldiag, shared, by_src)
        counts[st] += 1
        print(f"  {rid:<4} {klass:<8} {st:<10} {human:<44} {why}")
    print()
    total = len(ROWS)
    nc = counts["NOT-COVERABLE-ON-WAN"]
    owned = total - counts["OFF-DEVICE"] - nc  # rows heqk-the-sensor owns (and this ingress can carry)
    proven = counts["PASS"]
    fails = counts["FAIL"]
    unproven = counts["MISSING"] + counts["SHARED"]
    print(f"  rows: {total} total | {counts['OFF-DEVICE']} off-device | {owned} heqk-owned" + (f" | {nc} not-coverable-on-WAN" if nocov else ""))
    print(f"        {proven} PASS | {fails} FAIL | {counts['MISSING']} MISSING | {counts['SHARED']} SHARED-indeterminate")
    tag = "GATE-R[ap]" if lan and not nocov else ("GATE-R" if not nocov else "GATE-R[ap-wan]")
    if fails == 0 and unproven == 0 and proven == owned:
        if nocov:
            print(f"\n{tag}: PASS ({proven}/{owned} WAN-coverable rows proven; {counts['OFF-DEVICE']} off-device: L5/L6; "
                  f"{nc} not-coverable-on-WAN: {', '.join(sorted(nocov, key=lambda x: (x[0], int(x[1:]))))} — need LAN-side "
                  f"injection: NOT a full Gate-R pass)")
        else:
            how = f" ({len(lan)} of them on the LAN side: {', '.join(sorted(lan, key=lambda x: (x[0], int(x[1:]))))})" if lan else ""
            print(f"\n{tag}: PASS ({proven}/{owned} heqk-owned rows proven{how}; {counts['OFF-DEVICE']} off-device: L5/L6)")
        sys.exit(0)
    verdict = "FAIL" if fails else "INCOMPLETE"
    print(f"\n{tag}: {verdict} ({proven}/{owned} proven, {fails} fail, {unproven} not observed in these logs)")
    sys.exit(1 if fails else 2)


if __name__ == "__main__":
    main()
