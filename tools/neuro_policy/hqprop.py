# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 29 HQPROP1: the deterministic Neuro policy compiler (userspace reference) and its proposal codec.

compile(evidence, rules, inventory, now) -> proposal dict | None   (pure; no ML, no free text)
encode(proposal) -> canonical ASCII bytes;  sign(...) / verify(...) with Ed25519 (tag "HQPROP1-SIG").
The compiler NEVER applies anything: authority comes only from the owner key on HEQK's existing signed paths.
"""
import hashlib, re
try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None
from . import ed25519_ref as ed

COMPILER_VER = 2                                     # 2: per-rule target constraint (rules_ver 2, doc 57)
ACTIONS = {"hold_ip": "session", "isolate_device": "session", "restrict_lan_only": "durable",
           "restrict_internet_only": "durable", "block_domain": "durable", "shield_profile_strict": "durable"}
LOOSENING = {"allow_domain", "full_access", "shield_off", "unquarantine"}     # never producible
SESSION_TTL = (60, 86400)
FIELDS = ["magic", "prop_id", "compiler_ver", "rules_ver", "device_id", "target", "action", "scope", "ttl_s",
          "confidence", "evidence", "reason_code", "expires_at", "nonce", "issued_at", "revokes"]
SAFE = re.compile(r"[A-Za-z0-9._:\-]*")              # used with fullmatch: no trailing-newline loophole


def load_rules(path):
    with open(path, "rb") as f:
        r = tomllib.load(f)
    for rule in r["rule"]:
        assert rule["action"] in ACTIONS and rule["action"] not in LOOSENING, rule
        assert rule["scope"] == ACTIONS[rule["action"]] or rule["action"] == "isolate_device"
        lo, hi = SESSION_TTL if rule["scope"] == "session" else (60, r["durable_ttl_max_s"])
        assert lo <= rule["ttl_s"] <= hi, rule
        assert rule.get("target") in (None, "device", "ip", "ip_mac"), rule
        assert rule.get("target") != "device" or rule["action"] == "isolate_device", rule
    return r


def _ref(x):
    """Evidence references must be identifiers, never content: anything else is rejected."""
    x = str(x)
    if not SAFE.fullmatch(x) or len(x) > 64:
        raise ValueError("evidence reference is not an identifier")
    return x


def compile(evidence, rules, inventory, now):
    """evidence: {gateway, target:{kind,id,mac?}, l0:[{category, confirmed, incident}], cls:{high, run, model},
    dna:{novel_dest, record}}. Unknown fields (and any free text) are ignored by construction."""
    t = evidence.get("target") or {}
    kind = t.get("kind")
    if kind not in ("device", "ip"):
        return None
    if kind == "device" and t.get("id") not in inventory:
        return None
    anchored = kind == "device" or bool(t.get("mac"))
    cats = {e.get("category") for e in evidence.get("l0", [])}
    confirmed = any(e.get("confirmed") for e in evidence.get("l0", []))
    cls_high = bool((evidence.get("cls") or {}).get("high"))
    novel = bool((evidence.get("dna") or {}).get("novel_dest"))
    for rule in rules["rule"]:                       # first match wins; table order is part of rules_ver
        # target constraint (doc 57): "device" = an inventory device; "ip_mac" (v1's only IP form) = an address with
        # its (IP, MAC) anti-spoof pair; "ip" = any source address (rules_ver 2 rule 2). Absent = v1 semantics.
        want = rule.get("target")
        if want == "device" and kind != "device":
            continue
        if want == "ip" and kind != "ip":
            continue
        if (want in (None, "ip_mac")) and not anchored:
            continue
        if want == "ip_mac" and kind != "ip":
            continue
        q = rule["requires"]
        if not set(q.get("l0", [])) <= cats:
            continue
        if q.get("l0_confirmed") and not confirmed:
            continue
        if q.get("cls_high") and not cls_high:
            continue
        if q.get("dna_novel") and not novel:
            continue
        refs = sorted({_ref(e["incident"]) for e in evidence.get("l0", []) if e.get("incident")})
        if evidence.get("cls"):
            refs += ["cls:" + _ref(evidence["cls"].get("run", "")), "model:" + _ref(evidence["cls"].get("model", ""))]
        if evidence.get("dna", {}).get("record"):
            refs.append("dna:" + _ref(evidence["dna"]["record"]))
        target = "%s:%s" % (kind, _ref(t["id"])) + ("@" + _ref(t["mac"]) if kind == "ip" and t.get("mac") else "")
        seed = "|".join([_ref(evidence["gateway"]), target, rule["reason_code"], str(now)] + refs).encode()
        h = hashlib.sha256(seed).hexdigest()
        return {"magic": "HQPROP1", "prop_id": h[:32], "compiler_ver": COMPILER_VER, "rules_ver": rules["rules_ver"],
                "device_id": _ref(evidence["gateway"]), "target": target, "action": rule["action"], "scope": rule["scope"],
                "ttl_s": rule["ttl_s"], "confidence": rule["confidence"], "evidence": refs, "reason_code": rule["reason_code"],
                "expires_at": now + rules["proposal_validity_s"], "nonce": h[32:64], "issued_at": now, "revokes": ""}
    return None                                      # classifier-only or DNA-only evidence never yields an action


def encode(prop):
    lines = []
    for k in FIELDS:
        v = prop[k]
        v = ",".join(v) if isinstance(v, list) else str(v)
        if not SAFE.fullmatch(v.replace(",", "").replace("+", "")):
            raise ValueError("non-canonical value in %s" % k)
        lines.append("%s=%s" % (k, v))
    return ("\n".join(lines) + "\n").encode("ascii")


def sign(prop, secret):
    body = encode(prop)
    return body + b"sig=" + ed.sign(secret, b"HQPROP1-SIG" + hashlib.sha256(body).digest()).hex().encode() + b"\n"


def verify(blob, public, now, seen_nonces, gateway):
    """Device-side acceptance check (reference): signature, binding, expiry, replay, mapping, TTL."""
    body, _, sig = blob.rpartition(b"sig=")
    if not ed.verify(public, b"HQPROP1-SIG" + hashlib.sha256(body).digest(), bytes.fromhex(sig.strip().decode())):
        return False, "bad signature"
    kv = dict(l.split("=", 1) for l in body.decode("ascii").splitlines())
    if kv["magic"] != "HQPROP1" or kv["device_id"] != gateway:
        return False, "wrong device"
    if now > int(kv["expires_at"]):
        return False, "expired"
    if kv["nonce"] in seen_nonces:
        return False, "replay"
    if kv["action"] in LOOSENING or kv["action"] not in ACTIONS:
        return False, "action not allowed"
    ttl = int(kv["ttl_s"])
    if kv["scope"] == "session" and not (SESSION_TTL[0] <= ttl <= SESSION_TTL[1]):
        return False, "ttl out of range"
    seen_nonces.add(kv["nonce"])
    return True, "ok"


# ---- doc 57 (M8): the device side, read-only. Evidence comes from the device's own API rows, never free text. ----

CLASSES = ("allowlisted", "observe", "ratelimit", "ratelimit_enforced", "framedrop", "quarantine", "unknown")
CONFIRMED = ("quarantine", "framedrop")              # the kernel's confirmed bar (ratelimit::scan_confirmed -> Quarantine)
_CLASS = re.compile(r"\((?:DROP|PASS), ([a-z_]+)\)\Z")
_IPV4 = re.compile(r"(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}")
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
_TS = re.compile(r"([0-9]{1,12})(\.[0-9]{1,6})?")
REASON_MAX = 64                                      # the kernel audit ring keeps 64 bytes of reason (actions.rs)
OWNER_TTLS = (900, 60)                               # besides the rule's own TTL: 15 min, 1 min (never longer)


def det_class(rule_msg):
    """The verdict class the kernel appended to rule_msg, "<msg> (<DROP|PASS>, <class>)"; "unknown" otherwise."""
    m = _CLASS.search(str(rule_msg or ""))
    return m.group(1) if m and m.group(1) in CLASSES else "unknown"


def _secs(ts):
    """Whole seconds of the device's "<s>.<ms>" timestamp; anything else counts as 0."""
    m = _TS.fullmatch(str(ts if ts is not None else ""))
    return int(m.group(1)) if m else 0


def evidence_from_device(detections, devices, gateway):
    """GET /api/detections rows + GET /api/devices rows -> ({source ip: evidence}, inventory of MACs, {ip: newest ts}).
    Only device-made fields are read: category, the class suffix, src_ip, id, ts, and the inventory's ip/mac."""
    macs = {}
    for d in devices or []:
        ip, mac = str(d.get("ip") or ""), str(d.get("mac") or "").lower()
        if _IPV4.fullmatch(ip) and _MAC.fullmatch(mac):
            macs[ip] = mac
    out, newest = {}, {}
    for x in detections or []:
        src = str(x.get("src_ip") or "")
        if not _IPV4.fullmatch(src):
            continue
        e = out.setdefault(src, {"gateway": gateway, "l0": [], "cls": None, "dna": {},
                                 "target": {"kind": "device", "id": macs[src]} if src in macs else {"kind": "ip", "id": src}})
        e["l0"].append({"category": str(x.get("category") or ""), "confirmed": det_class(x.get("rule_msg")) in CONFIRMED,
                        "incident": str(x.get("id") or "")})
        newest[src] = max(newest.get(src, 0), _secs(x.get("ts")))
    return out, set(macs.values()), newest


def proposals_from_device(detections, devices, gateway, rules):
    """One proposal (or none) per source. issued_at = the newest evidence's time, so the same evidence always gives
    the same proposal, and a proposal expires proposal_validity_s after its evidence."""
    ev, inv, newest = evidence_from_device(detections, devices, gateway)
    res = {}
    for src in sorted(ev):
        p = compile(ev[src], rules, inv, newest[src])
        if p is not None:
            res[src] = p
    return res


def action_for(prop):
    """(ADR 0053 kind, target) for POST /api/actions. Only the session actions the device has today."""
    kind, _, rest = prop["target"].partition(":")
    if prop["action"] == "hold_ip" and kind == "ip":
        return "hold_ip", rest.split("@")[0]
    if prop["action"] == "isolate_device" and kind == "device" and _MAC.fullmatch(rest):
        return "isolate", rest
    raise ValueError("no device action for %s on %s" % (prop["action"], prop["target"]))


def provenance(prop):
    """The audit reason: 'hqprop1 <id12> r<rules_ver> <reason_code>', at most REASON_MAX bytes."""
    r = "hqprop1 %s r%d %s" % (prop["prop_id"][:12], prop["rules_ver"], prop["reason_code"])
    if len(r) > REASON_MAX:
        raise ValueError("provenance longer than the audit reason")
    return r


def approval(prop, ttl_s, now):
    """What the owner's approval sends, or ValueError: expired, or a TTL longer than the rule's / under 60 s."""
    if now > prop["expires_at"]:
        raise ValueError("proposal expired")
    if not (SESSION_TTL[0] <= ttl_s <= prop["ttl_s"]):
        raise ValueError("ttl must be 60 s .. the rule's %d s" % prop["ttl_s"])
    kind, target = action_for(prop)
    return {"kind": kind, "target": target, "ttl": str(ttl_s), "reason": provenance(prop)}
