#!/usr/bin/env python3
"""policy-sign — the OPERATOR's signature over POLICY.TXT (ADR 0049 D1).

  policy-sign.py keygen KEYFILE              # new Ed25519 operator key (mode 600, never over a file that is there); prints the public key hex
  policy-sign.py pubkey KEYFILE              # public key hex (-> HEQK_POLICY_PUBKEY for the image factory)
  policy-sign.py sign KEYFILE POLICY.TXT GEN OUT.SIG   # POLICY.TXT = the exact 4096-byte staged file
  policy-sign.py sign-blocklist KEYFILE BLOCK.TXT GEN OUT.SIG   # Shield blocklist (<= 16 MiB; ADR 0052)
  policy-sign.py sign-allowlist KEYFILE ALLOW.TXT GEN OUT.SIG   # Shield allowlist (<= 16 MiB)
  policy-sign.py sign-renewed-block LISTKEY RBLOCK.TXT YYYYMMDDNN OUT.SIG   # BENCH (kernel listkey): a renewed Shield list
  policy-sign.py sign-renewed-allow LISTKEY RALLOW.TXT YYYYMMDDNN OUT.SIG   # its allow list, same number; a key of its own
  policy-sign.py sign-ioc KEYFILE IOC.TXT GEN OUT.SIG           # threat-intel IOC pack (<= 16 MiB)
  policy-sign.py sign-devices KEYFILE DEVICES.TXT GEN OUT.SIG   # per-device policy (<= 16 KiB)
  policy-sign.py sign-wifi KEYFILE WIFI.TXT GEN OUT.SIG         # AP SSID / PSK / channel (<= 1 KiB)
  policy-sign.py sign-rules KEYFILE RULES.BIN GEN OUT.SIG       # compiled rule pack (tools/rulepack.py, <= 64 KiB)
  policy-sign.py sign-oui KEYFILE OUI.TXT GEN OUT.SIG           # IEEE OUI vendor registry (<= 4 MiB; os/build/fpgen/gen_oui.py)
  policy-sign.py sign-wan KEYFILE WAN.TXT GEN OUT.SIG           # WAN mode / VLANs / mgmt_floor (<= 512 B; audit finding 11)
  policy-sign.py check SUBCOMMAND PUBKEY_HEX FILE GEN FILE.SIG   # is this .SIG right? needs the public key only (SUBCOMMAND = the one that signs)
  policy-sign.py enroll-proof OWNERKEY                          # ADR 0058 D3: public_key + proof for POST /api/anchor/enroll
  policy-sign.py rotate OLDKEY NEWKEY GEN [DEVICE_ID]           # ADR 0058 D3: public_key + proof + signature for /api/anchor/rotate
                 (DEVICE_ID = device_id of GET /api/anchor, optional: with it the order names the device, HQROT2)
  policy-sign.py mgmt-sign OWNERKEY --device-id HEX --epoch HEX --seq N
                 --msg confirm|rollback|stage|activate|pack-rollback|factory-reset|rotate|wifi-heal-test|artstore-tamper-test
                 [per-message binding,
                 see mgmt_args: --generation --digest --bundle --arg --type --current-key --new-key]
                                                                # R6 = D: an HQMGMT1 command envelope (312 hex)
  policy-sign.py cond-pair OWNERKEY --device-id HEX --epoch HEX --seq N
                 --change pair --tier 1|3 --worker HEX --egress HEX --valid-until MS --revision N
               | --change policy --remote 0|1 --tiers MASK --fingerprints 0|1 --addresses 0|1
               | --change unpair --tier 1|3 --worker HEX
                                                                # BENCH (kernel kr3): a Conductor change, msg 43

HQMGMT1 envelope (156 B, R6 = D): "HQMGMT1\\0" | version u16 = 1 | msg u16 (20 confirm, 21 rollback, 22 stage,
23 activate, 24 pack-rollback, 25 pack-revert, 32 factory-reset, 33 rotate; 40 wifi-heal-test, 41 artstore-tamper-test, 43 cond-pair = BENCH builds
only) |
device_id[16] | epoch[8] | seq u64 | arg u64 | generation u64 | digest[32] | Ed25519(K_own, "HQMGMT1-SIG" || bytes 0..92),
all little-endian. device_id / epoch / next sequence / generation / digest come from GET /api/config ("envelope")
or the hsh command `owner challenge`; confirm / rollback bind the bundle in force (digest = sha256 of the HQCFG1
bundle file, --bundle computes it). The device verifies with the enrolled owner public key; K_own never leaves you.
POLICY.SIG (512 B): "HQPSIG1\\0" | gen u64 LE | sha256(POLICY.TXT) | Ed25519(key, "HQPOL1"|gen LE|sha256) | 0-pad.
The device verifies it with the operator key compiled into its boot-signed image, before parsing the policy,
and refuses a generation below the image's floor.
BLOCK.SIG / ALLOW.SIG (512 B): "HQBSIG1\\0"/"HQASIG1\\0" | gen u64 LE | len u64 LE | sha256(list) |
Ed25519(key, "HQBLK1"/"HQALW1" | gen | len | sha256) | 0-pad. Distinct tags: a BLOCK signature never verifies as ALLOW. Keep KEYFILE off the device (it is the operator's authority).
"""
import datetime, hashlib, os, struct, sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as ser


def load(path):
    """Plain PKCS#8 PEM, or an encrypted one ("BEGIN ENCRYPTED PRIVATE KEY" — Mission Control's
    passphrase-wrapped backup): the passphrase comes from HQ_KEY_PASSPHRASE or an interactive prompt."""
    data = open(path, "rb").read()
    password = None
    if b"ENCRYPTED PRIVATE KEY" in data:
        pw = os.environ.get("HQ_KEY_PASSPHRASE")
        if pw is None:
            import getpass
            pw = getpass.getpass(f"passphrase for {path}: ")
        password = pw.encode()
    return ser.load_pem_private_key(data, password=password)


def pubhex(k):
    return k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


MGMT_MSG = {"confirm": 20, "rollback": 21, "stage": 22, "activate": 23, "pack-rollback": 24, "factory-reset": 32, "rotate": 33,
            "pack-revert": 25, "wifi-heal-test": 40, "artstore-tamper-test": 41, "wifi-diag": 42,
            "cond-pair": 43}
# BENCH ONLY (kernel feature wifiheal-bench): the `arg` of a wifi-heal-test envelope = the hsh word's op code
HEAL_TEST_OP = {"freeze": 1, "freeze-once": 2, "fwhalt": 3, "clear": 4, "panic": 5, "freeze-dead": 6, "busfaults": 7}
# BENCH ONLY (kernel feature wifi-diag): the `arg` of a wifi-diag envelope = op << 28 | operands (kernel wifidiag::arg_for)
WIFI_DIAG_COUNTRIES = ["DE", "GB", "US"]


def wifi_diag_arg(words):
    """The envelope arg for `wifi diag <op> …` (the words after `wifi diag`); None = a read (no envelope)."""
    h = lambda w: int(w, 16)
    op = words[0] if words else ""
    if op == "csa":
        mode = int(words[3]) if len(words) > 3 else 0
        return 1 << 28 | (mode & 0xF) << 24 | int(words[2]) << 16 | h(words[1])
    if op == "country":
        return 2 << 28 | WIFI_DIAG_COUNTRIES.index(words[1])
    if op == "bounce":
        return 3 << 28 | h(words[1])
    if op == "monitor":
        return 4 << 28 | (int(words[1]) & 1)
    if op == "scan":
        return 5 << 28 | (int(words[2]) & 0xFFF) << 16 | h(words[1])
    if op == "ari" and len(words) == 1:
        return 6 << 28
    if op == "ari-to" and len(words) == 2 and 0 < int(words[1], 16) <= 0xFFFF:
        return 7 << 28 | int(words[1], 16)
    if op == "ari-window" and len(words) == 1:
        return 9 << 28
    if op == "ari-reset" and len(words) == 1:
        return 10 << 28
    if op == "radar" and len(words) == 1:
        return 11 << 28
    if op == "ari-fail" and len(words) == 2 and 1 <= int(words[1]) <= 600:
        return 8 << 28 | int(words[1])
    # G61: `ari-fail <secs> <mhz>` refuses only targets at least that wide (40 / 80), for the width step-down row
    if op == "ari-fail" and len(words) == 3 and 1 <= int(words[1]) <= 600 and int(words[2]) in (40, 80):
        return 8 << 28 | int(words[2]) << 16 | int(words[1])
    return None


# artifact type codes (kernel artstore::Ty; os_image 0xfe) — the `arg` of activate / pack-rollback envelopes
TYPE_CODE = {"shield_block": 0, "shield_allow": 1, "ioc": 2, "rules": 3, "oui": 4, "devices": 5, "wan": 6, "wifi": 7,
             "policy": 8, "config": 9, "os_image": 0xFE}


def fp8(pk):
    """An owner key's fingerprint as rotate envelopes carry it in `arg`: SHA-256(public key)[..8], little-endian."""
    return struct.unpack("<Q", hashlib.sha256(pk).digest()[:8])[0]


# the signed files besides POLICY.TXT: what is signed first, the magic of the .SIG, the largest file
KINDS = {
    "sign-blocklist": (b"HQBLK1", b"HQBSIG1\0", 16 << 20),
    "sign-allowlist": (b"HQALW1", b"HQASIG1\0", 16 << 20),
    "sign-renewed-block": (b"HQLBK1", b"HQLBSG1\0", 16 << 20),
    "sign-renewed-allow": (b"HQLAW1", b"HQLASG1\0", 16 << 20),
    "sign-ioc": (b"HQIOC1", b"HQISIG1\0", 16 << 20),
    "sign-devices": (b"HQDEV1", b"HQDSIG1\0", 16 << 10),
    "sign-wifi": (b"HQWIF1", b"HQWSIG1\0", 1 << 10),
    "sign-rules": (b"HQRUL1", b"HQRSIG1\0", 64 << 10),
    "sign-oui": (b"HQOUI1", b"HQOSIG1\0", 4 << 20),
    "sign-wan": (b"HQWAN1", b"HQNSIG1\0", 512),
}


def parts(sub, body, gen):
    """(the .SIG without its signature and padding, the signed message) for one file."""
    d = hashlib.sha256(body).digest()
    if sub == "sign":
        if len(body) != 4096 or not body.startswith(b"HQPOL1"):
            sys.exit("POLICY.TXT must be the exact 4096-byte staged file starting with HQPOL1")
        meta, (tag, magic) = struct.pack("<Q", gen), (b"HQPOL1", b"HQPSIG1\0")
    else:
        tag, magic, cap = KINDS[sub]
        if len(body) > cap:
            sys.exit(f"file larger than {cap} bytes")
        meta = struct.pack("<QQ", gen, len(body))
    return magic + meta + d, tag + meta + d


def check(sub, pub, body, gen, sig):
    """Why this .SIG does not belong to this file under this key and generation, or None."""
    head, msg = parts(sub, body, gen)
    if len(sig) != 512 or sig[:8] != head[:8] or sig[len(head) + 64:].strip(b"\0"):
        return "this is no signature file of this kind"
    if sig[8:16] != head[8:16]:
        return f"it is for generation {struct.unpack('<Q', sig[8:16])[0]}, not {gen}"
    if sig[:len(head)] != head:
        return "it was made for other contents"
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig[len(head):len(head) + 64], msg)
    except InvalidSignature:
        return "another key signed it, or it is damaged"
    return None


def mgmt_args(rest):
    """--device-id HEX --epoch HEX --seq N --msg NAME, then per message:
       confirm / rollback   --generation N --digest HEX | --bundle FILE      (the bundle in force)
       stage                --arg UPLOAD_ID
       activate             --type NAME --generation N --digest HEX | --file PACK   (as /api/upload/finish reports)
       pack-rollback        --type NAME --generation N                       (the generation it rolls back TO)
       pack-revert          --type wifi --generation N                       (G58: the ACTIVE generation it drops)
       factory-reset        (nothing else)
       rotate               --current-key HEX --new-key HEX --generation N   (public keys; N = rotation generation)
       wifi-heal-test       --arg freeze|freeze-once|freeze-dead|busfaults|fwhalt|clear|panic            (BENCH builds only: wifi heal-test …)
       artstore-tamper-test --type NAME                                      (BENCH builds only: artstore tamper-test …)"""
    kv = {}
    it = iter(rest)
    for k in it:
        if not k.startswith("--"):
            sys.exit(f"unexpected argument {k}")
        kv[k[2:].replace("-", "_")] = next(it, None)
    if kv.get("bundle"):
        kv["digest"] = hashlib.sha256(open(kv.pop("bundle"), "rb").read()).hexdigest()
    msg = kv.get("msg")
    need = {"confirm": ("generation", "digest"), "rollback": ("generation", "digest"), "activate": ("type", "generation"),
            "pack-rollback": ("type", "generation"), "pack-revert": ("type", "generation"), "rotate": ("current_key", "new_key", "generation")}.get(msg, ())
    missing = [n for n in need if kv.get(n) is None]
    if missing:
        sys.exit(f"mgmt-sign --msg {msg}: missing --{' --'.join(m.replace('_', '-') for m in missing)} (see policy-sign.py mgmt-sign)")
    if msg == "artstore-tamper-test" and kv.get("type") is None:
        sys.exit("artstore-tamper-test: --type NAME (the artifact type whose ACTIVE store half is tampered)")
    if msg in ("activate", "pack-rollback", "pack-revert", "artstore-tamper-test"):
        if kv["type"] not in TYPE_CODE:
            sys.exit(f"--type must be one of {', '.join(TYPE_CODE)}")
        kv["arg"] = str(TYPE_CODE[kv["type"]])
    if msg == "activate" and kv.get("digest") is None:
        sys.exit("activate binds the staged content: --digest (as /api/upload/finish reports it)")
    if msg == "wifi-heal-test":
        if kv.get("arg") not in HEAL_TEST_OP:
            sys.exit(f"wifi-heal-test: --arg must be one of {', '.join(HEAL_TEST_OP)}")
        kv["arg"] = str(HEAL_TEST_OP[kv["arg"]])
    if msg == "rotate":
        kv["arg"] = str(fp8(bytes.fromhex(kv["current_key"])))
        kv["digest"] = hashlib.sha256(bytes.fromhex(kv["new_key"])).hexdigest()
    try:
        return dict(device_id=bytes.fromhex(kv["device_id"]), epoch=bytes.fromhex(kv["epoch"]), seq=int(kv["seq"]),
                    msg=kv["msg"], arg=int(kv.get("arg") or "0", 0), generation=int(kv.get("generation") or 0),
                    digest=bytes.fromhex(kv.get("digest") or "00" * 32))
    except (KeyError, TypeError, ValueError) as e:
        sys.exit(f"mgmt-sign: {e!r} (needs --device-id --epoch --seq --msg)")


def mgmt_envelope(k, device_id, epoch, seq, msg, arg=0, generation=0, digest=b"\0" * 32):
    """The HQMGMT1 envelope bytes (156) signed by the owner key k (R6 = D)."""
    if msg not in MGMT_MSG:
        sys.exit(f"--msg must be one of {', '.join(MGMT_MSG)}")
    if len(device_id) != 16 or len(epoch) != 8 or len(digest) != 32:
        sys.exit("device_id is 16 bytes, epoch 8, digest 32 (hex as /api/config 'envelope' shows them)")
    body = (b"HQMGMT1\0" + struct.pack("<HH", 1, MGMT_MSG[msg]) + device_id + epoch
            + struct.pack("<QQQ", seq, arg, generation) + digest)
    assert len(body) == 92
    return body + k.sign(b"HQMGMT1-SIG" + body)


# BENCH ONLY (kernel feature kr3): the Conductor changes of a cond-pair envelope (hal::mgmtabi COND_ARG_*)
COND_ARG = {"pair": 1, "policy": 2, "unpair": 3}
COND_TAG_RECORD = b"hookprobe/conductor/pairing/v1\0"


def cond_change(k, rest):
    """A Conductor change (kernel condsign; ADR 0071 D3): the body the device journals and the envelope binding it
    (msg 43, arg = the change, digest = SHA-256(body)). pair: body = PairingRecord (61 B: tier u8 | worker_pk 32 |
    egress_policy_id 16 | valid_until_ms u64 LE | revision u32 LE) || Ed25519(K_own, TAG_RECORD || record), and
    generation = revision. policy: body = remote | tiers | fingerprints_p1 | addresses_p1. unpair: tier | worker_pk.
    valid_until_ms is the device's boot-relative clock (absolute time is pre-G46)."""
    kv = {}
    it = iter(rest)
    for a in it:
        if not a.startswith("--"):
            sys.exit(f"unexpected argument {a}")
        kv[a[2:].replace("-", "_")] = next(it, None)
    change = kv.pop("change", None)
    if change not in COND_ARG:
        sys.exit(f"cond-pair: --change must be one of {', '.join(COND_ARG)}")
    try:
        if change == "pair":
            tier, worker, egress = int(kv["tier"]), bytes.fromhex(kv["worker"]), bytes.fromhex(kv["egress"])
            if tier not in (1, 3) or len(worker) != 32 or len(egress) != 16:
                sys.exit("cond-pair pair: --tier 1|3, --worker 32-byte hex, --egress 16-byte hex")
            revision = int(kv["revision"])
            record = bytes([tier]) + worker + egress + struct.pack("<QI", int(kv["valid_until"]), revision)
            sig = k.sign(COND_TAG_RECORD + record)
            body, generation, out = record + sig, revision, {"record": record.hex(), "record_sig": sig.hex()}
        elif change == "policy":
            b = [int(kv["remote"]), int(kv["tiers"], 0), int(kv["fingerprints"]), int(kv["addresses"])]
            if any(v not in (0, 1) for v in (b[0], b[2], b[3])) or b[1] & ~0b1110:
                sys.exit("cond-pair policy: --remote/--fingerprints/--addresses 0|1, --tiers a mask of 0b1110")
            body, generation, out = bytes(b), 0, {"policy": bytes(b).hex()}
        else:
            tier, worker = int(kv["tier"]), bytes.fromhex(kv["worker"])
            if tier not in (1, 3) or len(worker) != 32:
                sys.exit("cond-pair unpair: --tier 1|3, --worker 32-byte hex")
            body, generation, out = bytes([tier]) + worker, 0, {"target": (bytes([tier]) + worker).hex()}
        env = mgmt_envelope(k, bytes.fromhex(kv["device_id"]), bytes.fromhex(kv["epoch"]), int(kv["seq"]), "cond-pair",
                            COND_ARG[change], generation, hashlib.sha256(body).digest())
    except (KeyError, TypeError, ValueError) as e:
        sys.exit(f"cond-pair: {e!r} (see policy-sign.py cond-pair)")
    out["envelope"] = env.hex()
    return out


def main():
    a = sys.argv[1:]
    if a[:1] == ["keygen"] and len(a) == 2:
        k = Ed25519PrivateKey.generate()
        try:
            fd = os.open(a[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            sys.exit(f"{a[1]} is there already: a key is never replaced in place")
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        print(pubhex(k))
    elif a[:1] == ["pubkey"] and len(a) == 2:
        print(pubhex(load(a[1])))
    elif a[:1] == ["sign"] and len(a) == 5:
        k, pol, gen, out = load(a[1]), open(a[2], "rb").read(), int(a[3]), a[4]
        head, msg = parts("sign", pol, gen)
        open(out, "wb").write((head + k.sign(msg)).ljust(512, b"\0"))
        print(f"POLICY.SIG written (generation {gen})")
    elif len(a) == 5 and a[0] in KINDS:
        k, body, gen, out = load(a[1]), open(a[2], "rb").read(), int(a[3]), a[4]
        if a[0].startswith("sign-renewed"):
            try:
                ok = 2026 <= datetime.datetime.strptime(a[3][:8], "%Y%m%d").year <= 2099 and len(a[3]) == 10 and int(a[3][8:]) > 0
            except ValueError:
                ok = False
            if not ok:
                sys.exit("the number of a renewed list is its day and a counter from 01, YYYYMMDDNN")
        head, msg = parts(a[0], body, gen)
        open(out, "wb").write((head + k.sign(msg)).ljust(512, b"\0"))
        print(f"{a[0][5:].upper()} signature written (generation {gen}, {len(body)} bytes)")
    elif a[:1] == ["check"] and len(a) == 6 and (a[1] == "sign" or a[1] in KINDS):
        why = check(a[1], bytes.fromhex(a[2]), open(a[3], "rb").read(), int(a[4]), open(a[5], "rb").read())
        if why:
            sys.exit(f"{a[5]}: {why}")
    elif a[:1] == ["enroll-proof"] and len(a) == 2:
        k = load(a[1])
        pk = bytes.fromhex(pubhex(k))
        print(f"public_key={pk.hex()}\nproof={k.sign(b'HQENR1' + pk).hex()}")
    elif a[:1] == ["rotate"] and len(a) == 5:
        old, new, gen, dev = load(a[1]), load(a[2]), int(a[3]), bytes.fromhex(a[4])
        if len(dev) != 16:
            sys.exit("DEVICE_ID: 32 hex digits, as GET /api/anchor shows it")
        pk = bytes.fromhex(pubhex(new))
        order = b"HQROT2" + dev + bytes.fromhex(pubhex(old)) + pk + struct.pack("<Q", gen)
        print(f"public_key={pk.hex()}\nproof={new.sign(order).hex()}\ngeneration={gen}\nsignature={old.sign(order).hex()}")
    elif a[:1] == ["rotate"] and len(a) == 4:
        old, new, gen = load(a[1]), load(a[2]), int(a[3])
        pk = bytes.fromhex(pubhex(new))
        print(f"public_key={pk.hex()}\nproof={new.sign(b'HQENR1' + pk).hex()}\ngeneration={gen}\nsignature={old.sign(b'HQROT1' + pk + struct.pack('<Q', gen)).hex()}")
    elif a[:1] == ["cond-pair"] and len(a) >= 2:
        for name, v in cond_change(load(a[1]), a[2:]).items():
            print(f"{name}={v}")
    elif a[:1] == ["mgmt-sign"] and len(a) >= 2:
        print(mgmt_envelope(load(a[1]), **mgmt_args(a[2:])).hex())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
