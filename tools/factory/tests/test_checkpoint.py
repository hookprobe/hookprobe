# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/checkpoint.py (ADR 0085 A1.2): the checkpoint is deterministic, any change to the archive or the
chain fails, a missing signature is UNSIGNED (never valid), and, with a real heqk-sign built from
os/build/heqk-sign, a throwaway-key signature verifies and a tampered checkpoint fails. Every key lives in a
temporary directory; nothing is written into the repository. The classes are named for the six hardening checks of
2026-12-16: Determinism, Binding, KeyIdentity, Rotation (with the real signer), NoSilentOverwrite, ExitCodes."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
_spec = importlib.util.spec_from_file_location("factory_checkpoint", os.path.join(FACTORY, "checkpoint.py"))
cp = importlib.util.module_from_spec(_spec)
sys.modules["factory_checkpoint"] = cp
_spec.loader.exec_module(cp)
tr = cp._load_trace()

TRACE_0002 = os.path.join(ROOT, "docs", "factory", "traces", "0002-issue-2404.jsonl")
CRATE = os.path.join(ROOT, "os", "build", "heqk-sign")
T1 = "trc_" + "1" * 32
T2 = "trc_" + "2" * 32


def run(*argv) -> tuple:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cp.main(list(argv))
    return code, out.getvalue() + err.getvalue()


def sha(path: str) -> str:
    with open(path, "rb") as f:
        return "sha256:" + hashlib.sha256(f.read()).hexdigest()


def fake_key(pubdir: str, seed: bytes) -> str:
    """Public-key-shaped bytes (no signer needed) installed as <pubdir>/<key id>/; returns the id."""
    tmp = os.path.join(pubdir, "incoming")
    os.makedirs(tmp)
    for i, name in enumerate(cp.PUBKEYS):
        with open(os.path.join(tmp, name), "wb") as f:
            f.write(hashlib.sha256(seed + bytes([i])).digest())
    kid = cp.key_id_of(tmp)
    os.rename(tmp, os.path.join(pubdir, kid))
    return kid


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cp-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.archive = os.path.join(self.tmp, "archive")
        self.cps = os.path.join(self.tmp, "checkpoints")
        os.makedirs(self.cps)
        self.pub = os.path.join(self.cps, "keys")
        os.makedirs(self.pub)
        self.kid = fake_key(self.pub, b"key A")
        with open(TRACE_0002, "rb") as f:
            real = f.read()
        self.add_trace("2026-12", T1, real, {"a" * 64: b"a patch", "b" * 64: b"a prompt"})
        self.add_trace("2026-12", T2, b'{"line":1}\n{"line":2}\n', {}, append=b'{"human.merged":1}\n')
        self.add_trace("2027-01", "trc_" + "3" * 32, b'{"line":3}\n', {"c" * 64: b"x"})

    def add_trace(self, month, tid, trace, files, append=None):
        d = os.path.join(self.archive, month, tid)
        os.makedirs(os.path.join(d, "files"), exist_ok=True)
        with open(os.path.join(d, "trace.jsonl"), "wb") as f:
            f.write(trace)
        for name, data in files.items():
            with open(os.path.join(d, "files", name), "wb") as f:
                f.write(data)
        if append is not None:
            with open(os.path.join(d, "append.jsonl"), "wb") as f:
                f.write(append)
        return d

    def build_args(self, month="2026-12", prev="none", out=None, kid=None, archive=None):
        out = out or os.path.join(self.cps, f"{month}.json")
        return ["build", "--month", month, "--archive", archive or self.archive, "--prev", prev, "--out", out,
                "--key-id", self.kid if kid is None else kid, "--pubdir", self.pub]

    def build(self, month="2026-12", prev="none", out=None, kid=None, force=False):
        out = out or os.path.join(self.cps, f"{month}.json")
        code, text = run(*self.build_args(month, prev, out, kid), *(["--force"] if force else []))
        self.assertEqual(code, 0, text)
        return out

    def verify(self, path, *extra):
        if "--pubdir" not in extra:
            extra = extra + ("--pubdir", self.pub)
        return run("verify", "--checkpoint", path, "--archive", self.archive, *extra)


class TestBuild(Base):
    def test_deterministic_and_canonical(self):
        a = self.build(out=os.path.join(self.tmp, "a.json"))
        # A different creation order and fresh mtimes give the same bytes.
        other = os.path.join(self.tmp, "archive2")
        shutil.copytree(self.archive, other)
        os.utime(os.path.join(other, "2026-12", T1, "trace.jsonl"), (1, 1))
        b = os.path.join(self.tmp, "b.json")
        self.assertEqual(run(*self.build_args(out=b, archive=other))[0], 0)
        with open(a, "rb") as fa, open(b, "rb") as fb:
            da, db = fa.read(), fb.read()
        self.assertEqual(da, db)
        doc = json.loads(da)
        self.assertEqual(da, (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.assertEqual(doc["schema"], "hookprobe.factory.checkpoint/2")
        self.assertEqual(doc["month"], "2026-12")
        self.assertIsNone(doc["prev"])
        self.assertEqual([t["trace_id"] for t in doc["traces"]], [T1, T2])
        t1 = doc["traces"][0]
        self.assertEqual(t1["head"], tr.head_digest(tr.read_lines(TRACE_0002)))
        self.assertEqual(t1["trace_sha256"], sha(TRACE_0002))
        self.assertEqual(sorted(t1["files"]), ["a" * 64, "b" * 64])
        self.assertEqual(t1["files"]["a" * 64], "sha256:" + hashlib.sha256(b"a patch").hexdigest())
        self.assertIsNone(t1["append_sha256"])
        self.assertEqual(doc["traces"][1]["append_sha256"],
                         "sha256:" + hashlib.sha256(b'{"human.merged":1}\n').hexdigest())

    def test_prev_is_the_sha_of_the_previous_file(self):
        dec = self.build("2026-12")
        jan = self.build("2027-01", prev=dec)
        with open(jan) as f:
            self.assertEqual(json.load(f)["prev"], sha(dec))
        # A previous checkpoint that is not earlier is refused.
        code, text = run(*self.build_args(prev=jan, out=os.path.join(self.tmp, "x.json")))
        self.assertEqual(code, 2, text)

    def test_unexpected_entries_are_refused_not_skipped(self):
        os.makedirs(os.path.join(self.archive, "2026-12", "not-a-trace"))
        code, text = run(*self.build_args(out=os.path.join(self.tmp, "x.json")))
        self.assertEqual(code, 2)
        self.assertIn("not a trace id", text)
        shutil.rmtree(os.path.join(self.archive, "2026-12", "not-a-trace"))
        with open(os.path.join(self.archive, "2026-12", T1, "stray.txt"), "w") as f:
            f.write("x")
        code, text = run(*self.build_args(out=os.path.join(self.tmp, "x.json")))
        self.assertEqual(code, 2)
        self.assertIn("stray.txt", text)

    def test_bad_month(self):
        code, _ = run(*self.build_args(month="2026-13", out=os.path.join(self.tmp, "x.json")))
        self.assertEqual(code, 2)


class TestVerify(Base):
    def test_missing_signature_is_unsigned_exit_3(self):
        c = self.build()
        code, text = self.verify(c)
        self.assertEqual(code, 3, text)
        self.assertIn("UNSIGNED", text)
        self.assertNotIn("OK", text)

    def test_half_signed_is_fail(self):
        c = self.build()
        with open(os.path.join(self.cps, "2026-12.ed.sig"), "wb") as f:
            f.write(b"\0" * 64)
        code, text = self.verify(c)
        self.assertEqual(code, 1, text)

    def test_one_changed_archived_byte_fails(self):
        c = self.build()
        for rel in (os.path.join(T1, "trace.jsonl"), os.path.join(T1, "files", "a" * 64),
                    os.path.join(T2, "append.jsonl")):
            p = os.path.join(self.archive, "2026-12", rel)
            with open(p, "rb") as f:
                orig = f.read()
            with open(p, "wb") as f:
                f.write(bytes([orig[0] ^ 1]) + orig[1:])
            code, text = self.verify(c)
            self.assertEqual(code, 1, f"{rel}: {text}")
            self.assertIn("FAIL", text)
            with open(p, "wb") as f:
                f.write(orig)
        self.assertEqual(self.verify(c)[0], 3)

    def test_removed_or_added_trace_or_file_fails(self):
        c = self.build()
        shutil.rmtree(os.path.join(self.archive, "2026-12", T2))
        code, text = self.verify(c)
        self.assertEqual(code, 1)
        self.assertIn(f"trace {T2}: in the checkpoint, missing from the archive", text)
        self.add_trace("2026-12", T2, b'{"line":1}\n{"line":2}\n', {}, append=b'{"human.merged":1}\n')
        self.assertEqual(self.verify(c)[0], 3)
        os.remove(os.path.join(self.archive, "2026-12", T1, "files", "b" * 64))
        self.assertEqual(self.verify(c)[0], 1)

    def test_edited_checkpoint_fails(self):
        c = self.build()
        with open(c, "rb") as f:
            doc = json.loads(f.read())
        doc["traces"][0]["head"] = "sha256:" + "0" * 64
        with open(c, "wb") as f:
            f.write(cp.encode(doc))
        self.assertEqual(self.verify(c)[0], 1)
        # A non-canonical rewrite of the right content fails too (byte for byte).
        with open(self.build(out=os.path.join(self.tmp, "fresh.json")), "rb") as f:
            doc = json.loads(f.read())
        with open(c, "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        self.assertEqual(self.verify(c)[0], 1)


class TestChain(Base):
    def test_chain_ok_and_broken(self):
        dec = self.build("2026-12")
        jan = self.build("2027-01", prev=dec)
        self.assertEqual(run("chain", self.cps)[0], 0)
        # Rewriting the earlier checkpoint (even validly for its archive) breaks the next link.
        with open(dec, "ab") as f:
            f.write(b" ")
        code, text = run("chain", self.cps)
        self.assertEqual(code, 1)
        self.assertIn("2027-01.json: prev", text)
        # A first checkpoint with a prev, or a later one without, fails.
        os.remove(dec)
        self.assertEqual(run("chain", self.cps)[0], 1)
        self.build("2027-01", out=jan, force=True)
        self.assertEqual(run("chain", self.cps)[0], 0)
        self.build("2027-02", prev="none")
        self.assertEqual(run("chain", self.cps)[0], 1)

    def test_month_must_match_file_name(self):
        self.build("2026-12", out=os.path.join(self.cps, "2027-03.json"))
        self.assertEqual(run("chain", self.cps)[0], 1)
        # and verify refuses it too (check 2: a checkpoint copied to another month's name)
        code, text = self.verify(os.path.join(self.cps, "2027-03.json"))
        self.assertEqual(code, 1, text)
        self.assertIn("named for 2027-03", text)


def fake_sign(c):
    """Signature-shaped files beside c (they verify nothing): to reach the key and signer checks without a signer."""
    ed, pq = cp.sig_paths(c)
    for path, n in ((ed, 64), (pq, 7856)):
        with open(path, "wb") as f:
            f.write(b"\0" * n)


# ---------------------------------------------------------------- check 1: determinism
class Determinism(Base):
    def test_same_month_same_bytes_whatever_the_host(self):
        a = self.build(out=os.path.join(self.tmp, "a.json"))
        # Another absolute path, the entries created in the reverse order, other mtimes, another time zone.
        other = os.path.join(self.tmp, "elsewhere", "deeper", "archive")
        for month in sorted(os.listdir(self.archive), reverse=True):
            for tid in sorted(os.listdir(os.path.join(self.archive, month)), reverse=True):
                shutil.copytree(os.path.join(self.archive, month, tid), os.path.join(other, month, tid))
        os.utime(os.path.join(other, "2026-12", T2, "trace.jsonl"), (2, 2))
        old_tz = os.environ.get("TZ")
        os.environ["TZ"] = "Pacific/Kiritimati"
        try:
            b = os.path.join(self.tmp, "b.json")
            self.assertEqual(run(*self.build_args(out=b, archive=other))[0], 0)
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
        with open(a, "rb") as fa, open(b, "rb") as fb:
            da, db = fa.read(), fb.read()
        self.assertEqual(da, db)
        # Nothing of the host in the signed bytes: no absolute path, no time, no random field.
        self.assertNotIn(self.tmp.encode(), da)
        doc = json.loads(da)
        self.assertEqual(set(doc), {"schema", "repository", "month", "key_id", "prev", "traces", "month_files"})
        for t in doc["traces"]:
            self.assertEqual(set(t), {"trace_id", "path", "head", "trace_sha256", "files", "append_sha256"})
            self.assertEqual(t["path"], "2026-12/" + t["trace_id"])
        # Canonical form: what encode() gives for the parsed document, byte for byte; ASCII; one newline.
        self.assertEqual(da, cp.encode(doc))
        self.assertTrue(da.endswith(b"}\n") and da.count(b"\n") == 1)

    def test_nested_files_use_forward_slashes(self):
        d = os.path.join(self.archive, "2026-12", T1, "files", "sub")
        os.makedirs(d)
        with open(os.path.join(d, "x"), "wb") as f:
            f.write(b"x")
        doc = cp.build_doc("2026-12", self.archive, None, self.kid)
        self.assertIn("sub/x", doc["traces"][0]["files"])

    def test_non_ascii_names_are_refused(self):
        # A name a file system might store NFC or NFD would make the bytes host-dependent.
        with open(os.path.join(self.archive, "2026-12", "index-\u00e9.jsonl"), "wb") as f:
            f.write(b"x")
        code, text = run(*self.build_args(out=os.path.join(self.tmp, "x.json")))
        self.assertEqual(code, 2, text)
        self.assertIn("ASCII", text)


# ---------------------------------------------------------------- check 2: what the signed bytes bind
class Binding(Base):
    def test_the_payload_names_everything(self):
        dec = self.build("2026-12")
        jan = self.build("2027-01", prev=dec)
        with open(os.path.join(self.archive, "2026-12", "index-2026-12-21.jsonl"), "wb") as f:
            f.write(b'{"entry":"x"}\n')
        with open(jan) as f:
            doc = json.load(f)
        self.assertEqual(doc["month"], "2027-01")
        self.assertEqual(doc["repository"], "hookprobe/hookprobe")
        self.assertEqual(doc["key_id"], self.kid)
        self.assertEqual(doc["prev"], sha(dec))
        dec2 = cp.build_doc("2026-12", self.archive, None, self.kid)
        self.assertEqual(dec2["month_files"], {"index-2026-12-21.jsonl":
                                               "sha256:" + hashlib.sha256(b'{"entry":"x"}\n').hexdigest()})
        self.assertEqual([(t["path"], t["head"] is not None) for t in dec2["traces"]],
                         [(f"2026-12/{T1}", True), (f"2026-12/{T2}", True)])

    def test_index_file_added_edited_or_removed_fails(self):
        idx = os.path.join(self.archive, "2026-12", "index-2026-12-21.jsonl")
        with open(idx, "wb") as f:
            f.write(b"a\n")
        c = self.build()
        with open(idx, "wb") as f:
            f.write(b"b\n")
        self.assertEqual(self.verify(c)[0], 1)
        os.remove(idx)
        self.assertEqual(self.verify(c)[0], 1)
        with open(idx, "wb") as f:
            f.write(b"a\n")
        self.assertEqual(self.verify(c)[0], 3)
        with open(os.path.join(self.archive, "2026-12", "index-2026-12-28.jsonl"), "wb") as f:
            f.write(b"a\n")
        self.assertEqual(self.verify(c)[0], 1)

    def test_trace_moved_to_another_month_or_id_fails(self):
        dec = self.build("2026-12")
        jan = self.build("2027-01", prev=dec)
        shutil.move(os.path.join(self.archive, "2026-12", T2), os.path.join(self.archive, "2027-01", T2))
        self.assertEqual(self.verify(dec)[0], 1)
        self.assertEqual(self.verify(jan)[0], 1)
        shutil.move(os.path.join(self.archive, "2027-01", T2), os.path.join(self.archive, "2026-12", T2))
        self.assertEqual(self.verify(dec)[0], 3)
        other = "trc_" + "9" * 32
        shutil.move(os.path.join(self.archive, "2026-12", T2), os.path.join(self.archive, "2026-12", other))
        code, text = self.verify(dec)
        self.assertEqual(code, 1, text)
        self.assertIn(f"trace {T2}: in the checkpoint, missing from the archive", text)

    def test_copied_to_another_month_fails(self):
        dec = self.build("2026-12")
        fake_sign(dec)
        jan = os.path.join(self.cps, "2027-01.json")
        shutil.copy(dec, jan)
        for src, dst in zip(cp.sig_paths(dec), cp.sig_paths(jan)):
            shutil.copy(src, dst)
        code, text = self.verify(jan)
        self.assertEqual(code, 1, text)
        self.assertIn("named for 2027-01", text)

    def test_another_repository_fails(self):
        c = self.build()
        code, text = self.verify(c, "--repo", "someone/fork")
        self.assertEqual(code, 1, text)
        self.assertIn("someone/fork", text)
        fork = os.path.join(self.tmp, "2026-12.json")
        self.assertEqual(run(*self.build_args(out=fork), "--repo", "someone/fork")[0], 0)
        self.assertEqual(self.verify(fork)[0], 1)


# ---------------------------------------------------------------- check 3: key identity and space
class KeyIdentity(Base):
    def test_key_id_is_the_digest_of_both_public_keys(self):
        kdir = os.path.join(self.pub, self.kid)
        with open(os.path.join(kdir, "checkpoint_ed.pk"), "rb") as f:
            ed = f.read()
        with open(os.path.join(kdir, "checkpoint_slh.pk"), "rb") as f:
            slh = f.read()
        self.assertEqual(self.kid, hashlib.sha256(b"hookprobe.factory.checkpoint-key/1\0" + ed + slh).hexdigest())
        # Each key changes the id; the two keys swapped is another id (fixed order, fixed lengths).
        ids = {self.kid}
        for i, (e, s_) in enumerate(((ed[:-1] + bytes([ed[-1] ^ 1]), slh), (ed, slh[:-1] + bytes([slh[-1] ^ 1])),
                                     (slh, ed))):
            d = os.path.join(self.tmp, f"k{i}")
            os.makedirs(d)
            with open(os.path.join(d, "checkpoint_ed.pk"), "wb") as f:
                f.write(e)
            with open(os.path.join(d, "checkpoint_slh.pk"), "wb") as f:
                f.write(s_)
            ids.add(cp.key_id_of(d))
        self.assertEqual(len(ids), 4)
        self.assertNotEqual(fake_key(self.pub, b"key B"), self.kid)
        # A key of the wrong length is no key.
        with open(os.path.join(self.tmp, "k0", "checkpoint_ed.pk"), "ab") as f:
            f.write(b"x")
        self.assertEqual(run("key-id", os.path.join(self.tmp, "k0"))[0], 2)
        code, text = run("key-id", kdir)
        self.assertEqual((code, text.strip()), (0, self.kid))

    def test_build_refuses_an_unknown_or_malformed_key(self):
        for kid in ("f" * 64, "F" * 64, "abc", ""):
            code, text = run(*self.build_args(out=os.path.join(self.tmp, "x.json"), kid=kid))
            self.assertEqual(code, 2, f"{kid!r}: {text}")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "x.json")))

    def test_verify_takes_the_named_key_and_refuses_an_unknown_one(self):
        c = self.build()
        fake_sign(c)
        # Known key, no signer: past the key checks, then "cannot verify here" (2).
        self.assertEqual(self.verify(c, "--heqk-sign", os.path.join(self.tmp, "none"))[0], 2)
        shutil.rmtree(os.path.join(self.pub, self.kid))
        code, text = self.verify(c, "--heqk-sign", os.path.join(self.tmp, "none"))
        self.assertEqual(code, 1, text)
        self.assertIn("not one of the keys", text)

    def test_a_key_directory_must_hash_to_its_name(self):
        c = self.build()
        fake_sign(c)
        with open(os.path.join(self.pub, self.kid, "checkpoint_ed.pk"), "wb") as f:
            f.write(b"\1" * 32)                                  # an attacker's key under the trusted id
        code, text = self.verify(c, "--heqk-sign", os.path.join(self.tmp, "none"))
        self.assertEqual(code, 1, text)
        self.assertIn("have the id", text)


# ---------------------------------------------------------------- check 4 (without a signer): revocation list
class Revocation(Base):
    def revoke(self, kid, month):
        with open(os.path.join(self.pub, "revoked.json"), "w") as f:
            json.dump({"revoked": [{"key_id": kid, "from_month": month, "reason": "test"}]}, f)

    def test_revoked_from_a_month_on(self):
        c = self.build()
        fake_sign(c)
        none = os.path.join(self.tmp, "none")
        self.revoke(self.kid, "2027-01")                       # later: December's key checks pass
        self.assertEqual(self.verify(c, "--heqk-sign", none)[0], 2)
        self.revoke(self.kid, "2026-12")
        code, text = self.verify(c, "--heqk-sign", none)
        self.assertEqual(code, 1, text)
        self.assertIn("revoked from 2026-12", text)
        code, text = run(*self.build_args(month="2027-01", prev=c))
        self.assertEqual(code, 2, text)                         # and no new checkpoint names a revoked key

    def test_an_unreadable_revocation_list_is_an_error_not_empty(self):
        c = self.build()
        fake_sign(c)
        with open(os.path.join(self.pub, "revoked.json"), "w") as f:
            f.write("{not json")
        self.assertEqual(self.verify(c, "--heqk-sign", os.path.join(self.tmp, "none"))[0], 2)


# ---------------------------------------------------------------- check 5: no silent overwrite
class NoSilentOverwrite(Base):
    def test_existing_checkpoint(self):
        c = self.build()
        with open(c, "rb") as f:
            first = f.read()
        # The same bytes: nothing written, nothing refused.
        code, text = run(*self.build_args())
        self.assertEqual(code, 0, text)
        self.assertIn("unchanged", text)
        # Different bytes: refused without --force.
        with open(os.path.join(self.archive, "2026-12", "index-2026-12-21.jsonl"), "wb") as f:
            f.write(b"x\n")
        code, text = run(*self.build_args())
        self.assertEqual(code, 2, text)
        with open(c, "rb") as f:
            self.assertEqual(f.read(), first)
        # Signed: refused even with --force; the signed file is untouched.
        fake_sign(c)
        code, text = run(*self.build_args(), "--force")
        self.assertEqual(code, 2, text)
        self.assertIn("never replaced", text)
        with open(c, "rb") as f:
            self.assertEqual(f.read(), first)
        # Unsigned and --force: replaced, and the old digest is printed.
        for p in cp.sig_paths(c):
            os.remove(p)
        code, text = run(*self.build_args(), "--force")
        self.assertEqual(code, 0, text)
        self.assertIn("replacing", text)
        self.assertIn(hashlib.sha256(first).hexdigest(), text)
        with open(c, "rb") as f:
            self.assertNotEqual(f.read(), first)
        self.assertFalse(os.path.exists(c + ".tmp"))
    # archive collect/decisions/install never write into a checkpointed month:
    # tests/test_archive.py Checkpoint.test_a_checkpointed_month_is_never_changed.


# ---------------------------------------------------------------- check 6: exit codes liveness.py reads
class ExitCodes(Base):
    def test_codes(self):
        self.assertEqual((cp.OK, cp.FAIL, cp.ERROR, cp.UNSIGNED), (0, 1, 2, 3))
        c = self.build()
        self.assertEqual(self.verify(c)[0], 3)                                       # unsigned
        fake_sign(c)
        none = os.path.join(self.tmp, "none")
        self.assertEqual(self.verify(c, "--heqk-sign", none)[0], 2)                  # no signer here
        self.assertEqual(self.verify(c, "--pubdir", none)[0], 2)                      # no key directory here
        old = os.path.join(self.cps, "2026-11.json")
        with open(old, "wb") as f:
            f.write(cp.encode({"schema": "hookprobe.factory.checkpoint/1", "month": "2026-11", "prev": None,
                               "traces": [], "month_files": {}}))
        self.assertEqual(self.verify(old)[0], 1)                                      # an unknown schema: FAIL

    def test_liveness_runs_it_and_reads_unsigned(self):
        spec = importlib.util.spec_from_file_location("factory_liveness", os.path.join(FACTORY, "liveness.py"))
        lv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lv)
        c = self.build()
        rc, text = lv._verify_checkpoint(c, self.archive)
        self.assertEqual(rc, 3, text)
        self.assertIn("UNSIGNED", text)


# Opt-in: $HEQK_SIGN names a built heqk-sign. g1 builds it and sets it ("checkpoints against a real heqk-sign");
# g0 never builds Rust (it runs in every factory run's gate job).
@unittest.skipUnless(os.environ.get("HEQK_SIGN"), "set HEQK_SIGN to a built heqk-sign (g1 does)")
class TestSignedWithRealHeqkSign(Base):
    """A real heqk-sign ($HEQK_SIGN) and throwaway keys in a temp dir; only their public halves are installed."""

    tool = None

    @classmethod
    def setUpClass(cls):
        given = os.environ.get("HEQK_SIGN")
        if not (given and os.path.isfile(given) and os.access(given, os.X_OK)):
            raise AssertionError(f"HEQK_SIGN={given!r} is not an executable heqk-sign")   # set but wrong: fail
        cls.tool = given

    def keygen(self, name):
        """A throwaway key pair under the temp dir (never the repository); its public keys go to pub/<id>/."""
        keys = os.path.join(self.tmp, "offline", name)
        r = subprocess.run([self.tool, "checkpoint-keygen", keys], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        kid = cp.key_id_of(keys)
        os.makedirs(os.path.join(self.pub, kid))
        for k in cp.PUBKEYS:
            shutil.copy(os.path.join(keys, k), os.path.join(self.pub, kid))
        return keys, kid

    def setUp(self):
        super().setUp()
        self.keys, self.kid = self.keygen("a")

    def sign(self, c, keys=None):
        ed, pq = cp.sig_paths(c)
        return subprocess.run([self.tool, "checkpoint-sign", keys or self.keys, c, ed, pq],
                              capture_output=True, text=True, check=False)

    def v(self, c):
        return self.verify(c, "--heqk-sign", self.tool)

    def test_signed_checkpoint_verifies_and_tamper_fails(self):
        c = self.build()
        r = self.sign(c)
        self.assertEqual(r.returncode, 0, r.stderr)
        code, text = self.v(c)
        self.assertEqual(code, 0, text)
        self.assertIn("OK", text)
        # The archive changes under a signed checkpoint: the rebuild no longer matches.
        p = os.path.join(self.archive, "2026-12", T1, "files", "a" * 64)
        with open(p, "ab") as f:
            f.write(b"!")
        self.assertEqual(self.v(c)[0], 1)
        with open(p, "rb") as f:
            data = f.read()
        with open(p, "wb") as f:
            f.write(data[:-1])
        # A wholesale replacement (archive and checkpoint rebuilt to agree) keeps the old signatures: they fail.
        with open(os.path.join(self.archive, "2026-12", T2, "trace.jsonl"), "ab") as f:
            f.write(b'{"line":"forged"}\n')
        with open(c, "wb") as f:
            f.write(cp.encode(cp.build_doc("2026-12", self.archive, None, self.kid)))
        code, text = self.v(c)
        self.assertEqual(code, 1, text)
        self.assertIn("neither the Ed25519 nor the SLH-DSA signature verifies", text)

    def test_a_signature_by_another_key_than_the_one_named_fails(self):
        keys_b, kid_b = self.keygen("b")
        c = self.build()                        # names key a
        self.assertEqual(self.sign(c, keys_b).returncode, 0)
        self.assertEqual(self.v(c)[0], 1)
        # Rewriting the named key id to b changes the signed bytes: the signature by b no longer covers them.
        with open(c, "rb") as f:
            doc = json.loads(f.read())
        doc["key_id"] = kid_b
        with open(c, "wb") as f:
            f.write(cp.encode(doc))
        self.assertEqual(self.v(c)[0], 1)
        # And a signature by a key the repository does not hold fails whatever it names.
        keys_x = os.path.join(self.tmp, "offline", "x")
        subprocess.run([self.tool, "checkpoint-keygen", keys_x], capture_output=True, check=True)
        c2 = self.build(out=os.path.join(self.tmp, "2026-12.json"))
        self.assertEqual(self.sign(c2, keys_x).returncode, 0)
        self.assertEqual(self.v(c2)[0], 1)

    def test_boot_keydir_refused(self):
        c = self.build()
        boot = os.path.join(self.tmp, "boot-keys")
        os.makedirs(boot)
        with open(os.path.join(boot, "ed25519.sk"), "wb") as f:
            f.write(b"\0" * 64)
        r = self.sign(c, keys=boot)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("boot", r.stderr)

    def test_rotation_and_revocation(self):
        dec = self.build("2026-12")
        self.assertEqual(self.sign(dec).returncode, 0)
        keys_b, kid_b = self.keygen("b")         # the new key signs the next month
        jan = self.build("2027-01", prev=dec, kid=kid_b)
        self.assertEqual(self.sign(jan, keys_b).returncode, 0)
        self.assertEqual(self.v(dec)[0], 0)      # the old key is kept: the old checkpoint still verifies
        self.assertEqual(self.v(jan)[0], 0)
        self.assertEqual(run("chain", self.cps)[0], 0)
        # Revoke a from January on: December stands, a January signed by a is refused.
        with open(os.path.join(self.pub, "revoked.json"), "w") as f:
            json.dump({"revoked": [{"key_id": self.kid, "from_month": "2027-01", "reason": "rotated"}]}, f)
        self.assertEqual(self.v(dec)[0], 0)
        os.remove(jan)
        for p in cp.sig_paths(jan):
            os.remove(p)
        doc = cp.build_doc("2027-01", self.archive, sha(dec), self.kid)
        with open(jan, "wb") as f:
            f.write(cp.encode(doc))
        self.assertEqual(self.sign(jan).returncode, 0)
        code, text = self.v(jan)
        self.assertEqual(code, 1, text)
        self.assertIn("revoked", text)

    def test_missing_key_directory_is_error_not_ok(self):
        c = self.build()
        self.assertEqual(self.sign(c).returncode, 0)
        code, _ = self.verify(c, "--pubdir", os.path.join(self.tmp, "nowhere"), "--heqk-sign", self.tool)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
