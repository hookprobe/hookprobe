# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/checkpoint.py (ADR 0085 A1.2): the checkpoint is deterministic, any change to the archive or the
chain fails, a missing signature is UNSIGNED (never valid), and, with a real heqk-sign built from
os/build/heqk-sign, a throwaway-key signature verifies and a tampered checkpoint fails. Every key lives in a
temporary directory; nothing is written into the repository."""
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


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cp-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.archive = os.path.join(self.tmp, "archive")
        self.cps = os.path.join(self.tmp, "checkpoints")
        os.makedirs(self.cps)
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

    def build(self, month="2026-12", prev="none", out=None):
        out = out or os.path.join(self.cps, f"{month}.json")
        code, text = run("build", "--month", month, "--archive", self.archive, "--prev", prev, "--out", out)
        self.assertEqual(code, 0, text)
        return out

    def verify(self, path, *extra):
        return run("verify", "--checkpoint", path, "--archive", self.archive, *extra)


class TestBuild(Base):
    def test_deterministic_and_canonical(self):
        a = self.build(out=os.path.join(self.tmp, "a.json"))
        # A different creation order and fresh mtimes give the same bytes.
        other = os.path.join(self.tmp, "archive2")
        shutil.copytree(self.archive, other)
        os.utime(os.path.join(other, "2026-12", T1, "trace.jsonl"), (1, 1))
        b = os.path.join(self.tmp, "b.json")
        self.assertEqual(run("build", "--month", "2026-12", "--archive", other, "--prev", "none", "--out", b)[0], 0)
        with open(a, "rb") as fa, open(b, "rb") as fb:
            da, db = fa.read(), fb.read()
        self.assertEqual(da, db)
        doc = json.loads(da)
        self.assertEqual(da, (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.assertEqual(doc["schema"], "hookprobe.factory.checkpoint/1")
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
        code, text = run("build", "--month", "2026-12", "--archive", self.archive, "--prev", jan,
                         "--out", os.path.join(self.tmp, "x.json"))
        self.assertEqual(code, 2, text)

    def test_unexpected_entries_are_refused_not_skipped(self):
        os.makedirs(os.path.join(self.archive, "2026-12", "not-a-trace"))
        code, text = run("build", "--month", "2026-12", "--archive", self.archive, "--prev", "none",
                         "--out", os.path.join(self.tmp, "x.json"))
        self.assertEqual(code, 2)
        self.assertIn("not a trace id", text)
        shutil.rmtree(os.path.join(self.archive, "2026-12", "not-a-trace"))
        with open(os.path.join(self.archive, "2026-12", T1, "stray.txt"), "w") as f:
            f.write("x")
        code, text = run("build", "--month", "2026-12", "--archive", self.archive, "--prev", "none",
                         "--out", os.path.join(self.tmp, "x.json"))
        self.assertEqual(code, 2)
        self.assertIn("stray.txt", text)

    def test_bad_month(self):
        code, _ = run("build", "--month", "2026-13", "--archive", self.archive, "--prev", "none",
                      "--out", os.path.join(self.tmp, "x.json"))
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
        with open(self.build(), "rb") as f:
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
        self.build("2027-01", out=jan)
        self.assertEqual(run("chain", self.cps)[0], 0)
        self.build("2027-02", prev="none")
        self.assertEqual(run("chain", self.cps)[0], 1)

    def test_month_must_match_file_name(self):
        self.build("2026-12", out=os.path.join(self.cps, "2027-03.json"))
        self.assertEqual(run("chain", self.cps)[0], 1)


def _cargo():
    return shutil.which("cargo")


@unittest.skipUnless(_cargo() or os.environ.get("HEQK_SIGN"), "cargo not available to build heqk-sign")
class TestSignedWithRealHeqkSign(Base):
    """A real heqk-sign (built into a temporary target dir, or $HEQK_SIGN) and a throwaway key in a temp dir."""

    tool = None
    target = None

    @classmethod
    def setUpClass(cls):
        given = os.environ.get("HEQK_SIGN")
        if given:
            cls.tool = given
            return
        cls.target = tempfile.mkdtemp(prefix="cp-heqk-sign-target-")
        env = dict(os.environ, CARGO_TARGET_DIR=cls.target)
        cmd = ["cargo", "build", "--release", "--locked", "-q"]
        if shutil.which("rustup") and subprocess.run(["rustup", "run", "stable", "rustc", "-V"], capture_output=True,
                                                     check=False).returncode == 0:
            cmd.insert(1, "+stable")
        r = subprocess.run(cmd, cwd=CRATE, env=env, capture_output=True, text=True, check=False)
        if r.returncode != 0:
            shutil.rmtree(cls.target, True)
            raise unittest.SkipTest(f"heqk-sign did not build: {r.stderr.strip()[-300:]}")
        cls.tool = os.path.join(cls.target, "release", "heqk-sign")

    @classmethod
    def tearDownClass(cls):
        if cls.target:
            shutil.rmtree(cls.target, True)

    def setUp(self):
        super().setUp()
        self.keys = os.path.join(self.tmp, "offline-keys")      # throwaway, never in the repository
        r = subprocess.run([self.tool, "checkpoint-keygen", self.keys], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.pub = os.path.join(self.tmp, "pub")
        os.makedirs(self.pub)
        for k in cp.PUBKEYS:
            shutil.copy(os.path.join(self.keys, k), self.pub)

    def sign(self, c, keys=None):
        ed, pq = cp.sig_paths(c)
        r = subprocess.run([self.tool, "checkpoint-sign", keys or self.keys, c, ed, pq],
                           capture_output=True, text=True, check=False)
        return r

    def test_signed_checkpoint_verifies_and_tamper_fails(self):
        c = self.build()
        r = self.sign(c)
        self.assertEqual(r.returncode, 0, r.stderr)
        code, text = self.verify(c, "--pubdir", self.pub, "--heqk-sign", self.tool)
        self.assertEqual(code, 0, text)
        self.assertIn("OK", text)
        # The archive changes under a signed checkpoint: the rebuild no longer matches.
        p = os.path.join(self.archive, "2026-12", T1, "files", "a" * 64)
        with open(p, "ab") as f:
            f.write(b"!")
        self.assertEqual(self.verify(c, "--pubdir", self.pub, "--heqk-sign", self.tool)[0], 1)
        with open(p, "rb") as f:
            data = f.read()
        with open(p, "wb") as f:
            f.write(data[:-1])
        # A wholesale replacement (archive and checkpoint rebuilt to agree) keeps the old signatures: they fail.
        with open(os.path.join(self.archive, "2026-12", T2, "trace.jsonl"), "ab") as f:
            f.write(b'{"line":"forged"}\n')
        self.build(out=c)
        code, text = self.verify(c, "--pubdir", self.pub, "--heqk-sign", self.tool)
        self.assertEqual(code, 1, text)
        self.assertIn("neither the Ed25519 nor the SLH-DSA signature verifies", text)

    def test_other_key_fails_and_boot_keydir_refused(self):
        c = self.build()
        self.assertEqual(self.sign(c).returncode, 0)
        other = os.path.join(self.tmp, "other-keys")
        subprocess.run([self.tool, "checkpoint-keygen", other], capture_output=True, check=True)
        self.assertEqual(self.verify(c, "--pubdir", other, "--heqk-sign", self.tool)[0], 1)
        boot = os.path.join(self.tmp, "boot-keys")
        os.makedirs(boot)
        with open(os.path.join(boot, "ed25519.sk"), "wb") as f:
            f.write(b"\0" * 64)
        r = self.sign(c, keys=boot)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("boot", r.stderr)

    def test_missing_tool_is_error_not_ok(self):
        c = self.build()
        self.assertEqual(self.sign(c).returncode, 0)
        code, _ = self.verify(c, "--pubdir", os.path.join(self.tmp, "nowhere"), "--heqk-sign", self.tool)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
