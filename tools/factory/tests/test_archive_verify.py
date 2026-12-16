"""archive.py verify: the installed archive checked end to end (traces valid, files match their digests, index
lines are JSON, append.jsonl beside a trace, only installed-layout paths)."""
import glob
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [FACTORY]
import archive  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(FACTORY))
TRACE = sorted(glob.glob(os.path.join(ROOT, "docs", "factory", "traces", "0008-*.jsonl")))[0]
TID = "trc_" + "a" * 32


class Verify(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        run = os.path.join(self.d, "2026-12", TID)
        os.makedirs(os.path.join(run, "files"))
        shutil.copy(TRACE, os.path.join(run, "trace.jsonl"))
        self.blob = b"evidence bytes\n"
        self.fpath = os.path.join(run, "files", hashlib.sha256(self.blob).hexdigest())
        with open(self.fpath, "wb") as f:
            f.write(self.blob)
        with open(os.path.join(self.d, "2026-12", "index-2026-12-15.jsonl"), "w") as f:
            f.write(json.dumps({"entry": "run", "trace_id": TID}) + "\n")

    def test_an_intact_archive_passes(self):
        probs, n = archive.verify(self.d)
        self.assertEqual(probs, [])
        self.assertEqual((n["traces"], n["files"], n["index_lines"]), (1, 1, 1))

    def test_a_file_whose_bytes_changed_fails(self):
        with open(self.fpath, "ab") as f:
            f.write(b"x")
        self.assertTrue(any("do not match its name" in p for p in archive.verify(self.d)[0]))

    def test_an_edited_trace_fails(self):
        p = os.path.join(self.d, "2026-12", TID, "trace.jsonl")
        lines = open(p, encoding="utf-8").read().splitlines()
        ev = json.loads(lines[1])
        ev["op"]["status"] = "error" if ev["op"].get("status") != "error" else "ok"
        lines[1] = json.dumps(ev)
        open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        self.assertTrue(archive.verify(self.d)[0])

    def test_a_collection_style_index_or_stray_file_fails(self):
        open(os.path.join(self.d, "index.jsonl"), "w").write("{}\n")
        open(os.path.join(self.d, "2026-12", "notes.txt"), "w").write("x")
        probs = archive.verify(self.d)[0]
        self.assertEqual(sum("not a path of the installed archive" in p for p in probs), 2)

    def test_a_bad_index_line_fails(self):
        with open(os.path.join(self.d, "2026-12", "index-2026-12-15.jsonl"), "a") as f:
            f.write("not json\n")
        self.assertTrue(any("not a JSON object" in p for p in archive.verify(self.d)[0]))

    def test_an_append_without_its_trace_fails(self):
        other = os.path.join(self.d, "2026-12", "trc_" + "b" * 32)
        os.makedirs(other)
        open(os.path.join(other, "append.jsonl"), "w").write("")
        self.assertTrue(any("no trace.jsonl beside it" in p for p in archive.verify(self.d)[0]))

    def _invalid(self, declare=True, head=None):
        """The trace made invalid as a run might have published it (two parts with one producer), and the index
        declaring it archived_invalid with the head of those bytes (or `head`)."""
        p = os.path.join(self.d, "2026-12", TID, "trace.jsonl")
        lines = open(p, encoding="utf-8").read().splitlines()
        lines = lines + lines[:1]                       # a repeated event: invalid
        open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        tr = archive._trace()
        if declare:
            with open(os.path.join(self.d, "2026-12", "index-2026-12-15.jsonl"), "a") as f:
                f.write(json.dumps({"entry": "run", "trace_id": TID, "status": "archived_invalid",
                                    "head": head or tr.head_digest(lines)}) + "\n")
        return p

    def test_an_invalid_trace_its_index_declares_passes(self):
        self._invalid()
        probs, n = archive.verify(self.d)
        self.assertEqual(probs, [])
        self.assertEqual(n["declared_invalid"], 1)

    def test_an_undeclared_invalid_trace_fails(self):
        self._invalid(declare=False)
        self.assertTrue(archive.verify(self.d)[0])

    def test_a_declared_trace_changed_after_archiving_fails(self):
        self._invalid(head="sha256:" + "0" * 64)       # the index recorded other bytes
        self.assertTrue(archive.verify(self.d)[0])

    def test_liveness_leaves_a_declared_trace_out_without_calling_it_a_problem(self):
        self._invalid()
        import importlib.util
        spec = importlib.util.spec_from_file_location("lv_t", os.path.join(FACTORY, "liveness.py"))
        lv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lv)
        rec = lv.Record(archive_dir=self.d, traces_dir=os.path.join(self.d, "none"))
        self.assertEqual(rec.problems, [])
        self.assertEqual(len(rec.declared), 1)
        self.assertNotIn(TID, rec.traces)

    def test_a_link_fails(self):
        os.symlink(TRACE, os.path.join(self.d, "2026-12", "index-2026-12-16.jsonl"))
        self.assertTrue(any("not a regular file" in p for p in archive.verify(self.d)[0]))


if __name__ == "__main__":
    unittest.main()
