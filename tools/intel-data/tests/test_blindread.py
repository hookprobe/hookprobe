# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""blindread.py: who is chosen, what the reader sees, and the verdict. All log lines are made up (documentation addresses)."""
import contextlib
import datetime
import gzip
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest

from helpers import TOOL  # noqa: F401  (sets sys.path)
import blindread as B

T0 = datetime.datetime(2027, 1, 4, 8, tzinfo=datetime.timezone.utc)


def line(addr, minute, req="GET / HTTP/1.1", status=200, agent="Made-up/1.0"):
    t = (T0 + datetime.timedelta(minutes=minute)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return ('%s - - [%s] "%s" %d 12 "-" "%s"\n' % (addr, t, req, status, agent)).encode()


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = os.path.join(self.tmp.name, "run")

    def call(self, f, *a, **k):
        o = io.StringIO()
        with contextlib.redirect_stdout(o):
            f(*a, **k)
        return o.getvalue()

    def make(self, attackers=12, busy=3, quiet=200, missed=0, false=0, days=7, extra=b"", zipped=False, **wrong):
        rows = []
        for i in range(attackers):
            rows += [line("192.0.2.%d" % i, j, "GET /door%d HTTP/1.1" % j, 404) for j in range(15)]
        for i in range(busy):
            rows += [line("198.51.100.%d" % i, j * 9) for j in range(30)]
        for i in range(quiet):
            rows.append(line("203.0.113.%d" % i, i))
        rows.append(line("203.0.113.0", days * 1440))
        log = b"".join(rows) + extra
        src, n, bad = B.parse(log.split(b"\n"))
        p = os.path.join(self.tmp.name, "log" + (".gz" if zipped else ""))
        if zipped:
            log = gzip.compress(log)
        with open(p, "wb") as f:
            f.write(log)
        v6 = {"192.0.2.%d" % i: ["H5"] for i in range(attackers - missed)}
        v6.update({"203.0.113.%d" % (i + 1): ["H4"] for i in range(false)})
        al = dict(log_sha256=hashlib.sha256(log).hexdigest(), v5_sha256="5", v6_sha256="6", v5={"192.0.2.0": ["H5"]}, v6=v6,
                  runner_sha256="r", lines=n, unparsed=bad, sources=len(src))
        al.update(wrong)
        q = os.path.join(self.tmp.name, "alerts")
        with open(q, "w") as f:
            json.dump(al, f)
        return self.call(B.pick, self.d, q, [p])

    def answer(self):
        """A reader who calls every /door visitor an attack; returns all that was shown."""
        seen = []

        def ask(prompt):
            seen.append(prompt)
            last = "\n".join(seen).rsplit("=" * 78, 1)[1]
            return "a" if "/door" in last else "n"
        B.read(self.d, ask=ask, out=seen.append)
        return "\n".join(seen)

    def score(self):
        self.call(B.fix, self.d)
        return json.loads(self.call(B.score, self.d))

    def test_choice(self):
        self.make(false=2)
        k = B.get(self.d, "key.json")
        self.assertEqual(len(k["order"]), 12 + 3 + 2 + 20)
        self.assertEqual(len(set(k["order"])), len(k["order"]))
        self.assertTrue({"192.0.2.%d" % i for i in range(12)} | {"203.0.113.1", "203.0.113.2"} <= set(k["order"]))
        self.assertNotEqual(k["order"], sorted(k["order"]))

    def test_reader_sees_no_address_and_no_reason(self):
        said = self.make(false=2)
        text = said + self.answer()
        for bad in ("192.0.2.", "198.51.100.", "203.0.113.", "H4", "H5", "v5", "v6", "alert"):
            self.assertNotIn(bad, text)
        with open(os.path.join(self.d, "visitors.json")) as f:
            self.assertNotIn("192.0.2.", f.read())

    def test_pass_fail_and_no_verdict(self):
        for kw, want in ((dict(), "PASS"), (dict(missed=2), "PASS"), (dict(missed=3), "FAIL"), (dict(false=2), "PASS"),
                         (dict(false=3), "FAIL"), (dict(attackers=9), "NO VERDICT"), (dict(attackers=10), "PASS")):
            with self.subTest(**kw):
                self.d = os.path.join(self.tmp.name, "run%s" % kw)
                self.make(**kw)
                self.answer()
                r = self.score()
                self.assertEqual(r["verdict"], want)
                self.assertEqual(r["v6"]["false_alerts_by_h4_h7_alone"], kw.get("false", 0))
                self.assertNotIn("192.0.2", json.dumps(r))

    def test_not_sure_is_not_attacking(self):
        self.make(attackers=10)
        B.read(self.d, ask=lambda p: "u", out=lambda s: None)
        r = self.score()
        self.assertEqual((r["attack"], r["verdict"], r["v6"]["false_alerts_not_sure"]), (0, "NO VERDICT", 10))

    def test_stop_go_on_and_back(self):
        self.make()
        keys = iter(["a", "n", "b", "u", "x", "q"])
        B.read(self.d, ask=lambda p: next(keys), out=lambda s: None)
        a = B.get(self.d, "answers.json")
        self.assertEqual(a[:3], ["attack", "not sure", None])
        with self.assertRaises(B.Stop):
            B.fix(self.d)
        self.answer()
        self.assertEqual(B.get(self.d, "answers.json")[:2], ["attack", "not sure"])

    def test_fixed_means_fixed(self):
        self.make()
        self.answer()
        self.call(B.fix, self.d)
        for f in (B.read, B.fix):
            with self.assertRaises(B.Stop):
                f(self.d)
        a = B.get(self.d, "answers.json")
        a[0] = "not sure"
        B.put(os.path.join(self.d, "answers.json"), a)
        with self.assertRaises(B.Stop):
            B.score(self.d)

    def test_score_needs_fixed_answers(self):
        self.make()
        self.answer()
        with self.assertRaises(B.Stop):
            B.score(self.d)

    def test_refusals(self):
        for kw in (dict(days=6), dict(extra=b"not a log line\n" * 50), dict(extra=line("192.0.2.1", -60 * 24 * 30)),
                   dict(quiet=80), dict(lines=1), dict(unparsed=1), dict(sources=1), dict(log_sha256="0")):
            with self.subTest(**kw), self.assertRaises(B.Stop):
                self.make(**kw)
            self.assertFalse(os.path.exists(self.d))
        self.make()
        with self.assertRaises(B.Stop):
            self.make()

    def test_compressed_log(self):
        self.make(zipped=True)
        self.answer()
        self.assertEqual(self.score()["verdict"], "PASS")

    def test_control_codes_and_odd_requests(self):
        src, n, bad = B.parse([line("192.0.2.1", 0, "GET /\x1b[2J\u202ex HTTP/1.1"), line("192.0.2.1", 1, r"\x16\x03\x01"),
                               line("192.0.2.1", 2, r"GET /a\"b c HTTP/1.1"), b"\n", b"junk\n"])
        rows = src["192.0.2.1"]
        self.assertEqual((n, bad, len(rows)), (4, 1, 3))
        self.assertTrue(all(32 <= ord(c) < 127 for r in rows for c in r[2]))
        self.assertEqual(rows[1][1], "(odd)")
        self.assertEqual(rows[2][2], r"/a\"b c")

    def test_long_visitor_is_shown_in_full_on_request(self):
        v = dict(requests=100, seconds=5, agents=["x"], lines=[[i, 1, "GET", "/p%d" % i, 200] for i in range(100)])
        o = []
        self.assertEqual([B.show(0, 1, v, s, o.append) for s in (0, 40, 80)], [60, 20, 0])
        self.assertEqual(sum("GET /p" in x for x in o), 100)

    def test_files_are_private(self):
        self.make()
        self.assertEqual(stat.S_IMODE(os.stat(self.d).st_mode), 0o700)
        for f in os.listdir(self.d):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.d, f)).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
