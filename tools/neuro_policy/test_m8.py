# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 57 (M8) tests: rules_ver 2, the device-API adapter, approval guards. Run from tools/:
python3 -m unittest neuro_policy.test_m8"""
import json, os, random, unittest
from neuro_policy import hqprop as hq, vectors

HERE = os.path.dirname(os.path.abspath(__file__))
R2 = hq.load_rules(os.path.join(HERE, "rules_v2.toml"))
GW = vectors.GW
det = vectors.det


class TestRulesV2(unittest.TestCase):
    def test_wan_scanner_held_by_address(self):
        p = hq.proposals_from_device([det(1, "10.0.2.77", "port_scan", "quarantine", 100)], [], GW, R2)["10.0.2.77"]
        self.assertEqual((p["action"], p["target"], p["ttl_s"], p["reason_code"], p["rules_ver"]),
                         ("hold_ip", "ip:10.0.2.77", 3600, "scan.confirmed.ip", 2))
        self.assertEqual(p["expires_at"], 100 + 1800)

    def test_inventory_device_isolated_by_mac(self):
        devs = [{"ip": "192.168.1.9", "mac": "02:AA:bb:cc:dd:ee"}]
        p = hq.proposals_from_device([det(1, "192.168.1.9", "port_scan", "quarantine", 5)], devs, GW, R2)["192.168.1.9"]
        self.assertEqual((p["action"], p["target"]), ("isolate_device", "device:02:aa:bb:cc:dd:ee"))
        self.assertEqual(hq.action_for(p), ("isolate", "02:aa:bb:cc:dd:ee"))

    def test_only_confirmed_classes_count(self):
        for cls in ("observe", "ratelimit", "ratelimit_enforced", "allowlisted", "unknown", "QUARANTINE", "quarantine2"):
            self.assertEqual(hq.proposals_from_device([det(1, "10.0.0.9", "port_scan", cls, 1)], [], GW, R2), {}, cls)
        for cls in ("quarantine", "framedrop"):
            self.assertIn("10.0.0.9", hq.proposals_from_device([det(1, "10.0.0.9", "port_scan", cls, 1)], [], GW, R2))

    def test_other_categories_never_propose_on_device(self):
        cats = ["signature", "brute_force", "beaconing", "exfiltration", "lateral_movement", "ioc_match", "dns_dga",
                "arp_spoof", "behaviour_change", "syn_flood", "resource_shed"]
        dets = [det(i, "10.1.0.%d" % i, c, "quarantine", i) for i, c in enumerate(cats, 1)]
        self.assertEqual(hq.proposals_from_device(dets, [], GW, R2), {})      # rules 3-4 need a classifier

    def test_bad_rows_ignored(self):
        bad = [dict(det(1, "", "port_scan", "quarantine", 1)), dict(det(2, "10.0.0.1/24", "port_scan", "quarantine", 1)),
               dict(det(3, "::1", "port_scan", "quarantine", 1)), dict(det(4, "999.1.1.1", "port_scan", "quarantine", 1))]
        self.assertEqual(hq.proposals_from_device(bad, [{"ip": "10.0.0.1", "mac": "zz"}], GW, R2), {})

    def test_deterministic_and_never_loosening(self):
        r = random.Random(7)
        cats = ["port_scan", "signature", "beaconing", "exfiltration"]
        for _ in range(2000):
            dets = [det(i, "10.0.%d.%d" % (r.randrange(3), r.randrange(4)), r.choice(cats),
                        r.choice(hq.CLASSES), 1795000000 + r.randrange(99)) for i in range(r.randrange(6))]
            devs = [{"ip": "10.0.1.%d" % k, "mac": "02:00:00:00:01:%02x" % k} for k in range(r.randrange(4))]
            a = hq.proposals_from_device(dets, devs, GW, R2)
            self.assertEqual(a, hq.proposals_from_device(list(dets), list(devs), GW, R2))
            for p in a.values():
                self.assertIn(p["action"], ("hold_ip", "isolate_device"))
                self.assertEqual(p["scope"], "session")
                self.assertTrue(60 <= p["ttl_s"] <= 3600)
                hq.encode(p)
                self.assertLessEqual(len(hq.provenance(p)), hq.REASON_MAX)


class TestApproval(unittest.TestCase):
    def setUp(self):
        self.p = hq.proposals_from_device([det(1, "10.0.2.77", "port_scan", "quarantine", 1000)], [], GW, R2)["10.0.2.77"]

    def test_sends_provenance_and_shorter_ttl(self):
        a = hq.approval(self.p, 60, 1000)
        self.assertEqual((a["kind"], a["target"], a["ttl"]), ("hold_ip", "10.0.2.77", "60"))
        self.assertTrue(a["reason"].startswith("hqprop1 %s r2 scan.confirmed.ip" % self.p["prop_id"][:12]))

    def test_guards(self):
        with self.assertRaises(ValueError):
            hq.approval(self.p, 3601, 1000)          # longer than the rule
        with self.assertRaises(ValueError):
            hq.approval(self.p, 59, 1000)            # under the kernel minimum
        with self.assertRaises(ValueError):
            hq.approval(self.p, 60, 1000 + 1801)     # proposal expired
        self.assertEqual(hq.approval(self.p, 60, 1000 + 1800)["ttl"], "60")


class TestVectors(unittest.TestCase):
    def test_file_matches_reference(self):
        want = json.dumps(vectors.build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
        self.assertEqual(open(vectors.OUT).read(), want, "run: python3 -m neuro_policy.vectors")

    def test_hostile_strings_absent(self):
        blob = open(vectors.OUT).read()
        props = json.dumps([v.get("proposals", {}) for v in json.loads(blob)["vectors"]])
        self.assertNotIn("CANARY", props)


if __name__ == "__main__":
    unittest.main()
