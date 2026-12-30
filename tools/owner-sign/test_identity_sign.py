# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""identity-sign.py. That it agrees with heqk's own encoder is proven in the private repository of the cloud service, where it signs for a real log."""
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "identity-sign.py")
spec = importlib.util.spec_from_file_location("identity_sign", TOOL)
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

Q = lambda n: struct.pack(">Q", n)  # noqa: E731
NOW = int(time.time())


def change(op: bytes, author=0, when=NOW, number=7) -> bytes:
    return b"HQIDCHG1" + b"customer-number1" + Q(number) + bytes(32) + Q(when) + Q(author) + op


GOOD = {bytes([1, 4]) + bytes(32) + Q(NOW + 60): "INVITE a new person (number 7) as ADMIN",
        bytes([4]) + Q(3) + b"\x02ab": "REMOVE one passkey of person 3: 6162",
        bytes([5]) + Q(3) + b"\x02": "SET THE ROLE of person 3 to analyst",
        bytes([6]) + Q(3) + b"\x03" + Q(NOW + 60): "LEND person 3 the role responder",
        bytes([7]) + Q(3) + bytes(32) + Q(NOW + 60): "RECOVER person 3",
        bytes([8]) + Q(3): "REMOVE person 3",
        bytes([10]): "HARDWARE KEYS ONLY",
        bytes([11]) + bytes(32): "REPLACE THE OWNER KEY",
        bytes([13]): "KEEP this owner key"}


class Reading(unittest.TestCase):
    def test_every_kind_is_said_in_words(self):
        for op, words in GOOD.items():
            c = t.read(change(op))
            self.assertTrue(c["does"].startswith(words), c["does"])
            self.assertNotIn("CAREFUL", t.tell(c, NOW))
            self.assertEqual("Whoever made this key" in t.tell(c, NOW), op[0] in (1, 7))
        # an admin role goes to whoever holds the account now
        for op in (bytes([5]) + Q(3) + b"\x04", bytes([6]) + Q(3) + b"\x04" + Q(NOW + 60)):
            self.assertIn("passkeys of person 3 NOW", t.tell(t.read(change(op)), NOW))
        self.assertIn("CAREFUL", t.tell(t.read(change(bytes([8]) + Q(3), when=NOW - 700)), NOW))

    def test_what_it_does_not_fully_understand_is_refused(self):
        for op in GOOD:
            raw = change(op)
            for bad in [raw[:n] for n in range(len(raw))] + [raw + b"\0", b"HQPOL1" + raw, b"X" + raw[1:]]:
                self.assertRaises(t.Bad, t.read, bad)
        for bad in (change(bytes([8]) + Q(3), author=1), change(bytes([2, 1, 1]) + bytes(65)), change(bytes([9])), change(bytes([10]) + Q(3)), change(bytes([12]) + bytes(32)),
                    change(bytes([13]) + Q(3)), change(bytes([13]), author=1), change(bytes([14])),
                    change(bytes([5]) + Q(3) + b"\x05"), change(bytes([5]) + Q(3) + b"\0"), change(bytes([4]) + Q(3) + b"\0"),
                    change(bytes([6]) + Q(3) + b"\x03" + Q(2 ** 64 - 1))):
            self.assertRaises(t.Bad, t.read, bad)


    def test_the_end_of_a_list(self):
        end = b"HQIDEND1" + b"customer-number1" + Q(17) + b"\x11" * 32 + Q(NOW) + bytes(32)
        said = t.tell(t.read(end), NOW)
        for words in ("number 17, made", "11" * 32, "START AGAIN", "CAREFUL: if the database is an old copy"):
            self.assertIn(words, said)
        self.assertIn("EMPTY", t.tell(t.read(b"HQIDEND1" + bytes(16) + Q(0) + bytes(32) + Q(0) + bytes(32)), NOW))
        for bad in [end[:n] for n in range(len(end))] + [end + b"\0", b"HQIDCHG1" + end[8:]]:
            self.assertRaises(t.Bad, t.read, bad)
        self.assertRaises(t.Bad, t.same_key, t.read(end), "00" * 32)


class Signing(unittest.TestCase):
    def run_tool(self, *args, say=""):
        return subprocess.run([sys.executable, "-I", TOOL, *args], input=say, capture_output=True, text=True,
                              env={**os.environ, "HQ_KEY_PASSPHRASE": "right"})

    def test_signs_only_after_the_number_was_typed(self):
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key, raw = Ed25519PrivateKey.generate(), change(bytes([8]) + Q(3))
        with tempfile.TemporaryDirectory() as d:
            for name, how in (("plain", ser.NoEncryption()), ("locked", ser.BestAvailableEncryption(b"right")),
                              ("other", ser.BestAvailableEncryption(b"wrong"))):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, how))
            with open(os.path.join(d, "change"), "w") as f:
                f.write(raw.hex() + "\n")
            for name, what in (("plain", raw.hex()), ("locked", "@" + os.path.join(d, "change"))):
                r = self.run_tool("sign", os.path.join(d, name), what, say="7\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                key.public_key().verify(bytes.fromhex(r.stdout.strip()), raw)
                self.assertIn("REMOVE person 3", r.stderr)
            for say in ("", "\n", "y\n", "8\n"):
                r = self.run_tool("sign", os.path.join(d, "plain"), raw.hex(), say=say)
                self.assertEqual((r.returncode, r.stdout), (1, ""))
            for name, what in (("other", raw.hex()), ("change", raw.hex()), ("plain", "zz"), ("plain", raw.hex()[:-2]), ("none", raw.hex())):
                r = self.run_tool("sign", os.path.join(d, name), what, say="7\n")
                self.assertEqual((r.returncode, r.stdout), (1, ""), name)
                self.assertNotIn("Traceback", r.stderr)
        r = self.run_tool("show", raw.hex())
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_an_invitation_only_with_the_key_the_person_told_the_owner(self):
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key, mine, other = Ed25519PrivateKey.generate(), bytes(range(32)), bytes(range(1, 33))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "key")
            with open(path, "wb") as f:
                f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
            for op in (bytes([1, 4]) + mine + Q(NOW + 60), bytes([7]) + Q(3) + mine + Q(NOW + 60)):
                raw = change(op)
                r = self.run_tool("sign", path, raw.hex(), mine.hex().upper(), say="7\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                key.public_key().verify(bytes.fromhex(r.stdout.strip()), raw)
                for wrong in ([], [other.hex()], [""], [mine.hex()[:-2]]):
                    r = self.run_tool("sign", path, raw.hex(), *wrong, say="7\n")
                    self.assertEqual((r.returncode, r.stdout), (1, ""), wrong)
            r = self.run_tool("sign", path, change(bytes([8]) + Q(3)).hex(), mine.hex(), say="7\n")
            self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_a_new_owner_key_only_with_its_file(self):
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        public = new.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        raw = change(bytes([11]) + public)
        with tempfile.TemporaryDirectory() as d:
            for name, key in (("old", old), ("new", new)):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
            first, second = os.path.join(d, "old"), os.path.join(d, "new")
            r = self.run_tool("sign", first, raw.hex(), second, say="7\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(public.hex(), r.stderr)
            one, two = r.stdout.split()
            old.public_key().verify(bytes.fromhex(one), raw)
            new.public_key().verify(bytes.fromhex(two), raw)
            for more, say in (([], "7\n"), ([first], "7\n"), ([public.hex()], "7\n"), ([second], "y\n")):
                r = self.run_tool("sign", first, raw.hex(), *more, say=say)
                self.assertEqual((r.returncode, r.stdout), (1, ""), more)
                self.assertNotIn("Traceback", r.stderr)
            # the old one is lost: the new one signs alone, for the admin who asked
            raw = change(bytes([11]) + public, author=3)
            r = self.run_tool("sign", second, raw.hex(), say="7\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Person 3 asked", r.stderr)
            new.public_key().verify(bytes.fromhex(r.stdout.strip()), raw)
            for args in ([first, raw.hex()], [first, raw.hex(), second], [second, raw.hex(), second]):
                r = self.run_tool("sign", *args, say="7\n")
                self.assertEqual((r.returncode, r.stdout), (1, ""), args)


if __name__ == "__main__":
    unittest.main()
