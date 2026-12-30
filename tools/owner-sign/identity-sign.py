#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""identity-sign: the owner's signature for a change of people, roles or keys (ADR 0092 D5, D9).

  identity-sign.py show CHANGE                    # say in plain words what a change does; needs no key
  identity-sign.py sign KEYFILE CHANGE [INVITED]  # say it, ask, and print the signature as hex
  identity-sign.py sign KEYFILE CHANGE NEWKEYFILE # for a new owner key: prints two signatures, of the old and the new key

It also signs where a customer's list of changes ends, when a device has lost its memory of it.

CHANGE is the hex text the service shows, or @FILE. KEYFILE is the owner key, as Mission Control saves it (PKCS#8 PEM,
with or without a passphrase; HQ_KEY_PASSPHRASE or a prompt). INVITED is needed for an invitation or a recovery: the
public key that the invited person made and told you themselves, not the one the service shows. NEWKEYFILE is the new
owner key, as you made it yourself. An admin has to touch their passkey for the same change as well. Keep the old key
until the service says that the new one counts.

Run it on the machine that holds the owner key, not on the service. The service is not believed: this program reads
the bytes itself and signs them only if it understands every one of them. What it cannot know is whether the numbers
are the right ones: compare the customer and the person with what you asked for. Whoever made the invitation's key
becomes the invited person, so a wrong service could put in its own; that is why INVITED comes from the person.
"""
import datetime
import os
import struct
import sys
import time

MAGIC = b"HQIDCHG1"      # no other message that an owner key signs begins like this
END = b"HQIDEND1"        # nor like this
ROLES = {1: "viewer", 2: "analyst", 3: "responder", 4: "ADMIN"}
WHO = ("CAREFUL: whoever holds the passkeys of person {0} NOW becomes an admin. Ask that person, not through the service, "
       "whether they still have their account. Somebody may have recovered it for themselves.")


class Bad(Exception):
    pass


def when(t: int) -> str:
    try:
        return datetime.datetime.fromtimestamp(t).astimezone().strftime("%Y-%m-%d %H:%M %Z")
    except (OverflowError, OSError, ValueError):
        raise Bad(f"a time that cannot be: {t}") from None


class Reader:
    def __init__(self, raw: bytes):
        self.raw, self.at = raw, 0

    def take(self, n: int) -> bytes:
        got = self.raw[self.at:self.at + n]
        if len(got) != n:
            raise Bad("the change is cut off")
        self.at += n
        return got

    def number(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def role(self) -> str:
        role = self.take(1)[0]
        if role not in ROLES:
            raise Bad(f"unknown role {role}")
        return ROLES[role]


def read(raw: bytes) -> dict:
    """Every byte has a meaning, or the change is refused."""
    r = Reader(raw)
    magic = r.take(8)
    if magic == END:
        c = {"customer": r.take(16), "number": r.number(), "digest": r.take(32), "time": r.number(), "start": r.take(32)}
        if r.at != len(raw):
            raise Bad("there is more in it than this program understands")
        return c
    if magic != MAGIC:
        raise Bad("this is not a change of people, roles or keys")
    c = {"customer": r.take(16), "number": r.number(), "previous": r.take(32), "time": r.number(), "author": r.number()}
    kind = r.take(1)[0]
    if c["author"] != 0 and kind != 11:
        raise Bad(f"this change is to be signed by person {c['author']}, not by the owner")
    if kind == 1:
        role, key, until = r.role(), r.take(32), r.number()
        c["does"] = f"INVITE a new person (number {c['number']}) as {role}. The invitation ends {when(until)}."
        c["key"] = key
    elif kind == 4:
        user, n = r.number(), r.take(1)[0]
        if n == 0:
            raise Bad("a passkey without a name")
        c["does"] = f"REMOVE one passkey of person {user}: {r.take(n).hex()}"
    elif kind == 5:
        user, role = r.number(), r.role()
        c["does"] = f"SET THE ROLE of person {user} to {role}. It ends after 90 days unless an admin confirms it."
        if role == ROLES[4]:
            c["warn"] = WHO.format(user)
    elif kind == 6:
        user, role, until = r.number(), r.role(), r.number()
        c["does"] = f"LEND person {user} the role {role} until {when(until)}."
        if role == ROLES[4]:
            c["warn"] = WHO.format(user)
    elif kind == 7:
        user, key, until = r.number(), r.take(32), r.number()
        c["does"] = f"RECOVER person {user}: all their passkeys stop now. Whoever holds the new invitation becomes person {user}. It ends {when(until)}."
        c["key"] = key
    elif kind == 8:
        c["does"] = f"REMOVE person {r.number()} and end their sessions."
    elif kind == 10:
        c["does"] = "HARDWARE KEYS ONLY: from now on no admin may use a passkey that is copied between devices. This cannot be undone."
    elif kind == 11:
        c["new"] = r.take(32)
        c["does"] = "REPLACE THE OWNER KEY. From now on the old one is worth nothing, and only the new one counts."
        if c["author"] != 0:
            c["does"] += f" The old one is said to be lost. Person {c['author']} asked for this at least 30 days ago."
    elif kind == 13:
        c["does"] = "KEEP this owner key. Somebody has asked for another one because this one is said to be lost. That stops now."
    else:
        raise Bad(f"the owner key does not sign this kind of change ({kind})")
    if r.at != len(raw):
        raise Bad("there is more in it than this program understands")
    return c


def tell(c: dict, now: float) -> str:
    if "digest" in c:
        last = f"number {c['number']}, made {when(c['time'])}" if c["number"] else "none: the list is EMPTY"
        return "\n".join([f"Customer   {c['customer'].hex()}", f"Last change  {last}", f"Its digest   {c['digest'].hex()}", "",
                          "  START AGAIN from here. The device has lost its memory of what came last.", "",
                          "CAREFUL: if the database is an old copy, whoever was removed later gets in again. Sign only if you know of no",
                          "change after this one. Then look at the list of people at once."])
    lines = [f"Customer   {c['customer'].hex()}", f"Change     number {c['number']}, made {when(c['time'])}", "", f"  {c['does']}"]
    if "key" in c:
        lines += ["", f"The invitation's public key: {c['key'].hex()}", "Whoever made this key becomes that person."]
    if "new" in c:
        lines += ["", f"The new owner key: {c['new'].hex()}", "Whoever holds it is the owner."]
    if "warn" in c:
        lines += ["", c["warn"]]
    if abs(now - c["time"]) > 600:
        lines += ["", "CAREFUL: the time of this change is more than ten minutes away from this computer's clock."]
    return "\n".join(lines)


def same_key(c: dict, invited) -> None:
    """The key in the change is the one the invited person told the owner."""
    if "key" not in c:
        if invited is not None:
            raise Bad("this change is no invitation and no recovery, but you gave an invitation key")
        return
    if invited is None:
        raise Bad("give the invitation's public key as well, as the invited person told you")
    if invited.strip().lower() != c["key"].hex():
        raise Bad("NOT the key of the person you want to invite. Do not sign this, and find out where it came from")


def new_owner(c: dict, path):
    """The new owner key's file, opened: so it is the owner's own, and it works."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if path is None:
        raise Bad("give the file of the new owner key as well")
    key = load(path)
    if key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != c["new"]:
        raise Bad("NOT the key in that file. Do not sign this, and find out where it came from")
    return key


def load(path: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with open(path, "rb") as f:
        data = f.read()
    password = None
    if b"ENCRYPTED PRIVATE KEY" in data:
        password = os.environ.get("HQ_KEY_PASSPHRASE")
        if password is None:
            import getpass
            password = getpass.getpass(f"passphrase for {path}: ")
        password = password.encode()
    try:
        key = serialization.load_pem_private_key(data, password=password)
    except (ValueError, TypeError):
        raise Bad("the key file does not open (wrong passphrase, or not a key)") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise Bad("this is not an Ed25519 key")
    return key


def main(argv: list) -> int:
    if len(argv) == 2 and argv[0] == "show":
        keyfile, change, invited = None, argv[1], None
    elif len(argv) in (3, 4) and argv[0] == "sign":
        keyfile, change, invited = argv[1], argv[2], argv[3] if len(argv) == 4 else None
    else:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if change.startswith("@"):
            with open(change[1:], encoding="ascii") as f:
                change = f.read()
        try:
            raw = bytes.fromhex(change.strip())
        except ValueError:
            raise Bad("the change is not hex text") from None
        c = read(raw)
        print(tell(c, time.time()), file=sys.stderr)
        if keyfile is None:
            return 0
        keys = []
        if "new" in c and c["author"] != 0:  # the old key is lost, so only the new one signs
            if invited is not None:
                raise Bad("give only the file of the new owner key")
            keys.append(new_owner(c, keyfile))
        else:
            if "new" in c:
                keys.append(new_owner(c, invited))
            else:
                same_key(c, invited)
            keys.insert(0, load(keyfile))
        print("\nType the number of the change to sign it, anything else to stop: ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().strip() != str(c["number"]):
            print("Not signed.", file=sys.stderr)
            return 1
        for key in keys:
            print(key.sign(raw).hex())
        return 0
    except (Bad, OSError, UnicodeDecodeError) as e:
        print(f"identity-sign: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
