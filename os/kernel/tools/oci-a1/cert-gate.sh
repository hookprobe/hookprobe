#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# A cloud machine is set up over the serial console, in QEMU: its data disk (ADR 0097 A1) and its first certificate (D5):
#   start 0: an empty second disk. Port 80 says that there is no data disk. Another size than the disk's is refused; the right word
#            lays it out, and the machine starts again. sgdisk finds no fault with the table; the system disk is as it was
#            (start 0b: the same with a disk where the power went before the first table was written: the same table comes)
#   start 1: no certificate, no HTTPS. A name that no public machine can have gives no request. The request is signed by an
#            authority made for this test; a certificate for another key is refused; the right one is taken, its SHA-256 is
#            the one OpenSSL gives, and HTTPS answers with it at once, for a client that trusts only that authority
#   start 2: HTTPS answers from the start, with the same key
#   start 3: another certificate for the same key takes the place of the first one, without a restart
#   start 4: a NEW SYSTEM DISK, as an update is, with the same data disk: the same key, the same certificate, HTTPS from the start
# Usage: cert-gate.sh <out-dir>   env: HEQK_EFI (an efiboot.efi that carries a kernel with cloud,mcserve,wpa3,vmgate; without
# it one is built, which needs HEQK_UI_DIST or os/mission-control/dist), CERT_PORT (18443)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: cert-gate.sh <out-dir>}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ -z "${HEQK_EFI:-}" ]; then
  HEQK_FEATURES=cloud,mcserve,wpa3,vmgate BOOT=0 "$HERE/boot-heqk.sh" "$OUT/build"
  HEQK_EFI=$OUT/build/efiboot/aarch64-unknown-uefi/release/efiboot.efi
fi
MKDISK_BOOT_MB=64 "$HERE/mkdisk.sh" "$OUT/image" "$HEQK_EFI" >/dev/null
cp "$OUT/image.img" "$OUT/cert.img"
rm -f "$OUT/data.img"; truncate -s 10243M "$OUT/data.img"   # the smallest that is laid out; empty space costs nothing
exec python3 -I - "$HERE/run-oci-a1.sh" "$OUT" "${CERT_PORT:-18443}" <<'PY'
import atexit, codecs, hashlib, os, re, shutil, signal, socket, ssl, subprocess, sys, threading, time
run, out, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.chdir(out)
WAIT = int(os.environ.get("WAIT", "600"))
MIB = 1 << 20


def openssl(*a, give=None):
    return subprocess.run(["openssl", *a], input=give, capture_output=True, check=True).stdout


class Machine:
    def __init__(self, n):
        self.text, self.at = "", 0
        self.p = subprocess.Popen([run, "cert.img", "-pidfile", f"{out}/cert.pid", "-drive", "if=none,id=data,format=raw,file=data.img",
                                   "-device", "scsi-hd,drive=data,bus=scsi0.0,lun=1"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                  env={**os.environ, "OCI_NET": f"hostfwd=tcp:127.0.0.1:{port}-:443,hostfwd=tcp:127.0.0.1:{port + 1}-:80"})
        self.log = open(f"cert-{n}.log", "w")
        atexit.register(self.stop)  # also when a check fails
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        whole = codecs.getincrementaldecoder("utf-8")("replace")  # a read may end inside a letter
        for b in iter(lambda: self.p.stdout.read1(4096), b""):
            t = whole.decode(b).replace("\r", "")
            self.log.write(t)
            self.log.flush()
            self.text += t

    def until(self, pattern, wait=WAIT):
        end = time.time() + wait
        while time.time() < end:
            m = re.search(pattern, self.text[self.at:], re.S)
            if m:
                self.at += m.end()
                return m
            if self.p.poll() is not None:
                break
            time.sleep(0.1)
        sys.exit(f"[cert-gate] FAIL: not seen: {pattern}\n" + self.text[-1500:])

    def send(self, text):
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def ends(self):
        """The machine starts again, which ends QEMU here (-no-reboot)."""
        self.p.wait(60)
        self.log.close()

    def stop(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            self.p.wait()
        self.log.close()


def served(name, authority):
    """The certificate that :443 answers with, for a client that trusts only `authority` and asks for `name`."""
    c = ssl.create_default_context(cafile=authority)
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", port), 20) as s, c.wrap_socket(s, server_hostname=name) as t:
                t.sendall(f"GET /api/health HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                assert t.recv(64).startswith(b"HTTP/1.1 200"), "no answer from Mission Control"
                return t.getpeercert(True)
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            time.sleep(1)
    sys.exit("[cert-gate] FAIL: :443 does not answer")


def plain():
    """What port 80 says."""
    for _ in range(60):
        try:
            with socket.create_connection(("127.0.0.1", port + 1), 20) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: machine\r\nConnection: close\r\n\r\n")
                got = b"".join(iter(lambda: s.recv(4096), b""))
                if got:
                    return got.decode()
        except OSError:
            pass
        time.sleep(1)
    sys.exit("[cert-gate] FAIL: :80 does not answer")


def ends_of(name):
    """The first and the last MiB of a disk; the disk is almost all empty."""
    with open(name, "rb") as f:
        first = f.read(MIB)
        f.seek(-MIB, 2)
        return first, f.read()


def sign(request, name):
    open("request.pem", "w").write(request)
    text = openssl("x509", "-req", "-in", "request.pem", "-CA", "authority.crt", "-CAkey", "authority.key", "-days", "30", "-copy_extensions", "copyall").decode()
    open(name, "w").write(text)
    return text, ssl.PEM_cert_to_DER_cert(text)


def shown(der):
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def step(what):
    print(f"[cert-gate] {what}", flush=True)


EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
openssl("req", "-x509", *EC, "-keyout", "authority.key", "-out", "authority.crt", "-days", "30", "-subj", "/CN=an authority for this test",
        "-addext", "keyUsage=critical,keyCertSign")
openssl("req", "-x509", *EC, "-keyout", "other.key", "-out", "other.crt", "-days", "30", "-subj", "/CN=www.example.org")
REQUEST = r"(-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----\n)"

was = ends_of("cert.img")
m = Machine(0)
m.until(r"\[DISK\] an empty disk is there: 0:1, 10243 MiB")
m.until(r"type here:  new identity 10243")
m.until(r"Mission Control serving on")
said = plain()
assert said.startswith("HTTP/1.1 503") and "no data disk" in said, said
m.send("certificate www.example.org\n")
m.until(r"\[CERT\] not possible: there is no key")
for wrong in ("51200", "10243 GiB", "1", "yes"):
    m.send(f"new identity {wrong}\n")
    m.until(r"\[DISK\] no: this is not the size of the empty disk. Nothing was changed. The line for it is:  new identity 10243")
assert not any(ends_of("data.img")[0]) and not any(ends_of("data.img")[1]), "written without the word"
m.send("new identity 10243\r")
m.until(r"\[DISK\] the data disk is ready. The machine starts again now")
m.ends()
table = ends_of("data.img")
check = subprocess.run(["sgdisk", "-v", "data.img"], capture_output=True, text=True)
assert check.returncode == 0 and "No problems found" in check.stdout, check.stdout + check.stderr
parts = re.findall(r"^ +(\d+) +(\d+) +(\d+) .*?(heqk .*)$", subprocess.run(["sgdisk", "-p", "data.img"], capture_output=True, text=True, check=True).stdout, re.M)
assert parts == [("1", "2048", "4095", "heqk root secret"), ("2", "4096", "4198399", "heqk programs"), ("3", "4198400", "20975615", "heqk records")], parts
assert ends_of("cert.img") == was, "the system disk was written"
step("PASS an empty disk becomes the data disk on the owner's word and on no other; sgdisk finds no fault with its table")

# the power went when only the second table stood on the disk
with open("data.img", "r+b") as f:
    f.write(bytes(3 * 512))
m = Machine("0b")
m.until(r"type here:  new identity 10243")
m.until(r"Mission Control serving on")
m.send("new identity 10243 MiB\n")
m.until(r"\[DISK\] the data disk is ready")
m.ends()
assert ends_of("data.img") == table, "another table than the one that was begun"
step("PASS a table that was begun is finished, with the numbers it had")

m = Machine(1)
m.until(r"\[ROOT\] a new secret was drawn")
key = m.until(r"TLS key \(P-256[^)]*\) pub=([0-9a-f]{130})").group(1)
m.until(r"\[CERT\] this machine has no certificate yet")
m.until(r"Mission Control serving on")
m.send("certificate localhost\n")
m.until(r"\[CERT\] no request")
m.send("certificate www.example.org *.example.org\r")
request = m.until(REQUEST).group(1)
assert b"OK" in subprocess.run(["openssl", "req", "-verify", "-noout"], input=request.encode(), capture_output=True).stderr, "the request's signature"
step("PASS a request comes, and OpenSSL finds its signature right")
m.send(open("other.crt").read())
m.until(r"\[CERT\] refused: this is not a whole certificate for this machine's key")
text, one = sign(request, "one.crt")
m.send(text.replace("\n", "\r"))
assert m.until(r"\[CERT\] taken and kept.*?SHA-256 ([0-9A-F:]{95})").group(1) == shown(one), "another SHA-256"
assert served("a.example.org", "authority.crt") == one, "another certificate is served"
step("PASS a certificate for another key is refused; the right one is taken, and HTTPS runs without a restart")
m.stop()

m = Machine(2)
m.until(r"\[ROOT\] the secret of this machine is there")
assert m.until(r"pub=([0-9a-f]{130})").group(1) == key, "another key after the restart"
m.until(r"HTTPS ready on :443 — the certificate beside the root secret")
m.until(r"Mission Control serving on")
assert served("www.example.org", "authority.crt") == one, "another certificate after the restart"
step("PASS after a restart: the same key, the same certificate, HTTPS from the start")
m.stop()

m = Machine(3)
m.until(r"Mission Control serving on")
m.send("certificate next.example.org\n")
text, two = sign(m.until(REQUEST).group(1), "two.crt")
m.send(text)
m.until(r"\[CERT\] taken and kept")
assert served("next.example.org", "authority.crt") == two, "the first certificate is still served"
step("PASS a new certificate takes the place of the old one while the machine runs")
m.stop()
assert ends_of("cert.img") == was, "the system disk was written"

# what an update is: a system disk made anew, with numbers of its own. Nothing of the old one is kept
shutil.copyfile("image.img", "cert.img")
subprocess.run(["sgdisk", "-G", "cert.img"], capture_output=True, check=True)
m = Machine(4)
m.until(r"\[DISK\] the data disk of this machine: 0:1")
m.until(r"\[ROOT\] the secret of this machine is there")
assert m.until(r"pub=([0-9a-f]{130})").group(1) == key, "another key with the new system disk"
m.until(r"HTTPS ready on :443 — the certificate beside the root secret")
m.until(r"Mission Control serving on")
assert served("next.example.org", "authority.crt") == two, "another certificate with the new system disk"
step("PASS a new system disk: the same key and the same certificate, and nobody has to do anything")
m.stop()
step("PASS")
PY
