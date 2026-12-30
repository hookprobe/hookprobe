#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# The first certificate of a cloud machine over the serial console, in QEMU (ADR 0097 D5):
#   start 1: no certificate, no HTTPS. A name that no public machine can have gives no request. The request is signed by an
#            authority made for this test; a certificate for another key is refused; the right one is taken, its SHA-256 is
#            the one OpenSSL gives, and HTTPS answers with it at once, for a client that trusts only that authority
#   start 2: HTTPS answers from the start, with the same key
#   start 3: another certificate for the same key takes the place of the first one, without a restart
# Usage: cert-gate.sh <out-dir>   env: HEQK_EFI (an efiboot.efi that carries a kernel with cloud,mcserve,wpa3,vmgate; without
# it one is built, which needs HEQK_UI_DIST or os/mission-control/dist), CERT_PORT (18443)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: cert-gate.sh <out-dir>}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
if [ -z "${HEQK_EFI:-}" ]; then
  HEQK_FEATURES=cloud,mcserve,wpa3,vmgate BOOT=0 "$HERE/boot-heqk.sh" "$OUT/build"
  HEQK_EFI=$OUT/build/efiboot/aarch64-unknown-uefi/release/efiboot.efi
fi
MKDISK_BOOT_MB=64 MKDISK_PROGRAMS_MB=4 MKDISK_RECORDS_MB=4 "$HERE/mkdisk.sh" "$OUT/cert" "$HEQK_EFI" >/dev/null
exec python3 -I - "$HERE/run-oci-a1.sh" "$OUT" "${CERT_PORT:-18443}" <<'PY'
import atexit, codecs, hashlib, os, re, signal, socket, ssl, subprocess, sys, threading, time
run, out, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.chdir(out)
WAIT = int(os.environ.get("WAIT", "600"))


def openssl(*a, give=None):
    return subprocess.run(["openssl", *a], input=give, capture_output=True, check=True).stdout


class Machine:
    def __init__(self, n):
        self.text, self.at = "", 0
        self.p = subprocess.Popen([run, "cert.img", "-pidfile", f"{out}/cert.pid"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                  env={**os.environ, "OCI_NET": f"hostfwd=tcp:127.0.0.1:{port}-:443"})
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
step("PASS")
PY
