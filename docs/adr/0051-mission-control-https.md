# ADR 0051 — Mission Control HTTPS: thin crypto provider, one suite, local name-constrained CA

**Status:** ✅ **Accepted by the operator 2026-11-07** (decisions 6 + 7 of the remaining-work table). Builds on
ADR 0050 D2 (TLS terminates in an EL0 server with its own heap). Clauses tagged **[realized]** / **[partial]**
/ **[vision]**.

## Context

Mission Control on heqk is served over plain HTTP on :80 (owner auth by an HttpOnly session cookie, ADR 0037
D3). The EL0 TLS spike (`docs/design/tls-el0-spike/`) showed `rustls` (no_std, unbuffered server) builds for
the EL0 target and interoperates (TLS 1.3, X25519, ECDSA) — using `rustls-rustcrypto`, an unaudited alpha.

## Decision

### D1 — Keep rustls' protocol layer; write only a thin provider over vendored primitives **[vision]**

- No `rustls-rustcrypto`. A minimal `CryptoProvider` in the EL0 TLS server, glue only — **no hand-written
  primitives**.
- **Server only, TLS 1.3 only, one suite:** `TLS_CHACHA20_POLY1305_SHA256`, key exchange **X25519**,
  certificate signature **ECDSA P-256 / SHA-256** (browsers do not accept Ed25519 server certificates).
- Primitive crates and their public audit status (checked 2026-11-07):

| Crate | Role | Status |
|---|---|---|
| `chacha20poly1305` 0.10 (already vendored) | record AEAD | NCC Group review (published 2020), no significant findings |
| `x25519-dalek` 2 / `curve25519-dalek` (already vendored) | key exchange | Quarkslab 2019 review of the dalek libraries, minor issues — predates the 4.x line in use |
| `p256` / `ecdsa` (new) | certificate signing | **No full independent audit** (crate docs disclaim one); a scoped zkSecurity 2025 review of field/group arithmetic + verification at one older commit. Signing path not covered → open risk, tracked |
| `sha2` / `hmac` (HKDF is rustls' generic `HkdfUsingHmac`) | key schedule | **No published independent audit found** (checked 2026-11-07); very widely deployed. Open risk, tracked |
| `ml-kem` 0.2 (already vendored) | hybrid KEX (X25519MLKEM768) | **No independent audit found**; conflicting third-party claims. The formally verified alternative is libcrux ML-KEM (hax/F* proofs, also not independently audited). The X25519 half keeps the hybrid at least classically secure if ML-KEM fails |

- PQC: **hybrid `X25519MLKEM768` (0x11EC) is preferred** (built 2026-11-07): ML-KEM-768 encapsulation via the
  vendored `ml-kem` (entropy from the kernel pool), the client's encapsulation key passes the FIPS 203 §7.2
  modulus check first, shared secret = ML-KEM ‖ X25519. Clients without it (OpenSSL 3.0) fall back to X25519.
  Chromium 141 negotiates the hybrid against this provider. **[realized: QEMU + host interop]**

### D2 — Browser trust = a local CA, name-constrained to the device **[vision]**

- Rejected: self-signed + pin-on-first-use (trains users to click through warnings); "owner-key-signed cert"
  (meaningless to a browser unless that key is a trusted CA — i.e. this option under another name).
- **Per-owner root CA** generated during **flasher provisioning** (task #20, browser flasher); the owner installs
  the root **once**, guided. The root carries an **X.509 Name Constraints** extension limiting it to the
  device's names (e.g. the `hookprobe.local` subtree + the device's assigned name) so a stolen root cannot mint
  certificates for other sites.
- Later option (not now): a publicly trusted certificate on a per-device hostname via the HookProbe cloud —
  smoother, with a privacy trade-off (device names become public via CT logs).

### D3 — Key custody **[vision]**

- The **TLS private key never touches the FAT boot partition** (readable by anyone holding the card). It is
  derived on the device from the SRK (`HKDF(SRK, "heqk-mc-tls-p256")`, like the device identity) and lives only
  in the EL0 TLS server's memory.
- Provisioning round-trip: on first boot the device publishes its TLS public key (serial line + `/api/health`
  field + the flasher's USB channel); the flasher signs the device certificate with the owner's CA and writes
  only the **certificate** (public) to the boot partition (`MCTLS.CRT`). The CA private key stays with the
  owner (flasher-side storage), never on the device.
- Until a certificate is provisioned nobody can sign in: port 80 shows a page that says what is missing, and refuses
  every sign-in and API request (operator decision 2026-12-29; before that the device served plain HTTP).

### D4 — Serving **[vision]**

:443 alongside :80; once a certificate is installed, :80 redirects to https and the session cookie gains
`Secure`. TLS failures are counted on the heartbeat; an EL0 TLS server fault follows ADR 0050 D5 (the service
fails closed, is restarted; forwarding/IPS unaffected).

### D5 — A public machine in the cloud: a certificate from Cloudflare (operator, 2026-12-29)

A cloud machine that serves a public website stands behind Cloudflare. Visitors see Cloudflare's certificate; ours only secures the
way from Cloudflare to the machine. So D2's local authority is not used there: the certificate is a Cloudflare origin certificate.

- **The key never leaves the machine.** heqk makes a request (PKCS#10) for its own P-256 key, the owner has it signed in the Cloudflare
  account and pastes the certificate back. A certificate for another key is refused before it is stored.
  `os/kernel/certreq` does both. **[partial: the crate, tested against OpenSSL on the build host; not linked into the kernel]**
- **Where the key comes from:** a cloud machine has no SRK. Proposal: at its first start it draws a root secret from the hypervisor's
  random source and keeps it on its own disk; D3's derivation stays as it is. The cloud provider can read that disk, as with any
  server in a cloud. **[vision: waits for the disk driver]**
- **Not decided:** how long such a certificate is valid (Cloudflare offers 7 days to 15 years), and whether the machine also asks
  Cloudflare for its own client certificate, beside the network rule that lets in Cloudflare's addresses only.

## Status of the build (2026-11-07)

- **[qemu] realized end-to-end** (`e82d386`, `9e8fe0b`): `tlsprov` (thin provider; curl/openssl interop,
  AES-GCM-only and P-384-only clients refused), `el0-tlshost` (181 KiB text, W^X, 8 sessions) driven one
  command per **bounded excursion** (`[P-exc-bound]`: a spinning EL0 server is preempted after its budget,
  a fault is contained, the server is reset and re-initialised — HTTPS fails closed, forwarding/IPS
  unaffected), SRK-derived key + public key published at boot, `MCTLS.CRT` from the boot partition,
  `tools/mctls-provision.py` (name-constrained owner CA), :80 → 308 https + `Secure` cookie once provisioned.
  `mc-e2e` HTTPS leg PASS incl. the browser (SPKI-pinned to the device key): 46 handshakes, 0 timeouts,
  0 faults, garbage / wrong-suite connections fail alone. Image factory ships the 4 KiB `MCTLS.CRT`
  (placeholder or `--mctls-file`), offset in the manifest for the flasher.
- **[metal] PROVEN 2026-11-07 11:40 (CM5, `a5ff2b6-TLS`, fortress port 4):** the EL0 TLS server loads in the
  GB5 window beside the GEM stub; the SRK-derived key is stable across reflashes (`04 55 18 a3 …` on both
  images); owner CA (`~/heqk-owner-ca`, name-constrained to heqk.local / 10.200.0.0/24 / link-local) +
  `--mctls-file` → `HTTPS ready on :443`. From fortress: `curl --cacert` OK by IP and by name (handshake +
  request **14 ms**), TLS1.3 / CHACHA20_POLY1305 / X25519 / ECDSA verify 0, :80 → 308 https, AES-only client
  refused, garbage on :443 fails alone, owner sign-in sets `HttpOnly; SameSite=Strict; Secure`, an attack
  during TLS service is still dropped + detected (dst shown), and the **real browser over HTTPS** (SPKI-pinned)
  renders live data incl. the SSE stream. 0 EL0 faults / panics in the serial log.
- **Open**: flasher-side CA + one-time root install UX (task #20); `p256` signing review; hybrid
  X25519MLKEM768; `sha2`/`hmac`/`hkdf` audit check; HTTP keep-alive (each request is a new TLS session today).

- **[metal] 2026-11-07 19:00 (`22c2120-TLS`):** keep-alive reuse confirmed; real browser over HTTPS negotiated
  **X25519MLKEM768** (`pq_hybrid=7`) and rendered live data; an 80-connection flood: 24 served, the rest
  refused at TCP (8 slots), HTTPS answered **8 ms** right after; counters `failed_closed=0 tls_errors=0
  timeouts=0 faults=0 restarts=0`, sensor `faults=0 rx_lost 0/0`.

## P-256 signing — usage review (2026-11-07)

What the device signs: only the TLS 1.3 `CertificateVerify` transcript hash, with an SRK-derived key that lives
in the EL0 server's heap (never on disk, never in the kernel). Properties of the path as used:
- **Nonce:** RFC 6979 deterministic (`p256::ecdsa::SigningKey::try_sign`) — no dependence on the entropy pool,
  so a weak or failed RNG cannot cause nonce reuse (the classic ECDSA key-recovery failure).
- **Encoding:** DER, as TLS requires; the scheme is fixed to `ecdsa_secp256r1_sha256` (nothing else offered).
- **Timing:** the crate aims for constant-time scalar arithmetic but documents that this is not thoroughly
  assessed; signing is reachable by any network client that can open a handshake. Mitigations available if
  a review finds leakage: rate-limit handshakes per source (the kernel already counts them), or move signing
  to a constant-time-verified implementation.
- **Source review of the signing path (2026-11-07, `ecdsa` 0.16.9 / `p256` 0.13.2 / `primeorder` 0.13.6):**
  `hazmat::sign_prehashed` computes `k⁻¹` with `Scalar::invert` (Fermat exponentiation by the fixed
  `n−2` — no data-dependent branch) and `R = k·G` with `primeorder::ProjectivePoint::mul`: a fixed 4-bit
  window, the same double/add sequence for every scalar, each table lookup scanning all 15 entries with
  `conditional_assign` (no secret-indexed load), complete addition formulas (identity handled uniformly).
  `s = k⁻¹(z + r·d)` is plain field arithmetic. **No secret-dependent branch or memory index on the path.**
  Residual (not decidable from source): compiler output and A76 micro-architecture (e.g. variable-latency
  multiply) — mitigated by the handshake rate limit; a dudect-style timing measurement on the CM5 is the
  remaining empirical check (Board).

## Consequences

- No unaudited all-in-one provider in the product; a small reviewable surface (one suite, server only).
- `p256` signing is the weakest-reviewed link; it signs only the handshake transcript with a device key —
  documented as an open risk until reviewed.
- The CA flow couples to the browser flasher (task #20, another session's ownership) — the device side
  (D3 key derivation + publishing the public key + loading `MCTLS.CRT`) is built here; the flasher side is
  coordinated with that session.

## References

ADR 0002 (crypto agility / PQC), ADR 0037 D3 (owner auth), ADR 0050 (D2, D5), `docs/design/tls-el0-spike/`,
NCC Group RustCrypto AES-GCM/ChaCha20-Poly1305 review (2020), Quarkslab dalek review (2019), zkSecurity p256
review (2025).

## Update 2026-11-10 (operator decision, recorded — the decisions above are unchanged)
One **HookProbe factory CA** signs every unit's Mission Control certificate (not a per-customer CA). It keeps
the name constraints of `tools/mctls-provision.py` (heqk.local + private address space only), so a leaked
factory CA key cannot mint certificates for any other name. The provisioning station passes it as `--ca-dir`;
the default SAN is `heqk.local` + `10.99.0.1`. The device side is CA-agnostic (it serves the chain in
`MCTLS.CRT`); only tool defaults and wording changed.

