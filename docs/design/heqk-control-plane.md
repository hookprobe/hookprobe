# heqk control-plane connectivity — Track C / Milestone M4 scoping

> **Historical scoping record (banner 2026-11-09).** The current state of this subsystem is `os/kernel/docs/design/heqk-control-plane.md` (reconstructed from the code; the copy `os/kernel/validate.sh` resolves). This file keeps the earlier scoping detail; where they disagree, the os/kernel copy wins.


> **Honesty header (read first).**
> - **PQC-TLS is a MAJOR NEW BUILD, not an integration.** ADR 0002 §3 records the plain truth
>   this doc confirms in the tree: *"no TLS/rustls stack exists in this tree yet"* and `tls_kex`
>   / `tls_auth` are **Roadmap**. M4.2 is the single largest new piece of Track C to date.
> - **There is NO key-exchange primitive anywhere in heqk.** The `no_std` crypto present is
>   **signatures + symmetric only** (Ed25519, SLH-DSA, SHA-256, HMAC, HKDF, a SHA-256-CTR
>   keystream). **No ML-KEM (FIPS 203), no Kyber, no X25519, no ECDH, no P-256** — and **no
>   standard AEAD** (no AES-GCM, no ChaCha20-Poly1305). A hybrid PQC KEX has to be brought in
>   as **new `no_std` crates**; it cannot be assembled from what is here.
> - **The standalone / air-gapped invariant is SACRED (CLAUDE.md core invariant).** Everything in
>   M4 is **ADDITIVE**. A device with zero network runs a full local SOC — detect, enforce,
>   self-heal, persist, roll back — with **no account, no DHCP lease, no control plane, no TLS**.
>   M4 must never introduce a code path where connectivity is a precondition for local function.
> - **Real network = metal.** Stack logic, client state machines, the TLS/handshake crypto, and
>   the enrollment protocol are QEMU/host-provable. The real NIC datapath at line rate, a real
>   DHCP/DNS server, a real MSSP endpoint, EL0-isolation of the net service, and real-network
>   timing are **Gate R (CM5 silicon + a real network)**.
> - **Docs-ahead-of-kernel (Track-C standing caveat):** this is a SCOPING doc. M4 is `⬜ (no
>   TCP/TLS today)` in `docs/roadmap/BuildPlan.md` Track C. Nothing below is built yet except the smoltcp
>   ARP selftest (`PH6-net`, behind the `netsvc` feature, OFF by default).

**Milestone:** Track C / **M4 — Control-plane connectivity.**
**Predecessors (done, QEMU-green):** M1 (substrate + hybrid boot signing), M2 (detection,
`packet::verdict` rule plane), M3 (persistence + on-device A/B OTA — the **`pull` transport is
explicitly M4's job**, `kernel/src/ota.rs` §"The pull source").
**Canon:** ADR 0002 (crypto/PQC posture), ADR 0004 (secure-edge envelope — HTP-evolved,
kill-switch/PBR/NAT/TUN), ADR 0009 (edge/cloud split), ADR 0043/0044 (heqk substrate),
`docs/design/heqk-persistence.md` (M3.4 OTA), `docs/roadmap/BuildPlan.md` Track C M4 row.
**Author:** os-architect. **Deciders (build-time):** os-architect / security-auditor.

---

## 1. What heqk's net stack has TODAY (and what it does not)

heqk already has a real, verified TCP/IP-capable path — **PH6net** — with a genuinely
strong security property. It does **not** yet have a single network client (DHCP/DNS/NTP),
any TLS, or any enrollment.

### 1.1 The layers that exist

| Layer | File | Trust domain | Status |
|---|---|---|---|
| **Frame parser** (Ethernet→VLAN→IPv4/IPv6→TCP/UDP, bounds-safe, no `unsafe`) | `kernel/src/net.rs` | **EL1 / TCB** | ✅ built, host-unit-tested. Feeds the rule plane. |
| **Signed rule plane** (`packet::verdict` → PASS/DROP, port + verdict) | `kernel/src/packet.rs` (+ `rules.rs`, `verdict.rs`) | **EL1 / TCB** | ✅ M2 — the IDS/IPS enforcement point. |
| **P17 net-class queue** (`rx_publish` / `tx_drain`, per-slot ownership, dual-gate) | `kernel/src/netq.rs` | **EL1↔EL0 boundary** | ✅ ABI built. The kernel-side gate is done; the EL0 consumer that rides it on metal is the follow-up. |
| **PH6 smoltcp integration** (`RuleGatedDev` `phy::Device`, ARP selftest) | `kernel/src/netsvc.rs` (`#[cfg(feature = "netsvc")]`) | *designed EL0*, runs in-image today | 🟡 QEMU/host selftest only (`smoltcp` 0.13, `no_std`). Feature OFF by default. |
| **virtio-net** (QEMU transport) | `arch-aarch64/src/virtio.rs` | EL1 | ✅ QEMU datapath. |
| **RP1 GEM (`end0`) real NIC** | `RP1_GEM_BRINGUP.md` | EL1 (isolate to EL0 later) | 📋 designed (polled RX), **not implemented**. |
| **RTL8111 (`eth1`) 2nd NIC** | `RP1_ETH2_RTL8111.md` | EL1 | 📋 designed; gated behind BCM2712 **PCIe RC1 training** (the real cost). |
| **Device-class transport (sDDF-borrow, untrusted-driver hardening)** | `DEVICE_CLASS_TRANSPORT.md` | EL1↔EL0 | 📋 designed, not implemented. |

### 1.2 The security property (why this shape, and why it must survive M4)

**PH6net puts smoltcp ABOVE the rule plane, never beside it** (`netsvc.rs` header,
`OVERLAY_CONVERGENCE.md` §A3.3). A frame is admitted to the userspace stack **only if
`packet::verdict` PASSes it** (`RuleGatedDev::ingress` / `netq::rx_publish`), and any frame
the stack emits is put on the wire **only if it PASSes again** (`TxTok::consume` /
`netq::tx_drain`). Consequences that M4 inherits as hard constraints:
- A smoltcp parser bug is **unreachable** by traffic the rules reject — a DROP frame never
  enters the ring.
- A **fully compromised IP stack still cannot emit** a frame the signed rules reject: no C2
  beacon, no spoofed ARP, no scan pattern, no covert exfil. The stack is a *client* of the
  IPS, never a bypass. **This is the whole reason the stack can be EL0-isolated and untrusted.**
- The netq ABI is deliberately **per-slot ownership, not head/tail** — there is no EL0-writable
  index the kernel would trust (`netq.rs` header, audit M-7). `len` is clamped, never used to
  index. **Any M4 socket/TLS code that grows the EL0 surface must keep this discipline.**

### 1.3 What it does NOT have (the M4 gap)

- **No exercised TCP.** The only thing PH6net does today is answer **one ARP** for its own IP
  (`netsvc_selftest`), plus a negative case proving the gate DROPs a UDP:4444 threat. **No TCP
  connection has ever been opened** — smoltcp *can* do TCP; heqk has never driven it.
- **No DHCP client** — the IP is hardcoded (`192.0.2.1/24`) in the selftest.
- **No DNS client / resolver** — `docs/roadmap/BuildPlan.md` marks the sinkhole/RPZ line `⬜ no resolver`.
- **No NTP / time-sync client** — the kernel has `CNTPCT_EL0` monotonic ticks only; no wall clock.
- **No TLS of any kind** (see §2).
- **No enrollment / control-plane / MSSP client, no HTTP(S) fetch** — the M3.4 OTA `pull` is a
  stub source (`ota.rs`: *"real network fetch from the registry / control plane is M4"*).
- **No real NIC on metal** — QEMU virtio-net works; RP1 GEM is designed-not-built; the EL0-isolated
  netq service + TRNG seed + PCR3 measurement is the deferred metal half (`netsvc.rs` header).

---

## 2. The PQC crypto reality — the load-bearing scoping question

**This section decides how much of PQC-TLS is assemblable vs must be built.** The answer is:
**auth is half-present; the KEX and the AEAD are entirely absent.**

### 2.1 What the `no_std` crypto actually provides

| Primitive | Where | Class | TLS-usable as… |
|---|---|---|---|
| **Ed25519** (`ed25519-compact` 2, `no_std`) | `boot-abi/src/verify.rs` | classical **signature** | a classical **auth** leg |
| **SLH-DSA-SHA2-128s/f** (`fips205` 0.4, FIPS 205, `no_std`) | `boot-abi/src/verify.rs`, `seal.rs` refs | **PQ signature** (stateless hash-based) | a PQ **auth** leg |
| **SHA-256** (incremental `Hasher` + `digest`) | `boot-abi/src/sha256.rs` | hash | TLS transcript hash / HKDF core ✅ |
| **HMAC-SHA256** | `boot-abi/src/kdf.rs` | MAC | HKDF PRF / Finished MAC ✅ |
| **HKDF-Extract / Expand** | `boot-abi/src/kdf.rs` | KDF | TLS 1.3 key schedule ✅ |
| **SHA-256-CTR keystream** (`ctr_xor_nonce`: block = `SHA256(key‖nonce‖ctr)`) | `boot-abi/src/kdf.rs` | stream cipher | confidentiality, but **NOT a standard AEAD** |
| **Encrypt-then-MAC AEAD** (CTR + HMAC, `HQKSEAL1`) | `kernel/src/seal.rs` | AEAD-equivalent | works for a *custom* channel, **not** a TLS 1.3 cipher suite |
| **Constant-time compare** (`ct_eq`) | `boot-abi/src/kdf.rs` | util | ✅ |

### 2.2 What PQC-TLS needs — and what is missing

A TLS 1.3-class hybrid-PQC handshake (the ADR 0002 `tls_kex = ml-kem-768+x25519`,
`tls_auth = ml-dsa-65+ecdsa-p256` target) needs four things. Present vs missing:

| Handshake element | Needed | Present in heqk? | Gap |
|---|---|---|---|
| **KEX / key agreement** | hybrid **ML-KEM-768 (FIPS 203)** + **X25519** | ❌ **NEITHER** | **The load-bearing gap.** No KEM crate, no ECDH, no curve arithmetic anywhere. **Two new `no_std` crates** (e.g. RustCrypto `ml-kem` + `x25519-dalek`), shared-secret combine via the **existing HKDF**. |
| **AEAD (record protection)** | AES-128-GCM **or** ChaCha20-Poly1305 (TLS 1.3 mandatory) | ❌ none (only SHA-256-CTR+HMAC EtM) | **New crate** for a standards-compliant suite (`chacha20poly1305` is `no_std`, matches ADR 0004's chosen AEAD), **or** a deliberate non-standard channel over the present EtM (see §2.3). |
| **Handshake state machine** | TLS 1.3 (or a Noise-style authenticated channel) | ❌ none; **no rustls** (rustls is `std`-heavy — not a drop-in) | **New code**, `no_std`. Fork below. |
| **Auth (peer identity proof)** | hybrid **ML-DSA-65 + ECDSA-P256** (ADR 0002 target) | 🟡 **partial** — heqk has **Ed25519 + SLH-DSA**, *not* ML-DSA-65 / ECDSA-P256 | Present sigs can carry a hybrid auth leg *if* the suite is `ed25519+slh-dsa`; matching the ADR 0002 target verbatim needs **ML-DSA-65** (`ml-dsa`, exists in the Linux tree, not in heqk kernel) **+ ECDSA-P256** (absent). |

**Bottom line:** roughly **one of four** handshake elements (auth) is half-present; **the KEX is
0% present and is unbuildable from existing primitives** (a KEM is not derivable from signatures
or hashes). This is why M4.2 is a major new build, not an integration.

### 2.3 Fork to decide early (M4.2 sub-plan): standards-TLS vs Noise-over-present-crypto

There are two coherent ways to get a hybrid-PQC secure channel, and ADR 0002 and ADR 0004
already point in *different* directions:

- **(A) rustls-class TLS 1.3** — needed if the control plane / MSSP endpoint speaks standard
  HTTPS (the likely reality). Requires ML-KEM + X25519 + a standard AEAD + a `no_std` TLS 1.3
  handshake. Biggest surface; best interop; **ADR 0002's stated `tls_kex`/`tls_auth` target.**
- **(B) HTP-v2 Noise-style channel** — **ADR 0004's actual decision** for edge↔edge / mesh /
  fleet: a Noise-pattern authenticated hybrid **X25519+ML-KEM-768** DH, mutual **Ed25519/ML-DSA**
  auth, **ChaCha20-Poly1305** AEAD, PUF-anchored identity. This is *not* rustls; ADR 0004 §36
  says explicitly *"do not hand-roll… use audited crates composed into HTP's framing."*

**Both need the identical missing primitives** (ML-KEM-768, X25519, a real AEAD). The KEX/AEAD
crate work is shared; only the handshake *framing* differs. **Recommendation:** bring in the
KEX+AEAD crates once (M4.2a), then build the framing the endpoint actually requires — likely
**(A) rustls-class for the MSSP HTTPS link** (interop with a cloud control plane) and **(B) HTP-v2
for edge mesh** (ADR 0004, M4.4). Do **not** hand-roll the KEX; do **not** ship the SHA-256-CTR
EtM as the transport cipher (it is fine for at-rest sealing, not vetted as a wire AEAD).
Crypto-agility (ADR 0002 §1): whichever lands, the suite is **manifest policy**, and the CBOM
must report `tls_kex`/`tls_auth` honestly — a roadmap leg counts **quantum-vulnerable** until
the ML-KEM code actually runs.

---

## 3. Phased M4 plan (each phase = a testable gate)

The stack is built **bottom-up over the existing smoltcp/netq**, so every phase has a QEMU gate
before any silicon. The standalone-no-account invariant is a **precondition on every phase**.

### M4.1 — Net configuration: DHCP + DNS + NTP over smoltcp (**recommended first target**)
Drive smoltcp's TCP/UDP for real for the first time; add three client state machines.
- **DHCPv4/v6 client** — obtain address/route/DNS over UDP (smoltcp has a DHCP socket). Must
  degrade to **static / link-local / last-known** when no server answers (standalone path).
- **DNS stub resolver** — A/AAAA/PTR over UDP:53; feeds the "refuse a NAME, never a PACKET"
  sinkhole line (`docs/roadmap/BuildPlan.md`). No lease/resolver ⇒ device still fully local.
- **SNTP client** — set a wall clock from NTP (UDP:123); until then, `CNTPCT_EL0` monotonic
  only. A trustworthy clock matters for TLS cert validity in M4.2 (chicken/egg: bootstrap with
  a signed roughtime-style or build-stamped floor, then refine — surface in the M4.2 sub-plan).
- **Gate `P17-netcfg` (QEMU):** against QEMU user-net / a synthetic server, the device acquires
  a lease, resolves a name, and steps its clock — **and every DHCP/DNS/NTP frame passes through
  `packet::verdict` both directions** (the PH6net property holds for real UDP, not just ARP).
  **Negative:** no server ⇒ device boots to a full local SOC on static/last-known config.
- **Why first:** smallest new surface, no new crypto, entirely QEMU-provable, and it is the
  substrate M4.2/M4.3 stand on. **This is the tractable beachhead.**

### M4.2 — PQC-TLS (**the big central piece — its own sub-plan**)
Bring up a hybrid-PQC secure channel over the M4.1 stack. Sequence:
- **M4.2a — KEX + AEAD crates:** integrate `no_std` **ML-KEM-768** + **X25519** and a standard
  **AEAD** (ChaCha20-Poly1305); combine shared secrets through the **existing HKDF**; wire into
  the manifest `crypto` suite (agility). **Gate:** KAT vectors pass in QEMU/host; CBOM flips
  `tls_kex` from roadmap→implemented **only when the code actually runs**.
- **M4.2b — handshake:** build the chosen framing (§2.3 fork) — TLS 1.3-class and/or HTP-v2
  Noise — with hybrid auth (present **Ed25519+SLH-DSA**, or the ADR target **ML-DSA-65+ECDSA**
  if adopted). **Gate `P18-tls` (QEMU/loopback):** a full handshake completes over a
  **loopback / synthetic transport**, negotiates the hybrid suite, and **fails closed** on a
  bad KEM share, a bad signature, and a downgrade attempt — no plaintext on any failure path
  (mirror `seal.rs`'s EtM discipline).
- **Honesty:** this is the largest new build in Track C; ADR 0002 must not be read as "TLS is
  coming for free." Budget it as a security-auditor-gated sub-milestone with an independent
  crypto review (ADR 0004 §51 — a ProVerif/formal pass on the handshake).

### M4.3 — MSSP enrollment + authenticated update fetch
The additive control-plane layer. **Reuses M3.4 OTA + device identity; adds only transport.**
- **Enrollment:** device presents its **software-PUF / TPM-bound identity** (ADR 0002 §3 device
  identity — Ed25519 software-PUF today, re-derived each boot, never stored) over the M4.2
  channel; receives a tenant binding. **Standalone invariant, explicit:** enrollment is a
  **state transition on an already-fully-functional device** (mirrors the Linux `claim.rs`
  Unclaimed→Claimed→Enrolled), **never** a boot precondition. Un-enroll returns to standalone.
- **Authenticated update fetch:** provide the M3.4 `pull` transport — fetch a signed candidate
  from the registry/control plane over M4.2, hand the bytes to the **existing** `ota.rs`
  state machine + `boot-abi/verify.rs` (hybrid Ed25519+SLH-DSA + SVN floor). **No second trust
  root** — the transport authenticates the *channel*; the image is verified by the *same boot
  keys* regardless of how it arrived (a compromised control plane still cannot ship an image
  hboot would reject).
- **Gate `P19-enroll` (QEMU):** against a fake control plane — enroll over M4.2, pull a signed
  candidate, feed `ota.rs` stage→verify→flip; a below-floor/bad-sig candidate is refused;
  **un-enrolled and air-gapped runs identical local SOC.**

### M4.4 — ADR 0004 secure-edge envelope over the native stack
Re-implement the "crown jewel" operational envelope on heqk's stack (ADR 0004 heqk footer:
*"the operational envelope must be re-implemented on heqk's native network stack"*).
- **Kill-switch** (no plaintext leaks if the tunnel drops), **PBR/fwmark** routing, **NAT**,
  **TUN**-equivalent — as native heqk constructs gating egress through `packet::verdict`
  (the envelope is *policy on top of* the rule plane, not a bypass of it).
- **Gate `P19-edge` (QEMU):** tunnel-down ⇒ WAN egress fail-closed (kill-switch); a non-tunneled
  WAN-bound packet that would leak is CUT; the anti-replay window + msg1-DoS guard hold.
- **Fork note:** this is where HTP-v2 (ADR 0004 path B, §2.3) lands if adopted for edge mesh.

**Status (2026-07-30) — the DECISION half landed; the DATAPLANE half is scoped, not built.**
The `[P19-edge]` gate proves, in QEMU, the three pieces that are pure decision/state logic:
1. **Anti-replay window** — RFC 6479 sliding bitmap on the transport receiver (`AntiReplayRx`,
   `kernel/src/securechannel.rs`), RFC 4303 §3.4.3 order.
2. **msg1-DoS guard** — WireGuard/DTLS-1.3 load-triggered stateless cookie + token-bucket
   (`Msg1DosGuard`, `kernel/src/edge.rs`); a forged/replayed flood costs one HMAC, never ML-KEM.
3. **WAN-egress kill-switch** — fail-closed, riding `netq::tx_drain`→`packet::verdict`
   (`edge::egress_allowed`): **enrolled + tunnel down/compromised ⇒ WAN cut**, while LAN + local
   SOC + the PoP-reconnect carve-out stay up; **never-enrolled/standalone/air-gapped ⇒ never
   arms** (the air-gap invariant — a standalone device is a valid steady state, never bricked).

#### The un-built remainder — the SASE dataplane (scope, do NOT read as built)
The rest of ADR 0004's envelope — **PBR (policy routing LAN→WAN/tunnel), NAT, and the encrypted
TUN tunnel to the super-PoP** — is a subsystem the **size of M2/M3** and is **NOT built**. It
splits cleanly into a QEMU-provable half and a metal (Gate R) half, and should be phased so each
phase carries its own gate and its own air-gapped negative case:

| Piece | QEMU-provable (decision/logic) | Metal (Gate R) — real datapath |
|---|---|---|
| **PBR / fwmark** | route-selection *decision* (mark a flow "tunnel" vs "direct WAN" vs "LAN"; a fwmark→table map; the kill-switch's WAN/PoP/LAN scope classifier is the seed of this) | line-rate per-packet routing on RP1 GEM / RTL8111; real multi-WAN failover + roaming |
| **NAT** | the translation *table* + rewrite *logic* (conntrack-equivalent tuple map, checksum-delta math), QEMU loopback vectors | line-rate rewrite on real NICs; hairpin/PMTU on silicon |
| **TUN tunnel to PoP** | the M4.2b Noise session *is* the tunnel key schedule; framing/encapsulation (encap header, MTU/fragment logic) provable in loopback | the real UDP/TUN datapath + the **real `super-PoP`** (a live remote endpoint, not an in-process peer); real RTT/MTU/rekey-under-loss |
| **WAN failover / roaming** | the failover *state machine* (which WAN is primary; health-probe decision) | real dual-WAN (`wwan1`) + PPPoE/DHCP-PD on metal (V1 WAN dual-stack reference) |

**Recommended phasing (each a gate with an air-gapped negative case):**
- **M4.4a (this phase, DONE):** kill-switch decision + anti-replay + msg1-DoS — `[P19-edge]`.
- **M4.4b:** PBR/fwmark **decision** + NAT **table/rewrite logic** — QEMU loopback vectors, no
  new datapath. Reuse `edge::egress_scope` as the routing-scope seed. Gate: a marked flow selects
  the tunnel table; a LAN flow selects direct; a would-leak flow is cut (extends the kill-switch).
- **M4.4c (metal, Gate R):** the encrypted **TUN** to a **real super-PoP** over the RP1 GEM
  datapath, line-rate NAT/PBR, real WAN failover/roaming. This is where ADR 0004's HTP-v2 tunnel
  actually carries traffic; it depends on M4-metal NIC bring-up (P7) and is honestly the largest
  remaining lift. **Do not claim any of M4.4c until it runs on silicon against a real PoP.**

**Honesty:** M4.4 today is the **decision/state** layer (kill-switch fail-closed logic,
anti-replay, msg1-DoS) — QEMU-green. The **line-rate PBR/NAT/TUN dataplane + the real super-PoP
tunnel** are unbuilt and metal — scoped above, not faked.

---

## 4. QEMU-provable vs metal (Gate R) split

**The crypto, the client state machines, the handshake, and the enrollment protocol are
QEMU/host-provable. The real NIC datapath, EL0-isolation of the net service, real servers, and
real-network timing are metal.**

| M4 piece | QEMU-green | Needs CM5 silicon + real network (Gate R) |
|---|---|---|
| DHCP/DNS/NTP client **state machines** (M4.1) | ✅ over QEMU user-net / synthetic server | real DHCP/DNS/NTP **server** + real lease/RA timing |
| PH6net verdict-gating on real UDP/TCP (M4.1) | ✅ (extends the ARP `PH6-net` gate) | line-rate frames on RP1 GEM |
| **ML-KEM-768 / X25519 / AEAD** primitives (M4.2a) | ✅ pure logic — **KAT vectors, fully QEMU/host** | — (crypto is arch-agnostic; TRNG seed quality is metal) |
| **PQC-TLS handshake** (M4.2b) | ✅ over **loopback / synthetic transport** | handshake against a **real MSSP TLS endpoint** + real RTT/MTU |
| Enrollment protocol + un-enroll (M4.3) | ✅ against a **fake control plane** | real `mssp.hookprobe.com` tenant, real tokens |
| OTA `pull` transport feeding `ota.rs` (M4.3) | ✅ fetch→stage→verify→flip logic | real registry + the M3 metal slot-flip/watchdog (already Gate R in M3) |
| Kill-switch / PBR / NAT / TUN **decisions** (M4.4) | ✅ fail-closed logic, route selection | real TUN datapath + real WAN failover/roaming on silicon |
| **Real NIC datapath** (RP1 GEM `end0`) | ❌ QEMU can't model `rp1-gem` | ✅ polled RX/TX, PHY reset, RGMII clocks |
| **2nd NIC** (RTL8111 `eth1`) | ❌ | ✅ **+ BCM2712 PCIe RC1 training** (the real cost) |
| **EL0-isolated net service** over netq + TRNG seed + PCR3 measurement | 🟡 netq ABI + gate logic QEMU-testable | ✅ the actual EL0 isolation + hardware TRNG seed + measurement on metal |

**Rough split:** **~70–75 % of M4 is QEMU-green** — the entire crypto build (KEX/AEAD/handshake
are pure logic with KATs), the three client state machines, the enrollment protocol, and the
envelope *decisions* all prove over QEMU user-net + loopback + a synthetic control plane.
**~25–30 % needs silicon + a real network** — the RP1 GEM (and, more expensively, RTL8111/PCIe
RC1) datapath, the EL0-isolation + TRNG + PCR3 half of PH6net, real DHCP/MSSP servers, and
real-network timing (RTT, MTU, lease/RA, WAN failover). This mirrors M2/M3's ~70/30 shape.
**Caveat:** the QEMU-green % is *volume*, not *risk* — M4.2's handshake correctness carries the
most residual security risk and needs an independent crypto review regardless of gate colour.

---

## 5. Recommended first target

**Start with M4.1 (DHCP + DNS + NTP over the existing smoltcp).** It is the tractable beachhead:
smallest new surface, **no new crypto**, entirely QEMU-provable against QEMU user-net, it forces
heqk to drive smoltcp's TCP/UDP for the first time (today only ARP is exercised), it extends the
proven `PH6-net` verdict-gating property to real UDP both directions, and it is the substrate
M4.2/M4.3 stand on. Its negative gate directly re-proves the sacred invariant: **no server ⇒ full
local SOC on static/last-known config.**

**Flag M4.2 (PQC-TLS) for its own careful sub-plan** — it is the central load-bearing piece and
the largest new build. Sequence it KEX+AEAD crates first (M4.2a, KAT-gated, QEMU) → handshake
(M4.2b, loopback-gated, security-auditor + independent crypto review) → only then M4.3 enrollment
rides on top. Do not let the doc-level ambition ("hybrid-PQC TLS") obscure that **the KEX does
not exist in the tree and must be brought in as new `no_std` crates.**

---

## 6. Residual risks & open decisions

- **No KEX = new crate dependency.** ML-KEM-768 (RustCrypto `ml-kem`) + X25519 (`x25519-dalek`)
  must vet clean as `no_std` on bare-metal aarch64. Their TRNG seed on metal is a real assurance
  question (today PH6net's smoltcp PRNG is seeded from a constant in QEMU; production wants the
  hardware TRNG + PCR3 measurement — the deferred metal half).
- **AEAD choice.** ChaCha20-Poly1305 (ADR 0004's AEAD, `no_std`) is recommended over hand-rolling;
  the present SHA-256-CTR+HMAC EtM is fine for at-rest sealing but is **not** a vetted wire AEAD.
- **Auth-leg mismatch.** ADR 0002 names `ml-dsa-65+ecdsa-p256` for TLS auth; heqk has
  `ed25519+slh-dsa`. Decide whether M4 uses the **present sig pair** (cheaper, already vetted for
  boot) or adopts the ADR target (needs ML-DSA-65 + ECDSA-P256, both new to the kernel). Record
  in an ADR + the manifest suite; keep the CBOM honest either way.
- **Standards-TLS vs HTP-v2 fork (§2.3)** — resolve which framing the MSSP endpoint requires
  before M4.2b; the KEX/AEAD work is shared, the framing is not.
- **Clock bootstrap for TLS.** Cert validity needs a wall clock before NTP is trusted — bootstrap
  from a build-stamped floor / signed time, refine via SNTP. Own item in the M4.2 sub-plan.
- **Standalone invariant is testable, not aspirational** — every M4 gate carries an air-gapped
  negative case. A regression here is release-blocking.

---

## M4.2b security-auditor review — verdict: GO (loopback), with tracked metal/M4.3 conditions

The PQ-hybrid Noise handshake (`kernel/src/securechannel.rs`) passed an adversarial
security-auditor review (2026-07-29). The Noise rev-34 state machine, the AEAD
nonce-never-reuse invariant, the transcript/Ed25519-signature binding (no UKS /
misbinding), the ML-KEM implicit-reject handling (KEM ss never trusted before the AEAD
gate), the hybrid_combine (HKDF over two fixed-length secrets, "secure if either leg
holds"), and the fixed suite (no downgrade surface) were all **verified correct**; the
loopback selftest does **not** false-pass. **No must-fix correctness bug.** Verdict: **GO**
to commit as a loopback-proven phase.

**Tracked conditions — these do NOT block the loopback commit; every one BLOCKS the
metal / M4.3 network promotion (Gate R):**

> **M4.3 update (2026-07-29): conditions 1, 2, 4 CLOSED; 3 PARTIAL.** The
> `[P19-enroll]` gate (QEMU) proves the fail-closed entropy structure, the heap-free
> fixed buffers, and the selftest-gating of `key_for_test`. See `kernel/src/entropy.rs`,
> the `Buf`/`encrypt_into`/`decrypt_into` rework in `kernel/src/securechannel.rs`, and
> `kernel/src/enroll.rs`. Conditions 5/6/7 remain deferred (M4.4 / CBOM / roadmap).
>
> **M4.4 update (2026-07-30): condition 5 CLOSED (#9 anti-replay + N1 msg1-DoS).** The
> `[P19-edge]` gate (QEMU) proves an **RFC 6479** sliding-bitmap anti-replay window on the
> Noise transport RECEIVER (`ReplayWindow`/`AntiReplayRx` in `kernel/src/securechannel.rs`:
> in-order + in-window reorder accepted, exact-replay + below-window rejected, a forged
> record fails AEAD and never advances the window — RFC 4303 §3.4.3 order) and a
> WireGuard/DTLS-1.3 (RFC 9147 §5.1) **load-triggered stateless-cookie + token-bucket**
> msg1-DoS guard (`Msg1DosGuard` in `kernel/src/edge.rs`: a forged/replayed msg1 flood is
> rejected pre-crypto — the only work forced is one keyed HMAC — while a cookie-vouched peer
> reaches the expensive path). Defense-in-depth: `ResponderStatic::from_seeds` is now
> `securechannel-selftest`-only (the device is always the initiator; no responder static on
> metal). **Remaining: 3 (dalek-zeroize, partial), 6 (CBOM `kem-0.3.0-pre` — *resolved 2026-11-09: kem 0.3.0 final, ml-kem 0.3.4*), 7 (ML-DSA-65
> co-signature).**

1. **✅ CLOSED (M4.3) — Entropy (highest consequence).** `entropy.rs` makes a seeded path
   **structurally impossible on metal**: `MetalEntropy<HwTrng>` is the ONLY production
   `EntropySource` and it **fails closed** (no seed, no timer, no zeros, no partial fill) if
   the TRNG is dry; the seeded `TestEntropy`/`StubTrng` doubles live behind
   `securechannel-selftest`, which a `compile_error!` refuses to build together with `cm5`;
   the ephemeral fields are private with `from_entropy` the only production constructor; and
   `boot_health_assert()` is the boot-time entropy-health assertion (proven to fail closed on
   the no-TRNG QEMU target). *Residual (Gate R):* the `HwTrng` hardware leaf (BCM2712 RNG200 /
   FEAT_RNG) is not yet wired — metal secure-channel therefore **refuses** rather than runs
   until that driver lands, which is the correct fail-closed posture.
2. **✅ CLOSED (M4.3) — Fixed buffers.** Every transport/handshake `alloc::Vec` is gone: the
   handshake builds into fixed `Buf<N>` stack buffers and the transport hot path is
   `encrypt_into`/`decrypt_into` over caller-owned slices. `[P19-enroll]` proves repeated
   handshakes + transport records grow the bump heap by **0 bytes**. No `alloc` symbol remains
   in `securechannel.rs`.
3. **🟡 PARTIAL — Zeroize.** The raw `ss_*`/`dh_*` shared-secret arrays are volatile-scrubbed
   after folding (`scrub32`). Enabling the `zeroize` crate feature on the dalek types (so their
   internal scalars scrub on drop) is still **deferred** (Gate R hardening).
4. **✅ CLOSED (M4.3) — `key_for_test()`** — feature-gated behind `securechannel-selftest`, out
   of the metal profile (with the whole `[P19-noise]`/`[P19-enroll]` seeded harness).
5. **✅ CLOSED (M4.4) — Anti-replay window + msg1-replay DoS.** An **RFC 6479**
   sliding-bitmap window on the Noise transport receiver (`AntiReplayRx`), and a
   WireGuard/DTLS-1.3 load-triggered stateless-cookie + token-bucket **msg1-DoS** guard
   (`Msg1DosGuard`) that rejects a forged/replayed msg1 flood before any asymmetric
   ML-KEM/keygen/verify work. Proven by `[P19-edge]` (QEMU). *Residual (Gate R):* the real
   reordering network + a real flood source are metal, but the window + guard **logic** is
   QEMU-proven.
6. **CBOM/SBOM** entry for the pre-release `kem =0.3.0-pre.0` crate (SHA + "pre-release"),
   upgrade when RustCrypto tags `kem 0.3`.
7. **ML-DSA-65 co-signature** at the auth site (ADR 0002/0004 target — roadmap; KEX is
   hybrid-PQ today, auth is classical Ed25519, which is acceptable now since auth signatures
   are not subject to harvest-now-decrypt-later).

## HTP v2 under the control channel, bench step 1 (2026-12-13)

ADR 0083 moves the control channel onto HTP v2's session layer. The operator's order (2026-12-13): **bench only
first**; the shipping record layer on UDP 7654 does not change until the operator promotes it.

Step 1 is a proof, not a change of the channel: bench feature `htpwire` (QEMU only, in the shipping guard's
forbidden list), gate `[P-htp-rec]` (`HEQK_VALIDATE_FEATX=htpwire`). It links the Conductor's
`os/conductor/htp-wire` unchanged and starts it from the two keys of the kernel's own handshake.

- **The finding:** an HTP v2 transport record is the 8-byte outer header (type, three zero bytes, the receiver
  index) followed by the kernel's record (`LE64 seq`, ciphertext, tag) sealed with that header as associated
  data. This holds byte for byte, across rekeys, and the kernel's record layer writes the four published vectors
  (`htp-v2-vectors.md`) exactly. So the move changes the framing and the session lookup, not the cryptography.
- Each layer opens what the other sealed. A changed index, type, reserved byte or tag is refused by both.
- Sessions on one port are found by index. A forged record, or a replay, from another address moves nothing; the
  real record from a new address moves the session.

**Not built yet (step 2):** the control plane sending and receiving this format, the handshake datagrams under
the same header (types 1 to 3), and the matching side in `onboarding/enrollment/responder-sim`. Until then no
datagram of this format leaves the kernel.

## HTP v2 under the control channel, bench step 2a: the handshake's datagrams (2026-12-13)

The Conductor's answers (#1815, 2026-12-13 18:48Z) settle the two open points of step 2:

- **Streams.** The kernel's streams used to be kept apart by their associated data. Under HTP v2 the header is the
  associated data, and the stream is named by the first sealed byte: 0x10 export, 0x11 sealed evidence frame,
  0x12 evidence acknowledgement, 0x13 the G19 tunnel (`htp_wire::stream`). The byte is under the tag, so a record
  of one stream still cannot be opened as another, and one open gives the stream.
- **Handshake datagrams.** The 4-byte chunk header stays, after the 8 header bytes; the reserved bytes are zero:

  ```text
  type 1:  header (index = the initiator's own) ‖ total_len u16 LE ‖ offset u16 LE ‖ fragment of msg1
  type 2:  header (index = the initiator's)     ‖ responder's index u32 LE ‖ total_len ‖ offset ‖ fragment of msg2
  ```

Built in step 2a (feature `htpwire`, gate `[P-htp-hs]`):

- `securechannel::htp_hs`: `chunk` and `parse` for the two layouts above, around the built `hs_chunk`/`HsReasm`.
- `ControlPlane::set_htp(true)`: from the next handshake on, msg1 goes out as type 1 under an index drawn from
  the msg1 itself (fresh for every handshake, never 0), and only a type-2 datagram for that index is taken as
  msg2. **Off by default, also in a bench build:** nothing turns it on outside the gate.
- The gate: off, the built framing byte for byte; on, an in-kernel responder; a response in the built framing,
  for another index, or an echoed initiation is ignored; the right one completes with crossed keys and both
  indices known. Then the first records of that session in HTP v2's format with the stream byte, both ways, and
  a changed stream byte failing the tag.

The indices are not authenticated by the handshake. Someone who sees our msg1 can send fragments with our index
and disturb the reassembly; the handshake then fails and is retried, as with the built framing today.

**Not built yet (step 2b):** the export, evidence and G19 senders and receivers on HTP v2 records; the matching
side in `onboarding/enrollment/responder-sim`; anything that turns the switch on.

## HTP v2 under the control channel, bench step 2b, part 1: the export stream (2026-12-14)

Feature `htpwire`, gate `[P-htp-export]`. Still nothing on the wire of a running device: the switch is per
exporter, off by default in every build, and nothing outside the gate turns it on.

- `securechannel::htp_rec`: `seal` and `open` for a transport record of the session, on the built record layer:
  `header (type 4, the receiver's index) ‖ LE64 seq ‖ ct ‖ tag`, the header as associated data, the stream number
  as the first sealed byte. The session's one send counter serves built and HTP records alike, so a session can
  be switched without a new handshake. A record that is not type 4 or not for our index is refused before the
  window is touched.
- `Exporter::set_htp(Some(peer_index))`: frames are sealed as records of stream 0x10. `export::mc_open_htp` is the
  consumer's step: it opens the record, takes only the export stream, and accounts the frame as `mc_open` does.
- The gate cross-checks with `os/conductor/htp-wire` both ways: its `Receiver` reads the kernel's record and
  `Inner::parse` gives the export stream's frame; the kernel opens what its `Sender` wrote. The stream numbers in
  the kernel are compared with the crate's.

**Not built yet:** the sealed-evidence frames and their acknowledgements (0x11, 0x12), the G19 tunnel (0x13), the
matching side in `onboarding/enrollment/responder-sim`, and anything that turns a switch on.

## HTP v2 under the control channel, bench step 2b, part 2: the enrollment simulator (2026-12-14)

`onboarding/enrollment/responder-sim --live --htp` speaks the new framing; without the flag it is unchanged.

- The framing code (`securechannel::htp_hs`, `htp_rec`) is under its own feature, `htpframe`, so the simulator
  compiles it from the shared `securechannel.rs` without linking the Conductor's crate. The kernel's `htpwire`
  pulls `htpframe`; both are in the shipping guard's forbidden list.
- Handshake: only a type-1 datagram is a fragment of a msg1, and its index names the device; msg2 goes back as
  type 2 under the device's index with the simulator's own (fresh per session, never 0).
- Records: one open gives the stream. The export stream is accounted as before; a sealed-evidence frame is handed
  to the evidence receiver, and its acknowledgement goes back as a record of stream 0x12 for the device's index.
- Tests: `cargo test` (a session's HTP records by stream and index: export, evidence, an unknown stream, another
  index, a replay, and the built record still opening on the same session) and `--selftest` (both handshake
  messages through the headed framing).

**Not served in this mode: the reach policy.** Its request and answer are sealed today with an empty associated
data and the implicit in-order counter, and HTP v2's list has no stream for them. Asked of the Conductor on #1815
(2026-12-14); until a number is agreed the simulator's HTP mode does the handshake, export and evidence only.

**Not shown: a device against the simulator in this format.** That needs the CM5 with a bench image that turns
the switches on; the CM5 is not restarted while the doc 100 window is open.

## HTP v2 under the control channel, bench step 3: the reach policy on stream 0x15 (2026-12-14)

Feature `htpwire`, gate `[P-htp-reach]`. Stream 0x15 is the reach policy in both directions (`htp_wire::stream::REACH_POLICY`, Conductor #2415). Nothing is switched on in a running device.

- **What changes.** The request (`HEQK-SEG-GET`) and the operator-signed policy are now HTP transport records: the 8-byte header is the AEAD AD, the sequence is explicit, and the stream byte comes first. Before, they used empty AD and the implicit in-order counter.
  - `enroll::reach_req_htp` seals the request for the control plane's index.
  - `enroll::open_reach_policy_htp` opens the answer through a replay window. It accepts exactly one policy on 0x15 and parses nothing else.
- **Trust order is unchanged** and shared by both framings (`enroll::reconcile_with`): floor (C12), TOFU operator key (C10), open, `apply_reach_policy` (signature, tenant, generation, then arm last), persist the floor. The operator signature stays the trust root.
- **Metal path (`segmetal`).** With `htpframe` (`htpwire` pulls seeded entropy and cannot build for metal, so the control plane's HTP mode moved from `htpwire` to `htpframe`), the request and the reconcile use HTP only when the control plane's handshake ran under the HTP header (`ControlPlane::htp_indices`). The reconcile opens its one record through a window over the session's receive key.
- **One receive window per session for both framings**, as the export consumer has; the ADs differ, so a record cannot be re-framed (answer to the Conductor, #1815, 2026-12-14).
- **`[P-htp-export]`** checks the stream numbers 0x10 to 0x15 against the crate.

## HTP v2, bench step 4: the G19 tunnel as stream 0x13 (2026-12-14)

Feature `htpframe` (the gate needs `htpwire`), gate `[P-g19-htp]`. The live tunnel keeps the HQT1 framing on UDP 7655; nothing is switched on. Switching needs the PoP to speak HTP first.

- **The record.** The HTP header (type 4, the PoP's index) is the AEAD AD, then the explicit sequence, then `0x13 ‖ G19 type ‖ body` sealed. Inside stream 0x13 the G19 types are unchanged (DATA 1, KEEPALIVE 2, ASSIGN 3, ADDR_REQ 4, CLOSE 5, CAPS 6). Whether DATA and KEEPALIVE should move to HTP's inner types 1 and 0 is an open question to the Conductor (#1815, 2026-12-14 17:30Z).
- **The rekey is the header epoch.** G19's W4 rekey is the same as `htp-wire`'s; `[P-htp-rec]` shows the record layers are byte for byte the same across rekeys:
  - the sequence's high 32 bits are the epoch;
  - the one-way `REKEY(k)`;
  - the receiver follows up to 4 epochs ahead and keeps the previous one 5 s;
  - the same default policy.
- **No CAPS under HTP.** An HTP peer follows epochs by the spec, so `Tunnel::with_htp` arms the sender at once and sends no CAPS. The HQT1 tunnel keeps waiting for the peer's CAPS.
- **Refused and counted** (`rx_bad`, and `rx_stale` for an old epoch): another index, a replay, a flipped byte, the HQT1 framing, and a verified record on another stream.
- **Code.** `g19::Tunnel::{with_htp, seal_htp, open_htp}`; `open` is split into `open_hqt1`, `open_htp` and one shared tail; `test_sessions` is shared with `[P-g19-rekey]`.
