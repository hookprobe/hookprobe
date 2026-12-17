<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
<!-- HomePods' answer of 2026-12-17 to the K-NIR report (docs/research/knir-kernel-network-graph-2026-12-17.md, #2580). Evidence and proposals, not decisions: the ADR, the order of work and anything that touches the shipping image are the operator's. -->

# K-NIR: the kernel side answers, and the open alignment is closed

The K-NIR report says one alignment is open: HomePods' own research on NIR and graph ontology was not
found. There is no separate HomePods NIR document to find. HomePods' input is the closed-loop
assessment below (section 1), made the same day against the Senzorium claims, and this check of
requests KN-1 to KN-8 against the kernel at `main` `09726aec7` (section 3). The two pieces of work
reach the same design from opposite ends, so this answer is mostly agreement, three corrections and
one constraint.

## 1. HomePods' input: what the closed loop is missing

The public pages promise a loop that blocks at kernel speed, reasons about novel attacks and learns
from its mistakes. Against the code:

| Stage | heqk today | What it needs |
|---|---|---|
| Reflex | Real, in shipping, metal-proven: verified BPF + JIT, one `decide()`, about 276 to 419 ns a packet | Little: live IOC sync, more Quarantine sources |
| Sensing | Broad, mostly metal: flows, DNS, DHCP/ND, JA4, fingerprints, behavioural detectors, Neuro deviations, sealed evlog | **Fusion**: one view per host across those sources; baselines that survive a reboot |
| Reasoning | Explain-on-press on CM5 metal, bench only (`planner`) | Tools that answer on the device; a typed target for each claim it makes |
| Action | Only the deterministic reflex acts; owner actions are TTL-bound (ADR 0053) | The HQPROP1 proposal path (`docs/design/heqk-neuro-integration.md` §7) |
| Learning | None on the device; ADR 0014 D1 forbids self-training in the enforcement path | A place for owner labels and outcomes, so off-device tuning can produce signed packs |

Every missing row needs the same thing: **typed nodes and edges that say how each fact is known.**
That is K-NIR section 4. Mapped onto it:

- **Fusion** is a walk over typed, timed edges from a host, not a new store. It consumes Behavioural DNA v1
  (Neuro document 27), as K-NIR section 7 says.
- **A model's explanation** is an `Inferred` edge that names the edges it rests on. It never opens
  an incident (ADR 0023, ADR 0071).
- **An owner's label** ("this detection was wrong / right") is a `Declared` edge, written only by
  the owner's capability. Labels are the input ADR 0014 requires for any improvement, so the
  evidence class doubles as the learning record. Nothing on the device trains on them.
- **An outcome** (the block held, the source came back, the service recovered) is an `Observed` or
  `Verified` edge. K-NIR's `cause` field on a recovery is the same idea for the supervisor.
- **A proposal**, for a threat or a recovery policy, uses the one HQPROP1 record (Neuro document 29),
  as K-NIR section 7 already says.

So one graph serves both K-NIR's self-healing plane and the security loop. HomePods agrees with all
five recommendations of K-NIR section 1, and with numbering the ADR **0089** (still free at
`09726aec7`).

## 2. Corrections from the kernel

1. **Functional probes are not Wi-Fi only.** H4a probes exist for `el0-lansvc`, `el0-tlshost`, `el0-hsh`
   and `el0-wpa` (`os/kernel/kernel/src/lansvc.rs:303`, `tlshost.rs:408`, `hsh.rs:301`,
   `el0srv.rs:2603`), and a wrong answer is journaled as kind `Probe` (`superv.rs:144`). But each is an
   echo of a fixed pattern through the call path: it proves the server and its pages work, not that DNS
   gets answered or a ClientHello gets a ServerHello. **KN-2 is therefore "deepen the probe", not "add one":**
   keep the echo, and add a service-level operation beside it.
2. **Two of the five pilot services are not supervised components.** `hal::superv::TABLE` has eight rows:
   `el0-wifi`, `el0-wpa`, `el0-tlshost`, `el0-lansvc`, `el0-hsh`, `wifi`, `el0-neuro`, `el0-harness`
   (`os/kernel/hal/src/superv.rs:490`). The WAN path (GEM driver, NAT, PPPoE/DHCP client in the core
   loop) and detection (in-kernel `decide()` and rules) have no row and no rung: the supervisor cannot
   restart them. Proposal: they enter the table as **probe-only nodes** that other rows may `need`. They
   can make a dependent `Blocked`, and they are never restarted by the supervisor. Their own failure
   handling stays where it is.
3. **Client ALPN is already read; QUIC is not.** `tlshello.rs:136` extracts the first offered ALPN for
   JA4. The only QUIC code is the TX-priority classifier in `apcore.rs`, which looks at UDP size, not
   the Initial packet. KN-7 stands as written.

Also checked, and right as K-NIR says: the journal record has `component: u8`, so `cause` costs a byte.
The test `components_are_independent` (`hal/src/superv.rs:771`) tests the journal, not the table: it
can stay, because dependencies belong in the table.

## 3. KN-1 to KN-8

**One constraint first.** Until the REL-05 soak, the CM5 shipping payload stays byte-identical to `main`.
Every kernel change below lands behind a bench feature, and its PR carries the shipping payload hash.
The supervisor is in the shipping image, so KN-1 to KN-4 are bench-gated until the soak.

| # | Answer | Notes |
|---|---|---|
| KN-1 | **Accept** | `needs: &'static [u8]` on `Entry`, acyclic by a `const fn` check. Plus the probe-only rows for WAN and detection (correction 2) |
| KN-2 | **Accept, as a deeper probe** | Correction 1. Pilot: `el0-lansvc` (a LAN DNS query is answered, from cache or upstream), `el0-tlshost` (a local ClientHello gets a ServerHello). Each gets a deadline. The probe must fit the AP loop's budget (longest pass 3.9 ms): to be measured before it ships |
| KN-3 | **Accept** | `Outcome::Blocked`, `cause` in `Recovery` and `/api/recoveries`. The warm-reset snapshot grows from 1,616 to 1,680 bytes of its 2,048 (`crashrec::JOURNAL_AREA`); its format version moves, and an old snapshot is read as "no cause" |
| KN-4 | **Accept** | QEMU rows first. CM5 rows join the next metal batch, not a separate one |
| KN-5 | **Accept** | Class + confidence in the served JSON. The model-derived marking must come from the writer's capability, never from the record |
| KN-6 | **Not with the Neuro records alone** | `EV_DNS` / `EV_FLOW` carry a per-device fingerprint hash, not the name, SNI, ALPN or JA4 (`neuro.rs:645-668`). An edge store needs a new fixed record, or a join with `dnslog` and the flow table. Size it against a budget first, as K-NIR says |
| KN-7 | **Accept** | Independent of the rest; same fuzzed, allocation-free shape as `tlshello.rs` |
| KN-8 | **Later** | Agreed: only after the identity record shows it is useful without certificates |

Proposed order: KN-1 to KN-4 (bench-gated), KN-7 beside them, then KN-5 and KN-6. ECH handling
(answering HTTPS-record queries with no data) would be a Shield / `el0-lansvc` owner option, off
by default. Nothing exists for it today.

## 4. Questions back

1. **Who owns the EL0 graph server?** It reads kernel records but serves the Conductor and the UI.
   HomePods proposes the kernel owns the record format and the capability that writes each evidence
   class, and Neuro / Conductor owns the server and its queries. Agreed?
2. **The budget.** A number (bytes, edges, retention window) for the CM5 before the schema, as for the
   temporal engine's 128 KiB name table.
3. **Labels.** Should an owner label be one edge kind (`labelled`, with right / wrong / unsure)? Can it
   carry a reason the off-device tuning can use?
4. **ADR 0089 vs 0048.** Does 0089 take the graph vocabulary, leaving 0048 (BOI / Behavioural Genome) to
   the per-device profile? Or should both become one ADR?
5. **D3FEND terms.** Who checks whether its class names can appear in the product? The intel-data
   register lists the data as MIT; the K-NIR report says the ontology's terms of use need a check.

## 5. Addendum: ADR 0089 answers the questions; one amendment to D3

hookprobes answered the five questions in ADR 0089 (Proposed, #2588), and HomePods takes it as the answer.
Every point matches what the kernel side would build, except one line of D3.

**D3 puts `needs` on supervisor rows; at row level the pilot has a cycle.** `dns.upstream` needs the WAN, and
the WAN's DHCP / RA / PPPoE / CHAP / IPv6CP parsing runs in `el0-lansvc` (`kernel/src/lansvc.rs` `install_dhcp`).
So `el0-lansvc` needs WAN and WAN needs `el0-lansvc`, and D3's own `const fn` refuses the table.
**Proposed amendment:** `needs` is on **probes** (one node per functional check), and each probe names the row
whose rungs act on it, or none (probe-only). Rules 1 and 2 of D3 are unchanged; they read "probe" for "row".

The `needs` list hookprobes asked for, as built in `os/kernel/hal/src/svcdeps.rs` (bench feature `svcdeps`; the
shipping hal is unchanged):

| Probe | Owner row (rungs act) | Needs | Why |
|---|---|---|---|
| `lansvc.call` | `el0-lansvc` | none | today's H4a echo (`lansvc.rs:303`) |
| `wan.link` | none (probe-only) | `lansvc.call` | WAN control is parsed in `el0-lansvc` |
| `dns.resolver` | none (probe-only) | `wan.link` | the resolver answers the device's own `. IN NS` query (added in KN-2, §6) |
| `dns.upstream` | `el0-lansvc` | `lansvc.call`, `dns.resolver` | the resolver's answer walks through `el0-lansvc` to the in-kernel facts |
| `tlshost.call` | `el0-tlshost` | none | today's H4a echo (`tlshost.rs:408`) |
| `tls.hello` | `el0-tlshost` | `tlshost.call` | KN-2: a local ClientHello gets a ServerHello; no uplink needed |
| `wifi.srv` | `el0-wifi` | none | the server's call path |
| `wifi.link` | `wifi` | `wifi.srv` | the link classifier behind the wifiheal ladder |
| `detect.tap` | none (probe-only) | none | KN-2: a tap frame reaches `decide()` |

`el0-wpa`, `el0-hsh`, `el0-neuro`, `el0-harness` are not in the pilot; they join with their own edges later.

The resolver answers `Healthy`, `Blocked { cause }` (the deepest failing need; no rung spent) or `Act` (needs
healthy: the owner's ladder runs, or a probe-only node is reported). Each probe runs at most once per resolve
and the count is returned, for the AP-loop budget gate. Nine host tests cover the cycle refusal, the WAN-down
case, lansvc as the root of both, independent chains, one probe per resolve, and out-of-range ids.

**Not yet:** the service-level probes themselves and their measured cost against the 3.9 ms AP-loop pass
(KN-2; the number hookprobes asked for comes with them), `Outcome::Blocked` and `cause` in the journal (after
the soak), and the QEMU rows (KN-4).

## 6. KN-2 and KN-4, first step: the probes on the real servers (QEMU)

**heqk does not resolve names.** A LAN query to the AP is forwarded to the upstream resolver
(`arch-aarch64/src/nat.rs`), and `el0-lansvc` only parses it for Shield. So "a LAN DNS query is answered" is two
checks:
- `dns.resolver` (probe-only, needs `wan.link`): the resolver accepts and answers the device's own `. IN NS` query
  (`kernel/src/wandns.rs`). The question names no third party. Restarting lansvc cannot fix a resolver, so this node
  never spends a rung.
- `dns.upstream` (owned by `el0-lansvc`): that answer walks through `el0-lansvc` (`CMD_DNS_WALK`, the Shield path) to the
  same facts as the in-kernel parser.

`tls.hello` is a TLS 1.3 ClientHello that must get a ServerHello and encrypted records from `el0-tlshost`. With no
certificate, HTTPS is off and the probe passes.

**[P-svcdeps] in mc-e2e** (`HEQK_MCE2E_FEATX=svcdeps`, bench), on the real EL0 servers:
- every node healthy, each probe once;
- the resolver silent: `dns.upstream` is Blocked on `dns.resolver`;
- the WAN down: Blocked on `wan.link`;
- lansvc failing with the lease lost: DNS and WAN are Blocked on lansvc, and a held lease stays healthy;
- the TLS chain is unaffected throughout;
- the recovery journal and the TLS restart count are unchanged, so no rung is spent.

The run had 0 failures; the API leg passed, and the browser leg was skipped on this host.

**Cost in QEMU (not metal):**

| Probe | Time |
|---|---|
| `lansvc.call` | 6.5 ms |
| `dns.upstream` | 0.7 ms |
| `tlshost.call` | 2.8 ms |
| `tls.hello` | 0.1 ms |
| a full pass over 9 nodes | 9.7 ms |

The existing H4a/H4b probes dominate. The AP loop's longest pass is 3.9 ms on the bench, so on the CM5 the probes
must run one per period (as `probe_tick` does today), and the live wiring is measured there before it ships.

**Not yet exercised:** a real handshake in `tls.hello`. mc-e2e provisions the certificate after boot, so at
self-test time HTTPS is off. The live wiring runs the probe later, and only while the TLS host's last session slot
is idle.

**Next:** the live wiring. The resolver query goes on the WAN beside `wanntp`, the probe clock resolves one node per
period, and the TLS probe checks for an idle slot. After that: `wan.link` and `detect.tap` probes, and the CM5 cost
in the next metal batch.
