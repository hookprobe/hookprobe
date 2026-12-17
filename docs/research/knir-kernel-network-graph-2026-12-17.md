<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
<!-- Research report of 2026-12-17 on the "K-NIR" proposal (a kernel and network graph / ontology, self-healing across service planes, certificate intelligence and application control). It is evidence, not a decision. It changes no kernel file: `os/kernel/**` is HomePods', and everything it would need there is listed as a request in section 8. -->

# K-NIR: start with a dependency table in the supervisor, not with a graph

The proposal is right about the gap and too large in its first step. The supervisor heals components one
at a time and knows nothing about what depends on what; that is the cheapest and most valuable thing to
fix, and prior art shows it needs a small static table, not a graph engine. The network half of the
proposal (certificate intelligence, application identity) has to be redesigned around one fact: in TLS 1.3
a passive gateway never sees the server's certificate. And the name "ADR-0086" is taken.

**How to read the evidence.** "Repo" means read in this checkout at `main` `d2b3703` (2026-12-17). A linked
statement was read on the linked page by the researchers. "Not verified" means a search summary or the
researchers' own inference; those are marked where they occur. Section 9 lists what was not checked.

**One alignment is open.** The operator asked that this be aligned with HomePods' own research on NIR, graph
ontology, the cognitive network and the kernel organism. That research is not in the repository, in any
branch, pull request or issue, or in any session this one can see (searched 2026-12-17). This report is
aligned with HomePods' work that *is* in the repository (section 7). When the research is available, it
should be compared against sections 3 to 6 before any ADR is drafted.

## 1. Recommendation

1. **Build the service-plane pilot first** (section 3): declared dependencies, a functional probe and a
   verify step for five services, inside the supervisor that exists. Deterministic, no model, no graph
   store. Gate: dependency-fault injection in QEMU, then on the CM5.
2. **Extend the evidence graph that exists** (section 4) with an evidence class and a confidence on every
   edge, and with recovery records as nodes. Do not create a second graph beside it.
3. **Build application identity from what a passive gateway can see** (section 5): SNI, ALPN, JA4, DNS
   answers, destination. Treat certificates as opportunistic enrichment with a stated source.
4. **Keep reasoning as evidence** (section 6). A model may rank, explain and propose. It opens no incident,
   raises no alert and restarts nothing.
5. **Number the ADR 0089** and write it as an extension of ADR 0088, with the kernel parts as requests to
   HomePods (section 8).

## 2. What the proposal says about the repository, checked

| Claim | Result | Where |
|---|---|---|
| Six failure classes | Correct: `Exception`, `Budget`, `InitRefused`, `Complaint`, `Probe`, `Planned` | `os/kernel/hal/src/superv.rs:17` |
| Recovery ladder of eight actions | Correct: `Restart`, `Kick`, `Bounce`, `Reload`, `Reboot`, `Degrade`, `Throttle`, `Wipe` | `superv.rs:35` |
| Recovery history at `/api/recoveries` | Correct | `os/kernel/kernel/src/superv.rs:480` |
| Wi-Fi heal ladder passed 51/51 on the CM5 | Correct | `docs/design/metal-evidence/20261113-mb15-selfheal.md` |
| 1,000 fault injections, none unrecovered | Correct, with a limit: into `lansvc`, `tlshost` and `hsh` on the CM5; `el0-wpa` under QEMU only | `docs/design/heqk-gate-status.md:85` |
| Readiness 59 % | Correct for the audit of 2026-12-16 | `docs/design/heqk-readiness-2026-12-16.md:43` |
| `x509lite` is not a validator | Correct; its header says "never a validator" | `os/kernel/hal/src/x509lite.rs:3` |
| The supervisor has no dependency model | Correct, and stronger than stated: the table's rows carry no dependency field, and a test asserts that components are independent | `superv.rs:491-499`, `superv.rs:771` |
| The graph to build on is the V1 entity graph | **Wrong.** heqk already serves an evidence graph | `os/kernel/kernel/src/mcstate.rs:1197-1211`, `/api/evidence/graph` |
| No fingerprinting of TLS on heqk | **Wrong.** JA4 and SNI are extracted from every forwarded ClientHello, and the parser is fuzzed | `os/kernel/kernel/src/tlshello.rs`, `ja4.rs` |
| "A memory of decisions" is new | **Partly exists.** ADR 0088 (accepted 2026-12-15) records how a decision was made, for the factory | `docs/adr/0088-decision-provenance.md` |
| The ADR would be 0086 | **Wrong.** 0086 is licensing; 0087 and 0088 are taken. The next free number is **0089** | `docs/adr/` |

Two details matter for the design.

- **The evidence graph is small and derived.** It is rendered on request from RAM rings: six node kinds
  (devices, detections, incidents, flows, DNS queries, reports) and two edge kinds (an incident includes a
  detection; a detection targets an address). There is no stored edge, no time on an edge and no evidence
  class. The sealed event log in the data volume keeps about 90,000 detections across power cycles
  (`docs/design/heqk-parity-gaps.md`, G12).
- **The supervisor already has half of a service contract.** Each row has a restart budget, backoff, a
  CPU budget per window, a state class (`Stateless`, `Volatile`, `Persistent`) and what happens when the
  ladder is exhausted. What is missing is "depends on", "how to tell it works" and "how to tell it works
  again".

## 3. Self-healing: what proven systems do, and the pilot

The research verified 24 claims about recovery in QNX, MINIX 3, seL4, Erlang/OTP, Fuchsia and the
crash-only and microreboot work; each was checked by three independent verifiers, and one claim was
refuted and dropped. They agree on five patterns.

**No surveyed system uses a graph engine for dependency-aware recovery.** QNX's High Availability Manager
runs an ordered list of actions for one failure, for example restart the NFS client and then remount
([QNX](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/ham_MULTISTAGE.html)).
Erlang/OTP encodes dependency in start order: `rest_for_one` restarts the failed child and everything
started after it ([OTP](https://www.erlang.org/doc/system/sup_princ.md)). MINIX 3 republishes a restarted
driver's endpoint so that the file server reinitialises
([Herder et al.](https://www.usenix.net/system/files/login/articles/618-herder.pdf)). A small static
table, checked for cycles when the kernel is built, is the same idea.

**Health is a real operation with a timeout.** The seL4 work of 2025 checks that a service is "alive and
working" by triggering an operation, with a timeout tuned per service
([seL4 Summit 2025](https://sel4.systems/Summit/2025/slides/towards-dependable.pdf); slides, not a reviewed
paper). QNX states that recovery needs more than a restart, because earlier state such as a mount must be
restored. heqk does this for Wi-Fi only (`Kind::Probe`).

**Restart storms are bounded per level.** OTP's default is one restart in five seconds; when a supervisor
exceeds its limit it stops and its parent decides. Limits multiply down a hierarchy, so the top should
allow few. MINIX 3 uses exponential backoff. heqk's rows already have backoff and a stable period.

**The reflex is outside what it restarts, and the supervisor has its own last resort.** Crash-only design
puts the switch "entirely external to the component"
([Candea and Fox](https://research.cs.wisc.edu/areas/os/ReadingGroup/os-old/Papers/HotOSIX/Candea-CrashOnlySoftware.pdf)).
In the seL4 design a failing monitor causes a system reset. This is the AEGIS invariant from another
direction: a planner may propose a change to recovery policy, and it is never in the loop that detects,
decides and restarts.

**A reboot is a privilege.** Fuchsia lets a component cause a reboot only from a build-time allowlist and a
configuration flag
([RFC-0110](https://fuchsia.dev/fuchsia-src/contribute/governance/rfcs/0110_reboot_for_critical_components)).
heqk has the same shape in `critical` and `Exhausted::RebootOnce`.

One caution from the same sources. Crash-only design argues for *one* recovery mechanism; failure classes
are for diagnosis. And CuriOS found that 6 to 13 % of injected faults escaped detection
([CuriOS](https://www.usenix.org/legacy/event/osdi08/tech/full_papers/david/david_html/paper.html)), so a
fault-injection gate must count what was *detected*, not only what recovered.

### The pilot: five services, three new facts per service

The services: the network path (WAN), DNS and DHCP (`el0-lansvc`), Wi-Fi, the TLS host (`el0-tlshost`) and
detection. For each, the supervisor's row gains three things. This is a sketch for HomePods to judge, not
a patch.

```rust
pub struct Contract {
    /// Components this one cannot work without. Checked acyclic by a const fn at build time.
    pub needs: &'static [ComponentId],
    /// A real operation, with a deadline: "a DNS query on the LAN gets an answer",
    /// "a TLS hello gets a ServerHello", "a frame injected at the tap reaches the detector".
    pub probe: Probe,
    /// What must hold after a rung before the journal may say Recovered.
    pub verify: Probe,
}
```

And one rule in the supervisor: **before acting on a failed probe, probe what it needs.** If a needed
component fails its own probe, the journal records the dependent as `Blocked` on that component and no
rung is spent on it. This is the case the proposal describes (DNS is alive, the upstream is not) and it is
the false recovery the current design would make.

The journal record (`Recovery`, `superv.rs:148`) gains a `cause: Option<ComponentId>`. That one field is
the first real edge of the "recovery graph", and it costs a byte.

**What this deliberately leaves out:** a manifest compiler, runtime-discovered dependencies, a planner, and
any prediction. Five services have about eight edges; a `const` table is clearer than a schema.

**Gate.** New rows in `os/kernel/validate.sh`, then the same on the CM5:

- for each edge, break the needed component and assert that the dependent is reported `Blocked`, is not
  restarted, and returns without a rung once the cause recovers;
- break a component with the probe disabled and assert the failure is *detected* by its dependents' probes
  (detection coverage, per the CuriOS result);
- two faults at once on a chain;
- the existing 1,000-injection campaign still shows none unrecovered, and the ADR 0023 separation matrix
  is unchanged.

## 4. The graph: extend the one that exists

The provenance-graph literature is a warning against the large version of this idea.

- **The published systems are not small.** HOLMES held its graph in memory on a machine with 150 GB
  ([HOLMES](https://arxiv.org/pdf/1810.01594)). UNICORN's fixed-size sketch still used about 680 MB in one
  experiment ([UNICORN](https://arxiv.org/pdf/2001.01525)). The researchers found no published numbers for
  embedded hardware.
- **Whole-graph models are evaded and over-claimed.** Adding benign structure evaded five detectors 100 %
  of the time without changing the attack
  ([Goyal et al., NDSS 2023](https://par.nsf.gov/servlets/purl/10412012)). A 2025 reimplementation of eight
  systems found a simple network matched the state of the art on five of seven datasets and listed nine
  evaluation faults, among them thresholds chosen on test data
  ([Bilot et al., USENIX Security 2025](https://www.usenix.org/system/files/usenixsecurity25-bilot.pdf)).
- **What works is modest.** Scoring single edges by rarity and following dependency paths from an alert cut
  false alarms by 86 % ([NoDoze](https://sts.cs.illinois.edu/papers/paper/NoDozeCombattingThre20190224.html)).
  A graph over *alerts* instead of raw events cut retention by up to 87 %
  ([RapSheet](https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html); project page).
- **Compact storage is published.** Six bytes an edge, stored in both directions, and about 50 bytes a
  node with interned names; 72 million events in 111 MB after reduction
  ([Hossain et al., USENIX Security 2018](https://www3.cs.stonybrook.edu/~stoller/papers/compaction2018.pdf)).
  By the researchers' arithmetic from those figures, 4 MiB holds roughly 300,000 retained edges.

So "reverse engineering a threat" on the device should mean: **start from a detection and walk outward
over typed, timed edges**, forward and backward. It should not mean learning an embedding of the graph.

### What to add, in order

1. **An evidence class and a confidence on every edge.** No standard provides this as one field, so it has
   to be the device's own:

   | Class | Meaning | Maps to |
   |---|---|---|
   | `Declared` | a signed manifest or the owner said so | PROV `wasAttributedTo` |
   | `Observed` | the data plane saw it | STIX Observed Data |
   | `Verified` | a signature or a probe confirmed it | (own) |
   | `Inferred` | a rule or a model concluded it; names the edges it rests on | STIX Sighting / Relationship with `confidence`; PROV `wasDerivedFrom` |

   Confidence is a `u8` on [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html)'s
   0 to 100 scale. An `Inferred` edge can never be promoted in place; a new `Verified` edge is written
   beside it. This is the proposal's own rule, and it is also the defence against a poisoned graph: who
   may write which class is fixed by the writer's capability, not by the content.

2. **Stored edges with time, for the kinds the incident view needs first:** device resolved name, name
   answered address, device connected to address (with SNI, ALPN and JA4 where seen), detection observed
   on flow, recovery caused by component. Interned `u32` ids, a 16-bit relative time in a time-segmented
   log, eviction by window, and the alert skeleton kept after the raw edges are gone.

3. **Vocabulary from standards, storage of our own.** Node kinds from
   [D3FEND](https://d3fend.mitre.org/resources/ontology/)'s artifact classes, technique labels from ATT&CK,
   export as STIX or [OCSF](https://schema.ocsf.io/). D3FEND names no open licence; its terms of use need a
   check before its names are copied into the product.

**Where it lives.** Not in the kernel. An EL0 server owns the store, fed by fixed-size records the data
plane already produces, and the kernel keeps serving `/api/evidence/graph` from it. The name table of the
temporal engine is the precedent: 4,096 entries in 128 KiB, measured against an unbounded reference
(`docs/research/neuro/20_TEMPORAL_EVIDENCE_CONTRACT.md`). A budget must be fixed and measured before any
schema is accepted.

**The scheduler and capabilities as nodes** (the proposal's section 7) are sound and nearly free, because
the facts are static or already counted: which component holds which capability, its CPU budget and what it
used. They become `Declared` and `Observed` edges. The worker-core budget and the data-plane pressure page
are already HomePods' and the Conductor's work (`os/conductor/KERNEL_REQUESTS.md`, KR-5; Neuro request R8);
this should read those, not add a second accounting.

## 5. Certificates and application control: design for what is visible

**In TLS 1.3 the server's certificate is encrypted.** Every handshake message after ServerHello is
([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.txt)). A passive gateway sees the ClientHello (SNI, the
ALPN the client offers, versions, ciphers, key shares) and the ServerHello (cipher, group). It does not
see the certificate or the ALPN the server chose. One measurement at a research network's edge in October
2025 found 81 % TLS 1.3 and 19 % TLS 1.2 ([arXiv 2605.31020](https://arxiv.org/html/2605.31020v1); one
site). The proposal says certificate visibility "varies"; the design should assume it is absent and treat
the rest as a bonus.

**QUIC is the same.** The Initial packet can be decrypted by anyone, so SNI and ALPN are readable; the
certificate is not ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.txt)). HTTP/3 was 21 % of requests to
Cloudflare in 2025 ([Cloudflare Radar](https://blog.cloudflare.com/radar-2025-year-in-review)). heqk's
parser reads TCP ClientHellos today; a QUIC Initial decoder is the larger visibility gain than anything to
do with certificates.

**Encrypted ClientHello hides the name, and the resolver is the control point.** It is
[RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.txt) since March 2026. With it the visible SNI is the
provider's public name (for Cloudflare, `cloudflare-ech.com` for every site). A study of 13.4 million
domains found about 1.1 million with it active, almost all on Cloudflare
([HPI, IFIP Networking 2026](https://vaibhavbajpai.com/documents/talks/2026-ifip-nw-ech-slides.pdf);
slides). A network that runs its own resolver can stop clients using it by answering HTTPS-record queries
with no data ([Cloudflare](https://developers.cloudflare.com/ssl/edge-certificates/ech/)); this also
removes HTTP/3 discovery, and a client with its own DoH bypasses it (the last point is the researchers'
inference). heqk owns DNS on the LAN, which makes this an owner's policy choice, off by default, and makes
"hidden by ECH" an honest class in the UI.

**Interception stays opt-in, and the evidence supports that.** In the largest study, 62 % of connections
through middleboxes were less secure and 58 % had severe vulnerabilities
([Durumeric et al., NDSS 2017](https://jhalderm.com/pub/papers/interception-ndss17.pdf);
[CISA TA17-075A](https://www.cisa.gov/news-events/alerts/2017/03/16/https-interception-weakens-tls-security)).
No newer large measurement was found. For a home and small-business product, a private CA on every client
is also a support cost the "fewer steps" rule argues against.

### Two licence traps

- **JA4S, JA4X, JA4H and JA4T cannot ship in a commercial product without a licence from FoxIO.** Only the
  TLS-client JA4 is BSD 3-Clause; the rest are under the FoxIO License 1.1, non-commercial, patent pending
  ([README](https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/README.md),
  [LICENSE](https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/LICENSE)). heqk implements only JA4 (repo),
  so nothing shipped is affected. The proposal's server and certificate fingerprints need either an OEM
  licence or a design of our own; a SHA-256 of the SPKI and of the certificate are plain hashes and carry
  no such restriction.
- **nDPI is LGPLv3 with dual-licensed dissectors**
  ([nDPI](https://raw.githubusercontent.com/ntop/nDPI/dev/README.license.md)), which the repository's
  no-copyleft rule (`tools/ci/deny.toml`) excludes. Application signatures have to be native.

### What to build

1. **Application identity from five passive signals:** device, DNS name asked, SNI, ALPN and JA4,
   destination. The result is a record with a confidence and a list of which signals were present; the
   proposal's example ("application identity incomplete, monitor") is the right output. Under ADR 0023 it
   is evidence. A block on it is an owner's rule, never a default.
2. **A QUIC Initial decoder** in the same fuzzed, allocation-free style as `tlshello.rs`.
3. **Certificates as enrichment, each with its source:** read passively on TLS 1.2; fetched by a
   rate-limited probe from an EL0 server (the gateway connects to the same address and name); never
   assumed. A probe sees what the gateway is served, which can differ from what the client saw, and under
   ECH it sees only the provider's certificate. Certificate Transparency lists what was issued for a name,
   not what was served, and needs the network, so it is an optional lookup and never a precondition
   ([CT](https://certificate.transparency.dev/howctworks/)).
4. **Parsing outside the kernel.** `x509lite` and the EL0 TLS host are the pattern: a bounded walk in a
   server that can fault and be restarted. Chain validation of *other people's* certificates is a much
   larger parser than `x509lite` and belongs in EL0 from the first line.

Commercial application control assumes decryption for full accuracy
([Palo Alto App-ID](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/app-id/app-id-overview)),
and Fortinet's own guidance for ECH is to strip it or fall back to DNS filtering
([Fortinet KB](https://community.fortinet.com/fortigate-3/troubleshooting-tip-websites-are-not-blocked-due-to-encrypted-client-hello-ech-214976)).
A product that says plainly which flows it can name, and why not the others, is a position the incumbents
do not take.

## 6. Where the proposal conflicts with decisions already made

| Proposal | Conflict | Resolution |
|---|---|---|
| A "cognitive recovery planner" selects repairs | AEGIS: the planner is assistive and never in the enforcement path | The planner reads the journal and proposes a change to the contract table as a diff; the owner accepts it; the supervisor runs only the table |
| Threat hypotheses lead to "restrict, quarantine, block" | ADR 0023: only `decide()` enforces, and only on confirmed attacks or resource reality | A hypothesis is an `Inferred` node. It can raise the rank of an incident a detection opened; it opens none |
| A model-driven anomaly raises a finding | Three pre-registered attempts to make the temporal engine an alarm source were rejected on real traffic: 29 to 72 benign deviations per device per week | Same contract as `20_TEMPORAL_EVIDENCE_CONTRACT.md`: evidence, never an alert |
| "Predict failure" from resource trends | No measurement exists | Deterministic thresholds on counters that exist (CPU budget, queue depth); a prediction claim needs a pre-registration first |
| Federated graph exchange between devices (phase 6) | Standalone by default | Out of scope until the single-device graph has a gate; additive, opt-in, never needed for local function |
| Certificate Transparency and reputation lookups | Air-gapped operation | Optional enrichment; identity must be complete without them |
| A manifest compiler generating plans, probes and tests | Nothing wrong; too early | Revisit when the table has more rows than a person can review. KR-2's signed workload header is where a workload's `needs` would go |
| Eight architecture documents and a six-phase roadmap | The repository's practice is one ADR and one measured step | One ADR (0089), the pilot, a gate |

## 7. Alignment with HomePods' and Neuro's work in the repository

- **Ownership.** `os/kernel/**` is HomePods'. The convention is "requests, not changes"
  (`docs/research/neuro/12_HOMEPODS_KERNEL_REQUIREMENTS.md`, `os/conductor/KERNEL_REQUESTS.md`): each
  request cites evidence, says whether it is needed at all, and gives the smallest interface. Section 8
  follows it.
- **Evidence, not alerts.** The temporal contract (document 20) already defines a "behaviour deviation"
  node that is created only when deviant, links to the device and the hour's flows, and is barred from
  alerts, notifications and `decide()`. The `Inferred` class in section 4 is that rule made general.
- **Per-device behaviour.** Behavioural DNA v1 (document 27) fixes a 32-feature record with deviation,
  confidence, provenance and expiry. Application identity (section 5) should be a consumer of it, not a
  parallel profile.
- **From verdict to policy.** The policy compiler (document 29) maps validated verdicts onto enforcement
  primitives heqk already has, as signed, expiring proposals. A recovery-policy proposal from a planner
  should use the same proposal record, not a new channel.
- **Reconstruction.** The entry-path playbooks (document 39) are the designed route to "how did the
  attacker get in". A walk over typed edges (section 4) is the data those playbooks would read.
- **Memory discipline.** Fixed tables, measured against an unbounded reference on real traffic, with the
  byte count stated. Any graph store is held to the same standard.
- **Decision history.** ADR 0088 records decisions as events for the factory. The device-side record of
  "observation, hypothesis, decision, action, verification" should reuse its event names where they fit.
- **Pre-registration.** Every claim that a model or a rule improves something was fixed in advance in
  `docs/research/neuro/`. The same applies to any claim made for the graph.

## 8. Requests to HomePods (none is assumed)

| # | Request | Needed? | Smallest form |
|---|---|---|---|
| KN-1 | Declared dependencies in the supervisor's table, acyclic by a build-time check | Yes, for the pilot | `needs: &'static [ComponentId]` on `Entry` |
| KN-2 | A functional probe and a verify step per piloted component | Yes | generalise what `Kind::Probe` does for Wi-Fi |
| KN-3 | "Probe what it needs first"; a `Blocked` outcome; `cause` in the journal record and in `/api/recoveries` | Yes | one enum value, one optional field |
| KN-4 | Dependency-fault rows in `validate.sh` and on the CM5, counting detection as well as recovery | Yes | section 3, "Gate" |
| KN-5 | An evidence class and confidence in the graph's edges as served | For section 4 | two bytes an edge in the JSON; storage can follow |
| KN-6 | Fixed-size records for name answered, connection opened (with SNI, ALPN, JA4) to an EL0 graph server | For section 4; the temporal engine's `EV_DNS` and `EV_FLOW` may already suffice | reuse the existing records before adding any |
| KN-7 | A QUIC Initial decoder beside `tlshello.rs`, with a fuzz target | For section 5 | same shape as the TLS parser |
| KN-8 | An EL0 certificate server (bounded parse, optional probe) | Later; only after KN-6 shows the identity record is useful without it | the `el0-tlshost` pattern |

Order: KN-1 to KN-4 are one piece of work and stand alone. KN-5 and KN-6 follow. KN-7 is independent.
KN-8 waits for evidence.

## 9. Not verified, and open questions

- **HomePods' NIR and graph-ontology research** was not found and is not reflected here.
- The first research pass produced verified claims only for self-healing. The graph and TLS findings come
  from a second pass in which each source was read by one researcher and not cross-checked by others.
- Read from an abstract, a project page or slides only: Poirot, RapSheet, the seL4 2025 design, the ECH
  deployment study. Search summaries only: UCO/CASE, ProvDetector, the TLS-interceptor study of 2024.
- Browser defaults for ECH and the live share of TLS versions could not be read from their primary pages.
- No published accuracy figure was found for application identification under TLS 1.3 and ECH. Any accuracy
  claim for the identity record needs its own labelled corpus and a pre-registration.
- The memory arithmetic in section 4 is derived from one paper's figures, on server-class audit data; it is
  a starting budget, not a measurement on the CM5.
- Whether D3FEND's terms allow its class names in a commercial product.
- Whether the five-service pilot's probes can run inside the access-point loop's time budget (longest pass
  3.9 ms on the bench) has not been measured.
