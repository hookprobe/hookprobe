# 106: Do the proposed DNS detectors still catch tunnels and DGA bots? (pre-registration, 2026-12-13)

**Status:** pre-registered. This doc, the scorer and its self-test are committed **before** any attack capture in
Set A exists, and before Neuro re-reads Set B for these detectors.

**Operator's go to write it:** "Yes, pre-register it", 2026-12-13, in the Neuro session, answering "Should I
pre-register the DNS detection check next?".

**The run needs its own go:** after this doc is merged, the operator says go in the Neuro session. A merge is not a go.

## 1. Question

Doc 105 (with its §7 addendum) found that rule 119 raises false alerts on normal IoT. In 962 device-days of UNSW dev
data it raised 1,292 events from the packet path and 809 from the Shield, all from a few fixed names repeated. Doc 105
proposed event-only changes. Their levels were set **on benign data only**:

| Id | Detector (per source) | Level |
|---|---|---|
| R-119a | rule 119 (either entry point) fires only on ≥ 4 **distinct** flagged names within 10 min | 4 |
| E7-vol | distinct names under one registered domain, 10 min | ≥ 64 |
| E7-rr | TXT / NULL / ANY queries, 10 min | ≥ 32 |
| E7-tcp | TCP connections to port 53, 1 h | ≥ 10 |

**The question here is the cost side:** do these levels still catch real DNS tunnels and DGA bots? The levels are
frozen. Nothing in this doc may change them.

## 2. Data

### Set A: new captures of real tunnel tools (no captures exist yet)

**Where.** The Neuro attack lab (doc 64): a Colima VM on the Mac, Docker containers, and a tcpdump sidecar in the
client container's network namespace.
- **No internet access.** One Docker network created with `--internal` (no route out).
- **Three containers:**
  - the tunnel **server**, authoritative for `t.lab.example` on 53/udp (and 53/tcp where the tool uses it);
  - the tunnel **client**, whose resolver is the server's address;
  - the capture sidecar.
- **Why no separate resolver:** in a home the client asks the AP's resolver, which forwards. What the client sends,
  which is all the detectors see, has the same shape either way.

**Tools.** These are the downloads the operator approves at run time, with names, sources and sizes stated then:
- `iodine` / `iodined` (Debian bookworm package);
- `dns2tcp` (Debian bookworm package);
- `dnscat2` server and client, built from the upstream source at a commit pinned when downloaded. The commit and the
  archive hash are added here (§8) before the first run.
- One base image, `debian:bookworm-slim`, pinned by digest.

**Runs.** Each captures **15 minutes** from the client's first tunnel query.
- **Workload:** move one 1 MiB file of random bytes from client to server through the tunnel, then leave the tunnel
  idle (keepalives only) until 15 minutes.

| Run | Tool | Settings | Gated |
|---|---|---|---|
| A1 | iodine | defaults (it auto-picks the record type and encoding) | yes |
| A2 | dnscat2 | defaults | yes |
| A3 | dns2tcp | defaults | yes |
| A4 | iodine | its lowest query rate: lazy mode with the longest interval it allows | report only |
| A5 | dnscat2 | its lowest query rate: the longest delay between queries it allows | report only |

The exact flags for A4 and A5 are written in §8 before they run. They are chosen from the tools' help text, not from
any capture.

**Sealing.** Each capture's SHA-256 is recorded in §8 before it is scored, and each capture is scored once.

### Set B: CTU-13 dev botnet captures

These are the operator's `CTU-13-Dataset.tar.bz2`, extracted for doc 62 §7.3. Hashes are pinned in
`~/.cache/hookprobe-neuro/m1b/ctu13-dev/SHA256SUMS`.

| Scenario | Capture | SHA-256 (first 16) | Gated |
|---|---|---|---|
| 1 (Neris) | `botnet-capture-20110810-neris.pcap` | `b89cd5931f62d87c` | yes |
| 5 (Virut, fast-flux) | `botnet-capture-20110815-fast-flux.pcap` | `716f7c43df5df7df` | yes |
| 8 (Murlo / qvod) | `botnet-capture-20110816-qvod.pcap` | `cd84cb3737d5f33a` | report only |

**Disclosure: a further look at a spent set.** These are dev scenarios. Neuro read them in doc 62, where rule 119 fired
on `bot-dns` traffic in scenarios 1 and 5. This is a further, disclosed look. Doc 105's levels were not set on them:
doc 105 read only UNSW benign data.

Sources are keyed by IP address (`--by-ip`), because these are single-host botnet captures. Every source is scored.

## 3. What is scored

`tools/neuro-research/lab/m106_score.py` scores each capture once. It runs:
- the current rule 119 (`old119`): the packet path, copied line for line in `r119_unsw.py`, and the Shield, which is
  the kernel's `dga.rs` compiled unchanged by `dga_host_build.sh`;
- each proposed detector, with the levels in §1 and one event per source per 300 s.

For each detector it reports events, the time from the source's first query to the first event, and, for Set B, the
set of (source, hour) keys with an event.

**Self-test, done before this commit (synthetic capture only):**

| Source | Built as | Result |
|---|---|---|
| Tunnel | 200 unique 60-char base32 labels under one domain, TXT, 2/s | old119 at 0 s; R-119a at 1.5 s (4th); E7-rr at 15.5 s (32nd); E7-vol at 31.5 s (64th) |
| Repeated fixed CDN name | 100 queries over 1 h | old119: 12 events; R-119a: 0 |
| DGA burst | 10 random 16-char `.com` names in 60 s | 9 flagged; R-119a at 18 s |
| DNS over TCP | 12 connections over 30 min | E7-tcp at the 10th (1,350 s) |

## 4. Gates (all frozen)

| Gate | Set | Pass if |
|---|---|---|
| **G1** | A1, A2, A3 | R-119a fires within 10 min of the run's first tunnel query, **in each run** |
| **G2** | A1, A2, A3 | E7-vol fires within 10 min, **in each run** |
| **G3** | A1, A2, A3 | E7-rr fires within 10 min in each run where TXT/NULL/ANY are ≥ 50% of the client's queries. A run below 50% is exempt, and its record-type mix is reported. |
| **G4** | B, scenarios 1 and 5 pooled | Of the (source, hour) keys where `old119` has an event, **≥ 80%** also have an R-119a event, and R-119a fires at least once in each of the two scenarios |

**G4 measures exactly the cost doc 105 §4 named:** malware that repeats one odd-looking name is no longer caught by
119 alone. Below 80%, that cost is real on DGA bots.

**Reported, not gated:**
- A4, A5 and scenario 8;
- E7-tcp (none of the three tools is expected to use TCP by default);
- old119 on every run (the current rule's recall);
- latencies, and the record-type mix.

## 5. Decision rule

- **PASS (G1–G4):** recommend R-119a (on the shared rule 119 event), E7-vol and E7-rr to HomePods as event-only
  changes. Two steps remain before any operator go:
  - the second site (HomePods' bench: phones, laptops, browsers);
  - HomePods' own QEMU proof.
  E7-tcp stays proposed, with no detection evidence either way.
- **FAIL:** the failing detector is not recommended as written.
  - The doc reports why, from the per-run figures.
  - **No level is re-tuned on these captures.** A new level needs a new pre-registration and new captures.
  - A G4 failure alone leaves E7-vol and E7-rr recommendable. R-119a would then need a different design, such as
    a per-name cooldown, pre-registered separately.
- **One look.** Each capture is scored once, by the frozen scorer. A capture that fails to record (for example, the
  tool doesn't start) may be re-made with the same settings. It is reported, and only before it has been scored.

## 6. Run budget and coordination

- **Before the lab runs:** the Conductor is told (a Mac load), and the operator approves the downloads.
- **Time:** about 2 hours of wall time: 5 runs of 15 minutes, plus setup.
- **What stays local:** raw captures stay in `~/.cache/hookprobe-neuro/m106/`. Only aggregates go in-tree: counts,
  latencies, record-type shares and hashes. No tunnel payloads and no addresses from Set B.

## 7. Pinned (SHA-256)

| File | SHA-256 |
|---|---|
| `tools/neuro-research/lab/m106_score.py` | `b258e8f99f3fe344b623980908d486e6b4d7c8e36e7e4f6ccee17c696069e5ed` |
| `tools/neuro-research/lab/r119_unsw.py` | `d70846d6078325e9cc10e92cbf93d0ed710653451448abb69ee975720e07e51b` |
| `tools/neuro-research/lab/e7_benign.py` | `9b7b40f166966d39c216689b9da9f13813b7c2d12ef03bca2c1e623df3c98ab3` |
| `tools/neuro-research/unsw_to_d1.py` | `aedf7aeec8406300d2eafd06e0dbcc62c678e2dba4627e6ec929f54a285e0af1` |
| `tools/neuro-research/lab/dga_host_build.sh` | `a42d5376a3911edd00559c65b23532d483fd0fe587b98a7fc063d876b9427477` |
| `os/kernel/kernel/src/dga.rs` (main 40f34d24) | `f1e202b4eca05dfdb69a4129bca48ea41f9226fe50bfd9690bb6f778b4fdb78e` |
| generated `dga_host.rs` | `07ed05da00111c14317c187e223b49eeadbc7c77c91f159aa721af61b570b70f` |

The kernel's `behavioral.rs` (`dns_qname_anomaly`) and `dga.rs` are unchanged at main 40f34d24, the commit this doc
was written against. If HomePods changes either before the run, the run uses the pinned copies, and the doc says so.

## 8. Run record (filled in before and during the run)

*Empty until the operator's go.*
