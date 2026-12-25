<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Pre-registration: can the gateway say what a connection is for when the name is hidden? (2026-12-25)

**Written and committed before any figure under it exists.** ADR 0089 D7 describes an application
identity record built from what a passive gateway sees: the device, the name it asked, the TLS server
name, the offered ALPN and the ClientHello's fingerprint, and the destination. D7 also says certificates
wait "until the identity record has been shown useful without them". Nothing has shown that yet. This
measurement is the first step, on data already held. No new capture, no private device.

## The question

When a connection does not say its name (ECH, or a client that sends none), how often can the name be
given from the other signals, and **does the ClientHello's fingerprint add anything** to the destination
address?

The truth is a name the connection did say. So: take connections that carry a server name, hide it, and
predict it from the rest.

## Data

The 20 daily captures of the UNSW IoT traces (2016, 29 listed devices), the recording the graph budget and
the joined-name measurements used. **It is spent data, not a holdout**: it has been read four times, twice
for names. Days 1 to 10 are the **learning half**, days 11 to 20 the **test half**. Every figure below is
from the test half.

## Definitions (fixed now)

- **A connection:** TCP from a listed device, whose first data packet within 30 s of the SYN is a TLS
  ClientHello carrying a server name. Its **truth** is the registered domain of that name
  (`unsw_to_d1.registered_domain`, the rule the kernel uses).
- **The fingerprint:** the inputs of JA4 (BSD-licensed part only, D7.5), GREASE values removed: the TLS
  version offered (highest of `supported_versions`, else the hello's), the cipher suites sorted, the
  extension types sorted without server-name and ALPN, the signature algorithms in order, and the first
  ALPN value. Two hellos have the same fingerprint when all five are equal. It is computed by this tool and
  **not checked against the kernel's JA4 string**; only equality is used.
- **A predictor** is a table built from the learning half: a key gives the registered domain seen most
  often under it (a tie: the first in byte order). In the test half a key not in the table gives **no
  prediction**.

| | Key | What it stands for |
|---|---|---|
| P0 | device | knowing only who is talking |
| P1 | device, fingerprint | the hello alone |
| P2 | device, destination address | the address alone, remembered from earlier days |
| P3 | device, destination address, fingerprint | both |
| P4 | the live join: the answer memory (4,096 in sets of 4, 24 h), as `answered_truth.py` | what the graph does today |
| P5 | P4, and P3 where P4 gives no name, and P1 where P3 gives none | an identity record that uses all of it |

- **For each predictor:** coverage (share of test connections with a prediction), precision (right among
  those), accuracy (right among all). Pooled, and the median over devices with at least 50 test
  connections.
- **Described, no rule attached:** the share of ClientHellos with a server name, with ALPN; distinct
  fingerprints per device; distinct registered domains per (device, fingerprint).

## Rules (fixed now)

Enough data: at least **2,000** test connections and **8** devices with at least 50. Fewer: nothing is
concluded.

1. **Does the fingerprint earn a place in the identity?** Yes if P1's precision is at least **0.10** above
   P0's, pooled **and** in the median over devices. Otherwise it is a label of the device's TLS stack, kept
   for that, and not used to name an application.
2. **Does it add to the address?** Yes if P3's accuracy is at least **0.02** above P2's, pooled.
3. **Is an identity for name-less connections worth building?** By P5's pooled accuracy: at least **0.80**:
   build it. **0.50 to 0.80**: build it as a hint only (never shown as the name, confidence at most 700).
   Below **0.50**: not built; D7 item 3 keeps waiting.
4. **The confidence it would carry:** P5's pooled precision in per mille, rounded down to a multiple of 50,
   **never above 850** (it is `Inferred`, and not better known than a joined name).

No threshold moves after the run is read. An odd result is reported as it is.

## What this cannot show, known now

- **2016, IoT, TLS 1.2.** No ECH, no QUIC, almost no TLS 1.3. A device with one TLS library and three
  cloud names is the easy case; a phone or a browser, with one fingerprint for thousands of names, is the
  hard one, and this recording has few such devices. Whatever the result, the same tool should be run once
  on CICIoT2023's benign captures by whoever holds them before anything is promoted.
- **The truth is a name, not an application.** One application uses several names and one name serves
  several applications.
- **Hiding the name is not ECH.** With ECH the outer hello changes too (an outer server name, a different
  extension set), so a real ECH hello has another fingerprint than the same client without it.
- **P2 and P3 learn from the same network's past.** A device new to the network has no table. Coverage
  says how often that bites in ten days.
- Addresses of large hosts move; ten days of memory is kinder than a year would be.

## Tool

`tools/neuro-research/app_identity.py`, written after this document and committed with its self-test before
it reads a capture.
