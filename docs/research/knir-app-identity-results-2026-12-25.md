<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Result: the fingerprint adds nothing to the name the graph already has; without DNS the address gives a hint (2026-12-25)

**The run of [`knir-app-identity-preregistration-2026-12-25.md`](knir-app-identity-preregistration-2026-12-25.md).**
Tool `tools/neuro-research/app_identity.py` at `f7714db`, self-test PASS, 88 s. Figures:
[`knir-app-identity-results-2026-12-25.json`](knir-app-identity-results-2026-12-25.json). Spent data (UNSW
2016), split 10 days / 10 days; 8,963 connections to learn from, **15,819 test connections**, 11 devices
that speak TLS with a server name, 9 of them with 50 or more.

## The figures

Each test connection said its name; the name was hidden and predicted.

| | Key | Coverage | Precision | Accuracy | Median device precision |
|---|---|---|---|---|---|
| P0 | device | 0.992 | 0.301 | 0.298 | 0.212 |
| P1 | device, fingerprint | 0.973 | 0.456 | 0.444 | 0.615 |
| P2 | device, address (from earlier days) | 0.709 | 0.924 | 0.655 | 0.976 |
| P3 | device, address, fingerprint | 0.641 | 0.955 | 0.613 | 0.989 |
| **P4** | **the live join the graph does today** | **0.996** | **0.966** | **0.962** | 0.984 |
| P5 | P4, then P3, then P1 | 0.996 | 0.966 | 0.962 | 0.984 |

## The rules, as fixed

| Rule | Result |
|---|---|
| 1. The fingerprint names an application better than the device alone (+0.10 pooled and median) | **Yes**: +0.155 pooled, +0.403 median |
| 2. The fingerprint adds to the address (+0.02 accuracy) | **No**: −0.042. It costs coverage and buys 3 points of precision |
| 3. An identity for name-less connections (P5 accuracy) | 0.962: by the rule, **"build"** |
| 4. Its confidence | 850 (capped; P5's precision is 0.966) |

## What the rules did not ask, and what the figures say

**Rule 3 was badly put, and its "build" should not be acted on.** It judged P5 on its own, and P5 is the
join plus the other signals. The join alone (P4) gives 0.9618; everything D7 adds on top moves it to
0.9620: **3 connections in 15,819.** When the gateway sees the DNS answer, the graph already names the
connection, and the fingerprint, the remembered address and the device add nothing measurable.

So the question that matters is the other case, which this pre-registration did not separate: **the name
is hidden and the DNS is hidden too** (ECH is deployed together with encrypted DNS). Read from the same
table, *not pre-registered*:

- The remembered address (P2) names 71 % of connections and is right in 92 % of those: 0.655 over all.
- The fingerprint alone (P1) is right in 46 %. It beats knowing only the device, and it is still wrong
  more often than right.
- Adding the fingerprint to the address (P3) loses coverage and does not pay.

By rule 3's own bands, 0.655 is **"hint only"**: shown as a hint, never as the name, confidence at most 700.

**By device it is two populations.** Four devices are right every time with every predictor (one TLS
stack, a few names). The busiest ones (6,847 and 4,760 test connections) are personal devices: the
fingerprint alone is right in 41 % and 22 %, the remembered address in 82 % and 32 %, the join in 99 % and
95 %. One fingerprint covered 217 registered domains. Those are the devices an identity record would be
for, and there the fingerprint is a label of the browser, not of what it is doing.

**Descriptive:** 27,865 ClientHellos, 3,083 without a server name (11 %), 11,437 with ALPN (41 %). The
4,096-entry answer memory lost 3,638 entries early.

## What this means for D7

1. **No identity record is built on the fingerprint.** It is kept as what it is, a label of the client's
   TLS stack (it already feeds rule 126). It does not name an application.
2. **The DNS answer is the identity signal.** The graph has it (`answered`, joined, 850). Nothing to add
   while DNS is visible.
3. **For DNS-hidden clients, the one signal worth having is the address a device was seen to use under a
   name before.** The graph holds exactly that for 7 days: a said or joined `answered` edge to the address.
   So a hint needs **no new record**: when a connection has no name and no fresh answer, an `answered`
   edge already in the table for that address is the hint, and its age says how old. That is a read rule
   for Mission Control, not a new table.
4. **KN-8 (certificates) keeps waiting**, as D7 says: nothing here shows the identity record useful
   without them, because nothing here needed it.

## Limits

- 2016, IoT and a few personal devices, TLS 1.2, no ECH, no QUIC. Hiding the name is not ECH: a real ECH
  hello has another fingerprint.
- The truth is a registered domain, not an application.
- P2 and P3 learned from the same network's ten earlier days; a new device has no table.
- 11 devices spoke TLS with a name; two populations of that size are an observation, not a law.
- Point 3 above is a reading after the fact. It should be checked once on CICIoT2023's benign captures
  with the DNS join switched off, by whoever holds them, before Mission Control shows a hint.
