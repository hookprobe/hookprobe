<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0093 — A renewed Shield list reaches a device over HTP v2, confirmed by a quorum of witnesses

**Status:** 🟢 **Accepted by the operator, all five decisions (2026-12-29).** The three places, the keys and the server
are still to be chosen (see "Open"). Accepting this is no go for making a key, for a server or for the weekly job.
**Built:** the statement, the record of the list key and the messages of stream `0x16` in `htp-wire` (`renew.rs`),
tested on a computer only. Nothing sends or serves them yet, and no device loads a weekly list. Under way with the
operator's go in the HomePods session: a bench build of the device's check of a list-only key, proved in QEMU, with
no real key.
**Date:** 2026-12-29 · **Deciders:** operator
**Relates to:** [ADR 0052](0052-shield-v2-dns-protection-on-heqk.md) (signed lists),
[ADR 0056](0056-device-upload-interface.md) (upload, two slots), [ADR 0083](0083-htp-v2-native-remote-access.md)
(HTP v2), [ADR 0004](0004-secure-edge-transport.md) (the mesh, unbuilt between devices). The cases and the operator's
words are in [Neuro doc 135](../research/neuro/135_HOW_A_RENEWED_LIST_REACHES_A_DEVICE.md).

## What the operator has already said (2026-12-29, directions for the design)

In the operator's own words, typed in the Neuro session:

- "Software factory, weekly"
- "A list-only key", and "One per owner"
- "Whether a device fetches the list by itself - yes, but with the option to disable"
- "How old a list may get before Mission Control says so regular check against the central servers"
- "but that opens the question of a service for checking updates which could open a security flow. so any updates from
  the central servers should go over htp mesh type qvorum"

Our reading of the last one: no update service or port of its own, and no single server that a device has to believe.

**Where this draft departs from the word "mesh":** devices do not talk to each other here, and devices of other homes
have no vote. The quorum is three witnesses that we appoint, and their word travels in the one session a device already
has. Decisions 2 and 3 ask for that.

## The decisions asked for

1. **Two locks.** Does a device load a weekly list only when it carries the owner's list signature **and** the
   statements of at least two of three witnesses?
2. **Who the witnesses are.** Three places that we appoint and that are run apart from each other, and never the
   devices of other homes? This is a quorum without a mesh of devices.
3. **One session.** May the list and all statements travel inside the one HTP session a device already keeps, with no
   new port and no session to each witness?
4. **The owner admits the list key.** Is an owner's list key accepted because the owner's own key signed it, so that
   it can be replaced or withdrawn without new device software?
5. **When Mission Control speaks up.** Ten days without a confirmed answer: "not checked since"?

**Recommendation: yes to all five.** For decision 2 the operator also has to name the three places.

## What exists today

- A device checks a list's signature with one key, compiled in. The same key checks device policy, WAN policy, the
  indicator and maker tables and others. A key that signs lists for today's device could sign those too.
- **A list file can change settings today.** Lines such as `#! level=` or `#! encrypted_dns=` in `BLOCK.TXT` are obeyed.
- **The two list files are switched one after the other.** A power cut between them leaves the new block list beside the
  old exceptions. One file for itself keeps its number and its slot across restarts (four uploads on the CM5,
  2026-12-28).
- A device keeps one HTP session, to its control plane, if it is enrolled. HTP v2 has no message for lists. A server
  side for it does not exist. Sessions between devices (the mesh) are not built.
- A standalone device has no such session at all, and must stay a full product without one.
- The list of today is 167 kB. An upload may be 16 MiB (ADR 0056).

## The idea: a quorum of signatures, not of connections

Asking three servers needs three sessions, and a home that reaches only one would have no quorum. So a **witness**
signs a short statement instead: *list number N has these two sums, on this day.* A signed statement is worth the same
whoever carries it. One server, a relay or a USB stick can bring all three, and none of them can change one.

This is how public logs of certificates are checked by outside witnesses. The device's work is three signature checks.

`quorum.rs` (ADR 0071) is the pattern and not the code: there one contradiction ends the vote for good, because two
exact computations must agree. Here that rule would let a single bad witness stop every renewal.

## The proposal

### The statement

One file for everybody, under 512 bytes. It names no device and no owner.

| Field | |
|---|---|
| Tag and version | so that no other signature of the system passes for one of these |
| Number of the list | the day and a counter: 2026122901 is the first list of 29 December 2026 |
| SHA-256 of `BLOCK.TXT` and of `ALLOW.TXT` | |
| Day of the statement | a new one every week, also when the list has not changed |
| Up to three signatures | each with the witness's number; Ed25519, as for lists today |

### What a witness does before it signs

A witness that signs whatever the factory sends adds nothing, and **the factory, which signs with the list keys, is
never one of the three.** So each witness, by itself:

1. fetches the five sources at the exact versions the factory names, builds the list with our program and our own files
   (own names, exceptions, credits) at the exact version of our repository it names, and compares the two sums;
2. runs the checks of `renew.py`;
3. never signs two different contents under one number;
4. signs a new statement every week, also when the list has not changed. Without that, "not checked since" could not be
   told from "nothing new".

One of the three does more before it signs: it loads the list on a bench device for a day and opens the test sites
through that device. The site test of today runs in a browser on a computer against a copy of the list, not through a
device; that part has to be built. So the first day on the bench is part of the rule and not a habit.

*Needed for this:* the first `renew.py` fetched the newest version of each source. It has to record and fetch a fixed
version (the commit), or a witness that builds an hour later can get another list. *Built by Neuro on 2026-12-29:*
`renew.py again` builds a recorded renewal a second time and compares it. Four more builds on the same Mac gave the same
bytes; a second computer has not been tried.

### What a device does

A new list becomes active only if all of these hold:

1. at least **two** different witnesses signed one and the same statement;
2. both files have the sums it names;
3. the owner's list key signed these files with this number;
4. the number is higher than that of the active list.

Then it goes into the free slot and is read back, as in ADR 0056 (D5), and **both files are switched by one write**,
so a power cut leaves the old pair or the new one. In every other case the device keeps its list and says why. A
dissenting witness is recorded and does not stop two that agree.

**The weekly files hold names and nothing else.** The device takes names and their category from them, and only the
categories adverts, trackers and general. A line that would change a setting is counted and ignored, and so is a name
in another category: names marked as malware or phishing cannot be released by the owner, and a key that signs by
itself every week should not have that power.

The three witness keys are part of the signed device software. The list key counts for the two weekly files only. The
owner's own names, blocks and exceptions stay under the owner's key and win, as today. Lists that owners sign and
upload themselves stay possible, as today, without witnesses.

**Two kinds of list, two numbers.** ADR 0056 keeps one number for each kind of file, and it never goes back. After
weekly list 2026122901 a list of the owner's with number 5 would be refused for good; a stolen list key could even do
that on purpose with a very high number. So the weekly pair is a kind of its own, with its own number and slots, and a
number that is not a real day is refused.

**Both are used together** (HomePods' proposal, simpler than switching between them). The owner's list is asked first,
and the weekly list only for names about which the owner's says nothing. A name that the owner's list blocks therefore
stays blocked after the weekly list has dropped it.

### The owner admits the list key

The owner's own key signs a short record: *this list key may sign weekly lists for my devices*, with a number that
only goes up. It stands beside the record that holds the owner's configuration key (`anchor.rs`: two copies written in
turn, checked against the owner's key). A factory reset keeps the owner's key, as today, and drops the list key. The
list key is refused if it is also the owner's key or another key the device knows. A newer record replaces the key, an
empty one withdraws it. A device without a record takes no weekly list. Nothing is compiled in for each owner, and a
stolen list key is answered by one signature of the owner.

### On the wire

A new stream of the node inside the existing session: `0x16`, "renewals" (HTP v2 specification, section 6). The device
asks and the other side only answers, so nobody can push anything to a device.

| Message | Direction | Content |
|---|---|---|
| `ASK` | device asks | which file of which list, from which byte; without a list number: the newest statement |
| `PART` | answer | 1,024 bytes of it (the last part: the rest), and the length of the whole file |
| `GONE` | answer | this list is not here any more: start again from the newest statement |

The files are the statement, the owner's two signature files and the two lists. *One message fewer than first proposed:*
the statement and the signatures are files like the others, so they need no message of their own. The exact bytes are
in the HTP v2 specification, section 6a.

- A lost part is asked for again. The server keeps no state for a device, and a cut in the middle costs only the parts
  not yet stored.
- The device asks once a week at a random time, and again after a day if nothing came. Today's list is about 165 parts.
- **Turned off means silent:** no fetch and no question.

### What Mission Control shows

| State | When |
|---|---|
| Up to date | the newest confirmed statement names the active list and is at most ten days old |
| Behind | a confirmed statement names a newer list; with the reason it was not taken |
| Not checked since (day) | no confirmed statement for more than ten days, or fetching is off |
| Never renewed | no list key admitted, or a list from the card |
| List of (day), not checked | the device has no time it can rely on, for example because it was never online: the day comes from the list's number, and nothing is claimed about a check |

### Devices without a session

The same files on a stick, or uploaded from a laptop: the two lists, the owner's two signatures, the statement. The
device checks the same four points. An air-gapped device therefore gets the same protection as a connected one.

## What each lock is good for

| What goes wrong | What happens |
|---|---|
| The factory is broken into and signs a bad list with its list keys | no two witnesses get those sums; no device loads it |
| One witness is broken into or lies | the other two decide |
| One witness is down | the other two are enough; with two down nothing is renewed, and Mission Control says so after ten days |
| The server that carries the files holds them back | it cannot fake a newer day; after ten days the device says "not checked since" |
| An old list is offered again | its number is not higher: refused |
| A bad name slips through everything | the last good list is signed again under a higher number; two witnesses rebuild that one from the versions it names; until then the owner pauses Shield or allows the name, which works because the weekly list cannot mark a name as malware |
| Two witnesses **and** the list key are taken | a bad list loads: names wrongly blocked or no longer blocked. The weekly files cannot run code or change settings |

## What it does not do

- **Three witnesses under one login are one witness.** The protection is only as good as their separation: other
  provider, other login, other key store. No program can check that.
- **It does not say that the sources are good.** All three build from the same five. A wrong name in a source passes
  all of them unless `must_open.txt` or the day on the bench catches it.
- **The control plane learns** that an enrolled device asked, and when. It knows the device anyway. Statement and lists
  are the same for everybody; only the owner's signatures differ.
- **The day is read from the device's clock,** which comes from one time server on the network and from nowhere else.
  Whoever sits on the way to it can hide that a statement is old. They cannot make a device load anything.
- **Not post-quantum:** lists are signed with Ed25519 today, and so are statements. Moving both is one later step.

## Not proposed, and why

- **Devices of other homes as witnesses, a mesh in the word's usual sense.** Anyone can set up a hundred devices, and a
  home device has not built the list; it could only repeat what it was told.
- **A session to each witness.** Three doors to three addresses in place of none, for the same proof.
- **All three must sign.** One machine that is down would stop the renewals of every device.
- **A waiting time instead of witnesses.** It helps only if somebody looks during it.

## Open, for the operator

1. The three places, and who holds each witness's key. Keys are made there, never in a development session.
2. Who makes an owner's list key and where the store that signs with it stands. The witnesses lower what a break-in
   there can do; it still needs a log of every signature.
3. Who runs the server side of the stream.

## Order of work

| Step | Whose |
|---|---|
| Fixed versions of the sources and of our own files in `renew.py`, and a proof that two machines build the same bytes | Neuro |
| Statement, record of the list key and stream `0x16` in `htp-wire`: parsers, byte vectors, damaged copies, fuzzing | Conductor, built 2026-12-29 |
| The check of a list-only key, for the bench | HomePods, under way with the operator's go |
| The four checks, the pair switched by one write, the record of the list key and the states, in QEMU: newer taken; same, older, changed, one witness only, wrong key refused; an owner's own list beside a weekly one; a dissenter; silence; off sends nothing; power loss | kernel (HomePods), after the operator's yes there |
| The states in Mission Control | after the operator's yes for the page |
| Witnesses and server | operator |
| Stick and upload first, on the bench CM5; then the stream | all |

The stick and upload path needs no server. It would give the first real renewal, and it tests every check that the
stream uses later.
