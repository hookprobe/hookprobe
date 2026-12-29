<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 135. How a renewed Shield list reaches a device

**Status:** design with five operator decisions (sections 7 to 10), written 2026-12-29 after the operator's decision "software factory, weekly" and their point that the factory is outside the device. Nothing here is built unless section 1 says so. Device changes belong to the kernel session; this document proposes, it decides nothing.

## 1. What exists today

| | state | source |
|---|---|---|
| A list is two files, each with a signature file that holds a generation number | built | `shield.rs`, ADR 0052 D5 |
| The device checks the signature with a key compiled into it and refuses a file that fails; the other file still loads; DNS keeps working | built, shown on the CM5 with test keys | doc 132 |
| Upload of a signed list to a running device over Mission Control, with a generation that may not go back, two slots, and the old list kept on power loss | a proposed contract; parts shown on a device, activation by a signed order shown in QEMU only | ADR 0056 |
| A device that fetches a list by itself | not built; named as later work | ADR 0052 |
| A weekly job that fetches the sources, builds and checks | the command exists (`renew.py weekly`); not wired into the factory | `tools/shield-lists/README.md` |
| Who signs a renewed list, and with which key | not decided | |

So today a list reaches a device on its card or by an upload somebody makes. No device renews anything by itself.

## 2. The rule that makes every case the same

**A device believes a signature, never the place a file came from.** The factory, a download site, a laptop and a USB stick are all only carriers. If that holds, one signed pair of files serves the online device, the offline one and the one that is never connected, and a break-in at the factory or the download site cannot make a device take a list.

What follows from it: the factory may build and check, but the signing key must not sit where a break-in at the factory reaches it without a second barrier. That is the one hard question (section 4).

## 3. The cases

| case | how the list would arrive | what protects | what is missing |
|---|---|---|---|
| Online, owner not present | the device asks a fixed address weekly and takes a newer signed pair | signature; generation never goes back; two slots | the fetch itself (kernel); where the files are published |
| Online, owner present | Mission Control offers "renew now" | the same | a button; the signed order of ADR 0056 on a device |
| Network without internet | the owner downloads the pair elsewhere and uploads it from a laptop on the network | the same; the path needs no trust | one download holding the four files; a plain page that says how |
| Never connected (air gap) | the pair comes on a stick or card | the same | the same download; a stated way to check the sums by hand |
| Not renewed for long | nothing arrives | Shield keeps the last list; nothing breaks | the device cannot say how old its list is. Proposal: the generation is the build date as a number (20261229), so age shows without a clock |
| An attacker holds back renewals | nothing arrives, on purpose | none: the device cannot tell this from the case above | Mission Control shows the list's date; a note after a chosen number of weeks |
| An attacker replays an old list | an older signed pair is offered | the generation check refuses it | nothing |
| Power loss while renewing | half a file is written | the old slot stays active (ADR 0056 D5) | to be shown on a device |
| A renewed list blocks something people need | a source added a wrong name | `renew.py` (must-open names, size limits); pause and the allow list on the device | a first day on a bench device before everybody; a way back that the generation rule allows: sign the last good list again with a higher number |
| Break-in at the factory or the download site | a changed file is offered | the signature fails, the device refuses | nothing, as long as the key is not there |
| The signing key is stolen | a signed bad list is offered | none at the device | a key that can sign lists and nothing else; a way to replace it; see section 4 |
| The signing key is lost | no renewal can be signed | devices keep the last list | a second key holder, or a replacement key in the next device software |

Worst case of a bad signed list: names are blocked that should not be, or names are no longer blocked, **and some settings change.** A list cannot run code or reach data.

**Corrected 2026-12-29, found by the kernel session:** an earlier version said a list cannot change settings and that the owner can pause Shield. Neither holds for today's device. A block list file can carry settings lines (`#! key=value`, `directive` in `shield.rs`): the network's protection level, whether encrypted DNS and private relay are blocked, strict blocking of adult names, and the category of the names that follow. Names marked malware or phishing stay blocked while Shield is paused or a device's profile is off, so a bad list could block ordinary names in a way the pause does not lift. So a key that signs weekly lists is not "list-only" until the device reads the weekly files for names only, with their categories limited; that belongs into the kernel session's design (section 7, item 1). Until then `renew.py check` refuses a built list that holds any settings line other than the balanced level and the categories general, ads and trackers; that guards the build, not the device.

## 4. Decisions for the operator

1. **Who signs the weekly list. Decided 2026-12-29: (b), a list-only key** (section 7). The choice was: (a) A person, with a key that is never on a server: safest, but 52 signings a year and renewals stop when the person is away. (b) The job, with a key that can sign lists only: no person needed, but a break-in at the factory can sign a bad list (worst case above). (c) The job signs, and the device takes the list only after a waiting time unless a person's second signature is on it: needs device work.
2. **One key for all devices or one per owner.** Today the key is compiled in and the owner's. A weekly list for many devices needs a list key the maker holds, next to the owner's key for the owner's own names.
3. **Whether a device fetches by itself**, and from which address. Without it the weekly job only produces files that somebody must carry.
4. **How old a list may get** before Mission Control says so.

## 5. Proposed order of work (not started)

1. Wire `renew.py weekly` into the factory as a job that builds, checks, and files the report; it signs nothing. Owner of the wiring: to be agreed with the Conductor.
2. Decide 4.1 and 4.2.
3. One download with the four files for the stick and laptop cases; needs only the signing decision.
4. Generation as date, list age in Mission Control (kernel session).
5. The device's own weekly fetch (kernel session), tried in QEMU first: newer list taken, older refused, changed file refused, no network, power loss.

## 6. Not checked

Whether the upload of a Shield list with a signed order has run on a device since ADR 0056's status line was written. Whether the device keeps a clock it can trust when it has never been online.

## 7. Decided: a list-only key (operator, 2026-12-29)

The weekly list is to be signed by the job with a key that can sign lists and nothing else. What that needs, none of it built:

1. **A second key in the device.** Today one key, compiled in, checks the block and allow lists and also device policy, WAN policy and the indicator and maker tables (`policysig::key()` is read by all of them). A key that signs the weekly list with today's device would be able to sign those too, so it would not be list-only. The device has to hold a separate list key and accept it for `BLOCK.TXT` and `ALLOW.TXT` only. Kernel session; needs the operator's yes there.
2. **The owner's own names stay the owner's.** A maker's list key must not be able to remove an owner's exceptions: the owner's allow list is checked with the owner's key and wins a tie, as it does today.
3. **The key itself.** Made and held by the operator or whoever runs the factory's secrets, never by a development session; where it is kept, who can use it, and how the job's use of it is logged.
4. **Replacing it.** A stolen list key is answered by a new device software that holds a new list key; until then the worst case of section 3 holds. Whether a device should also refuse a list that grows or shrinks beyond a limit is an open option.
5. **A first day on a bench device** before the job's list is published for everybody stays in the proposal, now more important: nobody reads the list before it is signed.

Still open from section 4: one maker key or one per owner (item 1 above assumes one maker key beside the owner's), whether a device fetches by itself, and how old a list may get.

## 8. Decided: the device fetches by itself, and checks its list against the servers (operator, 2026-12-29)

- **A device fetches the list by itself: yes, with the option to turn it off.** The owner can switch the fetch off in Mission Control; a device with the fetch off, or with no way out, is renewed by upload or stick as in section 3.
- **How old a list may get: a regular check against the central servers.** The device asks what the newest list is and Mission Control says so when its own is behind.
- **One maker key or one per owner:** answered afterwards, one per owner (section 9).

What the two decisions need, none of it built, all of it the kernel session's design:

1. **The check and the fetch are one exchange.** The device asks a fixed address for the newest generation number, signed with the list key; if it is higher than its own, it fetches the pair. An unsigned "newest" would let anybody on the path tell the device that it is up to date.
2. **The check tells the servers little.** A fixed request with no device identity, no owner, no counters; the answer is the same file for everybody. A weekly request at a random time within the week, so the servers cannot follow one device by its timing.
3. **Three states in Mission Control,** because a failed check is not the same as an old list: up to date (checked on a day), behind (a newer list exists, with the reason it was not taken), and not checked (fetch off, no way out, or the servers did not answer, with since when).
4. **Without the servers the device still knows its list's age:** the generation as build date (section 3). That covers the fetch turned off, the air gap, and an attacker who blocks the check: after a chosen number of weeks without a successful check Mission Control says so.
5. **Off means off.** With the fetch turned off the device sends no check either. The switch is the owner's and belongs under the owner's key, not the list key.
6. **The servers are carriers** (section 2): they hold no key, and a break-in there can withhold a list but not change one.
7. **A first day on bench devices** before the newest number is published for everybody.

In QEMU first: newer list taken, same number left alone, lower number refused, changed file refused, unsigned or wrongly signed "newest" refused, servers silent, fetch off sends nothing, power loss while fetching.

## 9. Decided: one list key per owner (operator, 2026-12-29)

Each owner's devices accept the weekly list under that owner's own list key, not under one key for all devices. With sections 7 and 8 this gives:

**What it buys.** A stolen list key reaches one owner's devices, not every device. One owner's key can be replaced without new software for everybody. An owner who leaves, or who wants no maker's list, is one key removed.

**What it costs, and what has to be designed for it:**

1. **The list stays one file; the signature is per owner.** The job builds one `BLOCK.TXT` and `ALLOW.TXT` a week and writes one 512-byte signature pair per owner. Building and checking do not grow; signing does, by the number of owners.
2. **The job holds many keys.** A break-in at the place that holds them reaches all of them at once, so keeping them apart matters more than their number: a store that signs on request and does not give keys out, a log of every signing, and a limit of one signing per owner and week. Otherwise "per owner" protects only against the theft of a single key.
3. **The check is no longer the same for everybody.** Section 8 asked for a request that names no device and no owner. A device must now fetch its own signature, so the servers see which key asks and when. To keep most of it: the list files stay the same download for all; the signature is fetched under an identifier derived from the owner's public list key that says nothing else; the servers keep no record that joins it to an account. That they could is a stated limit, not a solved one.
4. **Where an owner's list key comes from.** Made when the owner's devices are set up, its public half placed in the device beside the owner's own key and accepted for the two list files only (section 7, item 1). Who makes it, and how it reaches the signing store without a person carrying it, is open.
5. **The stick and laptop cases** need the owner's signature pair beside the common list: the download is two common files and two files of that owner.
6. **A device without an owner's list key** (never set up for renewals, or the owner said no) takes no weekly list and says so in Mission Control; the list on its card stays.

**Open after this decision:** who makes and holds the per-owner keys; whether an owner may sign the common list with their own key themselves instead (the air-gapped owner who trusts nobody's store); how a lost or stolen owner list key is replaced on a running device.

## 10. Decided: no update service of its own; renewals come over the HTP mesh, by quorum (operator, 2026-12-29)

The operator's point: a service that devices ask for updates is itself a way in. Their direction: updates from the central servers go over the HTP mesh, quorum type. How I read it, to be corrected if wrong:

- **No new door.** The device opens no port for renewals and speaks to no separate update address. The question "what is newest" and the files travel inside the HTP session the device already keeps, which is authenticated both ways and started by the device.
- **Quorum on "what is newest".** A device does not believe one server's answer. It takes a list as the newest only when enough independent members of the mesh state the same generation and the same sums. The pattern exists in the tree for other uses: agreement of k of n with kept evidence of a conflict (`os/conductor/conductor-core/src/quorum.rs`, ADR 0071), and the two-thirds agreement of ADR 0004.
- **The signature still decides.** A quorum says which list is newest; the owner's list key says whether the device may load it (sections 7 and 9). Neither replaces the other.

What this changes in the sections above:

| | before | with the mesh and a quorum |
|---|---|---|
| An attacker or a broken server holds back renewals | the device cannot tell (section 3) | one member cannot: the others state the newer generation. Withholding needs most of the members the device asks |
| One server says "up to date" falsely | answered by a signed "newest" (section 8, item 1) | answered twice: signed, and stated by a quorum |
| The check shows the servers which key asks (section 9, item 3) | a stated limit | smaller: the common list can come from any member, also from another device of the mesh; only the owner's signature pair is the owner's |
| A device with no way to the centre but with neighbours | stick or laptop | a neighbour in the mesh can carry the common list |
| Network without any mesh member, air gap | stick or laptop | unchanged |

Open, and not mine to settle: who the members are (central servers only, or other owners' devices too), how many must agree and out of how many, what a device does when members disagree (the proposal: keep its list, keep the evidence, say so in Mission Control), and that the fetch switch of section 8 also stops these exchanges. HTP v2 carries no such message today; the message, its place in ADR 0083 and the quorum rule need their own decision record before anything is built.
