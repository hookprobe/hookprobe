# Design proposals for the remaining decisions

Written 2026-12-27 from source at `894c55edb` (read only; nothing here is built or tested). The kernel session
read the D-01 and F-06 designs against the code; its five notes are included. On 2026-12-27 the operator chose the
recommended option for D-01, F-02/F-13, F-06 and F-08 in the assessment session. The operator approved the code
for F-06, D-01 and F-07 in the kernel session the same day.

## D-01: an owner setting for new devices

**Problem.** `devpolicy::signed_policy` gives every unlisted MAC the policy `full`. A quarantined device that changes
its MAC is a new device with full access.

**Proposal.** One owner setting, `new_devices`, kept in the owner journal (ADR 0055):

| Value | A new device gets | Closes the MAC change? |
|---|---|---|
| `full` (default) | Everything, as today | No |
| `internet_only` | The internet; no LAN, no Mission Control | Partly: a quarantined device regains the internet |
| `quarantine` | DHCP, ARP and DNS to the AP, until the owner approves it | Yes, except for a copied MAC (see limits) |

A device is **new** when it has neither a signed `DEVICES.TXT` line nor an owner `device_policy` rule. Approving it means
writing an ordinary `device_policy` rule; no second list is needed.

**Order.** The new-device default comes last: a session isolation (`actions::isolated`) is read first, then the signed
line and the owner rule, then this setting. Other defaults for unlisted devices stay as they are; in particular a new
device under `internet_only` still gets the standard Shield profile.

**Rules the implementation must keep:**

1. **Default unchanged.** With the setting absent, every decision is the same as today.
2. **One place.** `policy_of` applies the default only when both sources are silent. `signed_policy` must then say "no
   line" instead of `Full`, because `ownerapi` uses it to preview removing a rule: removal would return the device to
   the new-device default, not to `full`.
3. **Turning it on must not cut off the household.** The `dry_run` preview lists the devices now known (current leases
   and recently seen stations). The owner confirms which to approve; those rules are written first, the setting last.
   A device that is isolated or quarantined at that moment is never approved by this step.
4. **No lockout.** Refuse to turn it on unless the device behind the requesting session is among the approved ones or
   the session comes over the management path, which does not use `devpolicy`. If the approvals do not all fit in the
   journal (512 rules in all), refuse and change nothing.
5. **Revoke all.** `revoke-all` removes the approvals and must remove this setting in the same step. Otherwise every
   approved device would become new at once.
6. **Damaged journal or refused `DEVICES.TXT`.** Devices whose rule is lost become new and get the setting's policy, if
   the setting itself was replayed. That is the safe direction, but it must be reported, not silent.
7. **Private MACs.** Show the existing `private_mac` flag next to a new device and say that a phone which rotates its
   address will have to be approved again.
8. **Tell the owner.** One notice per new restricted device, rate limited, in Mission Control and through the alert
   hook. A stream of invented MACs must not fill the journal: nothing durable is written before approval.
   The device list already shows the effective policy, but not why: the API needs a field that tells "restricted
   because new" from "restricted by a rule".

This is declared owner policy, not a detection, so it does not conflict with ADR 0023.

**Limits to state in the UI.** A device that copies the MAC of an approved device still passes. Devices behind the same
unmanaged switch reach each other without crossing the CM5.

**Tests.** Setting absent: every existing `[P-devpolicy]` and artifact-store row unchanged (they assert `full` for an
unlisted MAC). New rows reset the setting afterwards, because the tables are static. `quarantine`: a new MAC gets DNS only, on IPv4
and IPv6; approved, signed and pinned devices are unaffected; a quarantined device that changes its MAC stays
restricted. Turning it on without the requester approved is refused. Removing an approval, `revoke-all`, a reboot, and a
power cut between the approvals and the setting. Metal row: the Pi 4 changes its own MAC after an isolation.

## F-06: the owner's key works while others guess

**Problem.** Failures are already counted per source (5 a minute). The fault is the second limit, 60 a minute for all
sources together: it is checked before the key, so others can use it up and lock the owner out.

**Proposal.** In `login_from`, keep the per-source limit first, then verify the key, and apply the global limit only to
wrong keys. A correct key is accepted. A wrong key is counted, also above 60, and gets `BadToken` below the global limit
and `Throttled` above it; neither tells a guesser anything about the key. The extra work is one SHA-256 per attempt.

**What this costs.** The global limit no longer slows an attacker who uses many sources. A factory-made owner key is 24
random characters (120 bits), so guessing it stays hopeless. A key the owner chooses needs only 16 characters and can be
weak. With more sources than slots, an attacker who takes turns at four guesses each never gets throttled. The
draft therefore uses 256 slots, one per address of a /24. More addresses than that remain a residual.
One fault to fix with it: there are 16
slots, and the one with the oldest window is reused even if its source is still throttled, so with 17 or more sources a
throttled source can get a fresh count. Reuse the oldest slot that is not throttled first; if all
16 are throttled, reuse the oldest, so a new source can always present a correct key.

**Not covered.** Someone who uses the owner's own address can still use up that address's 5 tries. The lease binding
makes this hard on the LAN. `reauth` has its own limit of 5 a minute for all
callers; the API checks for a live session before it routes there (`http.rs`, `auth.check`), so a stranger cannot use it up.

**Tests.** Extend `[P-mcauth]`: 60 failures from 12 sources, then the owner's correct key is accepted; a wrong key at
that point is `Throttled` and still counted; the owner's own source after 5 failures is still `Throttled`; a throttled
source keeps its count when a 17th source appears.

## F-02 and F-13: secrets tied to the measured system (plan only)

HBoot derives the seal root from the device secret and the kernel measurement, and hands over only the result. A plain
version of this would make stored data unreadable after **every** update, so the migration comes first:

1. Decide what is bound: the exact kernel, or the signer plus a minimum security version. The second survives updates
   and still shuts out older kernels, provided the version number (SVN) is raised when a release fixes a security fault.
2. Decide how existing sealed data moves: re-sealed once by the old kernel for the new root, with a way back if the
   trial boot fails.
3. F-13 in the same HBoot change: on units without provisioned OTP, stop signing with the shared key and report
   "not attested".

This needs an ADR before code. It changes HBoot's pinned bytes and ships by reflash. The OTP version floor is
irreversible and stays a separate operator decision.

## F-07: restarts after repeated crashes

**Decision (operator, 2026-12-27).** Three quick restarts, then waits of 1, 5 and at most 15 minutes between further
ones. The network is down during a wait. The device never stays down for good.

**Today.** A panic (crash kind 1) or kernel fault (kind 2) always restarts at once. Only the self-heal reset (kind 3) has
a backoff (`rtwdog::self_heal_allowed_after`).

**Proposal: count at boot, wait at boot.**

| Crashes in a row | Before this boot goes on |
|---|---|
| 1 to 3 | No wait |
| 4 | 1 minute |
| 5 | 5 minutes |
| 6 or more | 15 minutes each |

1. **Not in the crash handler.** The runtime watchdog resets the unit after about 16 seconds, and the handler runs in a
   broken state. The crash path stays exactly as it is.
2. **The counter** is a small checksummed record of its own next to the crash record, with its own magic, like the
   Wi-Fi recovery record. The crash record's format does not change, so both slots keep reading it.
3. **At boot,** after `take_crash_at_boot`: crash kind 1 or 2 adds one; a planned reset (written by
   `crashrec::write_planned`) clears it; kind 3 leaves it alone, because it has its own rule.
4. **Fifteen stable minutes** clear it. "In a row" therefore needs no uptime in the crash record: a crash after 15 good
   minutes finds the counter at 0.
5. **Never delay an update's fallback.** A trial boot never waits: the trial is committed only after Wi-Fi and the WAN
   have worked for a while, so a wait there would fail every update. The kernel knows at start whether it runs the
   trial slot (`otaimg::Boot`). In a committed boot the wait sits before Wi-Fi and the network start.
   A crash of the trial kernel must not count against the committed slot, and the crash record does not say which slot
   wrote it. So every boot writes its own slot letter into the counter record at the start. The next boot counts a
   crash only if that letter is its own.
6. **Pet the watchdog during the wait,** and do nothing else that could crash: no network, no Wi-Fi.
7. **A power cycle skips the wait.** The record is in DRAM and is lost, which gives the owner a way to retry at once.
8. **Say so.** The console prints the count and the wait; `/api/health` and one alert report them once the unit is up.

**Not covered.** A hang that the watchdog ends leaves no crash record and is not counted. The agreed rule is about
crashes; counting hangs too would be a separate decision.

**To check on metal first.** The record must survive the reset after a real panic and a real kernel fault. The crash
record beside it is built for this, but it was not re-checked here. If the counter is lost, it reads as 0 and the unit
restarts at once, as today.

**Tests.** A pure function over (count, slot, crash kind, planned, stable time) that returns the new count and the wait; rows
for 1 to 7 crashes, kind 3 in between, a planned reset, a damaged record (reads as 0), a trial boot
that crashes (no wait, not counted by the committed slot) and a crash of the slot's own kernel. A
metal row needs a bench image with the `crashtest` feature and the operator's approval.

## F-08: predictable connection numbers (accepted for now)

smoltcp 0.13.1 offers no way to replace its generator. Risk accepted by the operator on 2026-12-27; look again when
smoltcp adds a hook or the dependency is patched for another reason. TLS still protects the sessions.
