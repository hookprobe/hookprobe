<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# One thing on paper: the recovery key vouches for the member list (proposed 2026-12-27)

Status: **approved by the operator on 2026-12-27, all three decisions, and built the same day** in
`hsp-client` and the reference shell `hsp-sync` ("As built", at the end). Tested on the build host in
loopback only; not audited. It needed no work in the kernel and no change to the format on the disk.

## The decisions asked for

1. **Should the recovery key sign one small record, at the moment it is made, that says where the member
   list (the roster) stood?** A device signed in later by the recovery key alone then takes the node's
   roster only if it passes through that point.
2. **Should `recover` with the key alone use that record, and keep `--roster` as a second way?** The second
   way is for a household enrolled before this, and for a node that has lost the record.
3. **Should `enrol` stop asking the owner to keep the `ROSTER` line beside the recovery key?** `members` and
   `admit` keep showing it, because a new device that joins beside an enrolled one still needs it.

**Recommendation: yes to all three.**

## What exists today

- The recovery key is 256 random bits, shown once as 55 letters and digits. The roster names its public
  half like a member (`key-management.md` section 5a).
- The entry that names it is signed by a device. The recovery key itself signs nothing about the roster.
- So the key alone cannot tell the owner's roster from one a node made up: a node can write a roster of its
  own, name the owner's recovery key in it (the public half passes through the node) and wrap a key it knows
  to it. Shown in a test on 2026-12-27.
- Since 2026-12-27 `enrol` shows a `ROSTER` line (66 characters, nothing secret) to keep with the key, and
  `recover --roster` takes the node's roster only if it passes through that line. `recover` without it
  stops.

The owner therefore keeps two things on paper, 55 and 66 characters, and needs both on the worst day.

## The proposal

When a recovery key is made (`enrol`, `new-recovery`), the device holds its secret for a moment, to show it.
In that moment it also signs, with the recovery key, one record:

| Field | Content |
|---|---|
| What it is | a mark `HPSA`, the suite and format numbers, the namespace |
| For which node | the node's fingerprint |
| Where the roster stood | the number of the entry that names this recovery key, and the roster's head after it |
| Who signs | the recovery key's public signing half, then its signature over all of the above |

- The device stores the record at the node as an object of its own, like the checkpoints and the links.
  The node does not read it.
- `recover` with the typed key: it reads the records, keeps the one signed by the typed key, checks the
  signature, and takes the node's roster only if it passes through the point the record names. This is the
  check `--roster` does today, with the point delivered by a signature and not by paper.
- A recovery key signs exactly one such record, because its secret is gone from every device once it has
  been shown.
- Nothing changes in a roster entry, in the roster's rules, or in what the recovery key is.

## What it gives, and what it does not

| Case | With the proposal |
|---|---|
| A node makes up a roster and names the owner's recovery key in it | Refused: the node cannot sign the record without the recovery key |
| A node serves the owner's roster as it was when the key was made, and hides what came after | Accepted, as with the `ROSTER` line kept from that day. The device is then missing later members and later revocations |
| The same, and a device revoked since then works with the node | It can sign new entries after the old point and be taken as a member. The same holds for the `ROSTER` line today |
| The node, or a device with a session, deletes or damages the record | `recover` stops and says so. It does not fall back by itself |

- The proposal makes the paper shorter. It does not make recovery stronger than a `ROSTER` line kept from
  the day the key was made.
- A line kept from a later day is stronger: it also covers what happened up to that day. An owner who
  wants that keeps the line as well, and `recover --roster` takes both: both must pass.
- A record that is lost cannot be made again, since nobody holds the recovery key's secret. The repair is
  `new-recovery`, which makes a new key and a new record. It needs one device that still works.
- It is not audited. It adds one more signed record to what the review has to read
  (`security-validation.md` section 3).

## What was looked at and not proposed

| Option | Why not |
|---|---|
| One code that holds the key and the line (121 characters) | Nothing new to build, but more than twice as much to copy by hand without a mistake |
| A short piece of the roster's hash added to the key (for example 8 more characters) | 40 bits can be searched: a node could make up a roster that fits. A piece long enough to be safe is 26 characters, most of the line |
| The recovery key signs the roster's entry itself | A change to the entry's format and to the roster's rules, for the same result as the separate record |

## What changes for the owner

- `enrol` shows the recovery key and says: keep this. It no longer asks for the `ROSTER` line with it.
- `recover` needs the 55 characters and nothing else.
- A household enrolled before this has no record. Its owner goes on with `recover --roster`, or runs
  `new-recovery` once to get a key with a record.
- Joining a new device beside an enrolled one is unchanged: the `ROSTER` line is shown on one and read on
  the other.

## Cost

- `hsp-client`: the record, about the size of a link record; its vectors.
- `hsp-sync`: written by `enrol` and `new-recovery`, read by `recover`; the texts; tests in loopback, with
  the made-up roster of 2026-12-27 as the first case.
- `key-management.md` section 5a and `security-validation.md` section 3.
- No kernel work, no change to the format on the disk, no new command in the storage protocol.

## As built (2026-12-27)

- **The record:** `hsp_client::keys::anchor`, 172 bytes: `HPSA`, suite, format, namespace, 0, the node (32),
  the roster's length (4), the hash of its last entry (32), the recovery key's signing half (32), then the
  signature of all that. The table above says "the number of the entry"; as built it is the roster's length
  after that entry, the form `Roster::passes` reads.
- **Where it is kept:** one object of the shell's own (`hsp_sync::members::ANCHORS`), the newest recovery
  key's record only. `new-recovery` replaces it, since the key before is a member no longer.
- **`recover`** with no option is the key alone. It stops when the node holds no record this key signed and
  names `recover --roster` as the second way. `recover --roster` uses the record too when there is one.
  `--unchecked-roster` is unchanged, for a bench.
- **`enrol` and `new-recovery`** show the key and say that `recover` asks for nothing else.
- **Tests:** `hsp-client/tests/keys.rs` (`the_recovery_key_says_where_the_roster_stood`: every bit of the
  record changed, another node, namespace, key and signer) and `hsp-sync/tests/sync.rs`
  (`the_recovery_key_alone_refuses_a_roster_the_node_made_up_around_it`: the made-up roster with no record,
  with a record the intruder signed, and with the owner's real record copied beside it; a damaged record;
  the `ROSTER` line as the second way; a new recovery key).
- A byte-level vector from the independent script: done 2026-12-28 (`hsp-vectors.md` section 4), agreed on the first run.
- **Not done:** a review; a device.
  A run of `enrol` that stops between the roster and the record leaves a key with no record.
