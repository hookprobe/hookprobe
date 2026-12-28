<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Finding the changed files without reading them all (proposed and approved 2026-12-28)

Status: **approved by the operator on 2026-12-28, all four decisions, and built in `hsp-sync`.** Tested on the Mac
only, against a node played on loopback. Nothing changed on the node, on the wire, or in what is stored. The text
from here to "As built" is the proposal as it was decided.

## The decisions asked for

1. **Skip the reading:** may `push` and `pull` take a file as unchanged, without reading it, when its size, date,
   change time and file number are what they were when it was last read?
2. **Read again anyway:** should every file still be read in full once in 30 days, a part of them in each run, and
   all of them with `push --full`?
3. **A file whose bytes changed and nothing else did:** should it be named and *not* stored?
4. **Disks that do not record enough** (exFAT, and Windows for now): should every file be read there, as today?

**Recommendation: yes to all four.** Decision 1 gives the speed; 2 to 4 are what make it safe.

## What exists today

Every `push` reads every file of the folder and compares its SHA-256 with the one last stored. `pull` does the same
for the files it fetched. Nothing is missed, and the time grows with the bytes in the folder.

Measured on the Mac (M5 Pro, internal disk, 2026-12-28, one run each):

| | |
|---|---|
| read and hash a file of 2 GB | 0.58 GB/s; hashing alone is 0.59, so the hash sets the pace, not the disk |
| look at size and times of 20,000 files | 0.04 s |

By these figures 500 GB take about 14 minutes in every run, changed or not. A slower disk takes longer.

## What a file system records

A file has a date, which a program can set back, and a change time, which the system sets itself. Tried on two file
systems, each change made to a file of the same size:

| What was done | APFS (the Mac's disk) | exFAT (USB drives) |
|---|---|---|
| bytes written | seen | seen |
| bytes written, date set back | **seen**, by the change time | **not seen** |
| another file moved over it, with the same date | seen | seen, by the file number |
| written through a memory map | seen once it is flushed or closed | the same |
| two writes one right after the other | told apart, 200 of 200 | **not told apart, 199 of 200** |

So on APFS the case "size and date the same, bytes different" is found without reading. On exFAT it is not. Linux
file systems and network shares were not tried.

## The design

**What is kept.** One more file in the state folder, `read`: for each name its size, date, change time, file number,
the SHA-256 and the day it was read. It only saves reading. If it is lost, or does not fit, the file is read. It is
written with the journal that the tables use.

**When it is believed.** All of these, or the file is read:

- Size, date, change time and file number are the same.
- The last change was at least 10 seconds before the reading began. A write in the same moment can carry the same
  time. A file just written is read once more by the next run.
- The disk records a date set back. Each run tries it once with a small file of its own in the folder.

**What does not change.** A file is always read as it goes up, and what is stored always opens. The guard against a
program that rewrites the whole folder counts the same files. A rename is still known by its bytes: a new name is read.

**Reading again.** Each run also reads the files that were last read 30 days ago or longer, oldest first, at most
16 GiB a run. With one run a day that covers about 500 GB in 30 days. A larger folder takes longer, and the run says
how old the oldest reading is. `push --full` reads everything at once. Both numbers are first values, not measured.

**Bytes changed, everything else the same.** Two things do this: a disk that damaged the file, or a change the system
did not record. Today such a file is stored as a new version, so a damaged photo replaces the good one as the newest.
Proposed: it is named, not stored, and nothing on the node changes. The owner then either moves it away and runs `pull`
for the node's copy, or saves it again, which gives it a new date and makes it an ordinary change.

## What can still go wrong

- A change the system does not record is found by the full reading only, up to 30 days later, or longer for a folder
  over about 500 GB.
- A program that can write to the disk below the file system, or move the computer's clock, can hide a change. Such a
  program can also change the files themselves.
- A file system that passes the trial and is wrong in another way. The full reading is the answer to that too.

## Alternatives

- **Keep reading everything.** Nothing is missed within a run. The cost is the time above, in every run.
- **Size and date only,** as many tools do. It misses a date that was set back, which the change time shows for free.
- **Be told by the system** (FSEvents and its like). It works only while a program listens, and differs on each
  system. It belongs in the client application, and would still need this as its fallback.
- **A faster hash.** The library runs without the processor's SHA-256 instructions here. Using them would help the
  first run and the full reading, and can be done as well; it was not measured. A run would still read every byte.

## What building it takes

- `hsp-sync` only: the file `read`, the trial of the disk, `--full`, the reading of the oldest files, and messages.
- Tests: every row of the table above on this Mac; the state cut off in every change; a damaged file named and not
  stored; a lost or old `read` file; each safeguard taken out once.
- Not part of it: a real node, Linux, network shares.

## As built (2026-12-29)

`hsp-sync/src/reading.rs`, tests in `hsp-sync/tests/unread.rs`. As proposed, with these points:

- **The notes (`read`) are one file with its own hash,** written after each GiB read and at the end of the reading,
  not through the journal. A run cut off reads at most about that much again. Notes that are lost, cut short or
  damaged are not used, and every file is read.
- **A file is taken as unchanged only if the hash in the notes is also the one last stored or fetched.** Every other
  file is read.
- **Only files on the folder's own disk.** The trial is made in the folder; a disk mounted below it is read in full.
- **`pull` never writes over a file on the word of the notes.** It reads the file first.
- **A damaged file is named by every run** until it is moved away or saved again.
- **The trial looks at the change time alone.** The first version looked at the file number too and trusted exFAT:
  emptying a file there changed its number. The test on a real exFAT image found it before anything was merged.

Tested: each row of the table above but the memory map; a file just written; the 30 days and `--full`; a damaged file
with both ways on; a folder rewritten as a whole; lost and damaged notes; the whole older test suite of `hsp-sync` with
skipping on, its kills and power losses included. The two exFAT cases need a disk image and are run by hand. Of ten
safeguards taken out once each, tests noticed nine. The tenth, the file number, is covered by the change time on this
Mac's disk, and exFAT is never trusted.

Measured on the Mac, a push where nothing had changed, 24 files of 1 MB on a memory disk, three runs each: 89 to
93 ms reading them all, 39 to 41 ms not reading them. About 2 ms for each MB is saved; what is left does not grow with
the size of the files (25 ms of it is the pause in the trial of the disk). For 100 GB that would be some three and a
half minutes of reading, which is worked out from this and not measured.

Not tested: a real node, Linux by hand, network shares, a folder of hundreds of gigabytes, the bound of 16 GiB with real
files (its choice of files is tested).
