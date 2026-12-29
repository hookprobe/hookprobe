<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Keeping a file's date (proposed 2026-12-29)

Status: **proposed, nothing is built.** It asks the operator for three decisions. Only the client on the owner's
computer (`hsp-sync`) would change. The node and the wire stay as they are; the node would hold 12 more sealed bytes
for each file.

## The decisions asked for

1. **Store the date:** should the client keep the date a file was last changed, sealed with its name, and give it back
   to every file it fetches?
2. **A new date alone:** when only a file's date changed and its bytes did not, should the file *not* be stored again?
3. **Left out for now:** should the date it was created, rights, owner, tags and other extras stay out?

**Recommendation: yes to all three.** The first is best decided before anybody stores real files, because files stored
before it have no date to give back.

## What exists today

The sealed description of a stored file holds a version number, the length and the name. No date is stored. Measured on
the Mac, 2026-12-29: a file dated June 2015 was stored and fetched into another folder; there it carried the time of the
fetch. After a restore of a whole folder, sorting by date says nothing any more. Photos that carry the date they were
taken inside the file keep that one; scans, documents, videos from some devices and most other files do not.

## The proposal

| | |
|---|---|
| What is stored | the date last changed: 8 bytes of seconds since 1970, signed, and 4 bytes of nanoseconds |
| Where | in the sealed description, beside length and name, as version 2 of its content |
| Who can read it | the namespace's members. The node sees a description that is 12 bytes longer, for every file alike |
| When it is taken | before the file is read, from the same look at the file that the check "was it written meanwhile" uses |
| When it is given back | after a fetched file is whole and before it gets its name: `pull`, `pull-snapshot`, `put-back` |
| A file already in the folder | its date is not touched |
| A date the disk refuses | the file is written all the same, and the run says that its date is not set |

There is room: a description may be 1,024 bytes, and the longest one takes 657 today, 669 with the date.

**Files stored before.** They stay readable and are fetched with the time of the fetch, as today. Such a file gets its
date when it is next stored. Nothing is sent again only for this. An `hsp-sync` from before the change refuses a file
stored after it, and says so. Only bench use exists today.

**A new date alone (decision 2).** Every stored version is sealed for itself, so a new date would send the whole file
again. A program that touches a folder of films would send all of them. The cost of saying no: the node keeps the date
the file had when its bytes were last stored.

**What another member can do with it.** A member can store any date, as it can store any bytes. The date decides
nothing in the client: which version is newer is the node's generation number, and a file with a date in the future is
read at every run, which is the safe side of `finding-changed-files.md`.

**Disks differ.** The Mac's disk gives back what was set to the nanosecond, exFAT to a hundredth of a second (measured
2026-12-29). The client compares no dates between devices, so this has no effect.

## What it does not do

- The date a file was created, its rights, owner, tags and extended attributes are not kept (decision 3). Each differs
  between systems, and some, such as the right to run a program, should not come from another device unasked.
- Folders have no dates, and empty folders are not stored.

## What it takes

`hsp-sync` only: the second version of the description, setting the date at three places, and one message. Tests: the
date comes back through each of the three; a file of the old version beside a new one; a description with a damaged
length is refused; a date before 1970 and one in the future; a date alone sends nothing; the runs that are cut off in
every place, with the date looked at in the end. HSP's byte vectors do not change: they do not say what the client puts
in the description.
