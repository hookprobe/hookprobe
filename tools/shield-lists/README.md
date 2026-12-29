<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Shield's lists

How the free block list for heqk devices is put together. No list file is kept here: only the tools, our own names and our own exceptions.

## The sources (2026-12-28)

| category | source | terms |
|---|---|---|
| ads | AdAway default blocklist, `github.com/AdAway/adaway.github.io` | CC BY 3.0, credit |
| ads | Tiuxo hostlist, ads, `github.com/tiuxo/hosts` | CC BY 4.0, credit |
| general | Steven Black's ad-hoc list, his own part only, `github.com/StevenBlack/hosts` | MIT |
| ads | hostsVN, `github.com/bigdargon/hostsVN` | MIT |
| trackers | AdGuard CNAME original trackers, `github.com/AdguardTeam/cname-trackers` | MIT |
| trackers | `own_names.txt`, HookProbe's own (doc 134) | ours |

This is our reading of the terms, not legal advice. Read a source's README before adding it, not only its licence field: two lists called MIT turned out not to be free (doc 132, section 7).

## Building

```
build_list.py build --least 10 --allow exceptions.txt --credits CREDITS --out BLOCK.TXT --allow-out ALLOW.TXT \
  ads:adaway ads:tiuxo general:stevenblack-own ads:hostsvn trackers:original-trackers trackers:own_names.txt
```

`CREDITS` is `credits.txt`: every maker with the licence link and the MIT texts; it travels inside `BLOCK.TXT`. `build_list.py` downloads nothing and signs nothing. Signing is `os/kernel/tools/policy-sign.py`.

## Before a list goes to a device

1. `shield_check.py`: Shield's own reader takes every line.
2. `gate.py` with `visit.mjs`: websites still open; a name that breaks one goes into `exceptions.txt` with the date and the test.
3. heqk in QEMU with the signed list: on, paused, off, on again.
4. `check_box.py` on a client of the device.
5. `alias_test.py`: eight made-up answers that lead over aliases. `serve` is the upstream the device asks, `check` runs on a client.

## Our own names

`follow.mjs` and `own_list.py` find names that many unrelated websites call and that only collect. They are candidates: the rule also proposes names people need. A person judges each one, and it enters `own_names.txt` with its reason.

## Renewing

The sources change; a list that is never renewed slowly stops working. One renewal:

```
renew.py fetch NEW_FOLDER                       # the five sources again, each renewal in its own folder
build_list.py build ... (as above, from NEW_FOLDER)
renew.py check OLD_BLOCK NEW_BLOCK NEW_ALLOW --open must_open.txt --own own_names.txt --exceptions exceptions.txt
```

`check` ends in FAIL when the new list lost more than a tenth of the old names or grew by more than a quarter, when a name of `must_open.txt` would be blocked, when an own name is not blocked, or when an exception is not open. `fetch` says so when a source's header no longer names its maker or terms. A FAIL is a reason to look at what changed, not a verdict. After a PASS the five checks above still come before a device gets the list.

**Who and how often (operator, 2026-12-29): the software factory, weekly.** For that job the three steps are one command:

```
renew.py weekly WORK
```

It fetches, builds `WORK/BLOCK.TXT` and `WORK/ALLOW.TXT` with `credits.txt` inside, checks them, compares the sources with `renewal.json` (the record of the last renewal: date, sums and name counts, no names), and writes `WORK/report.md`. After a PASS it writes the new record to `WORK/renewal.json`; committing that record is how main shows what changed in which week. On FAIL a person looks.

**A renewal can be built again by somebody else.** `fetch` takes each source at one fixed version and writes its commit to `COMMITS.json`; the record names those commits and the sums of our own files that decide the result. `renew.py again WORK renewal.json` fetches exactly those versions, builds, and ends in SAME or NOT THE SAME LIST. Tried on 2026-12-29: three more builds of the day's list on the same computer, one of them with another Python version, all with the same bytes. The same day the record was built again on a second computer (Linux on x86, the first was a Mac): SAME.

### What the weekly job needs

Wired in as `.github/workflows/shield-lists.yml` (Mondays, and on demand); what it does around `renew.py` is `tools/factory/shieldlist.py`. A source's newest commit moves almost every week: a new date or commit alone is not a changed record.

| | |
|---|---|
| When | once a week, and on demand |
| Runs on | a clean checkout of main; `python3` (3.9 or newer, standard library only), `git`, `curl` |
| Network | outbound HTTPS to `github.com` (to look up each source's newest commit) and `raw.githubusercontent.com` (the five files). Nothing else |
| Secrets | none. The job holds no key and signs nothing |
| Command | `python3 tools/shield-lists/renew.py weekly WORK`; exit 0 is PASS, 1 is FAIL |
| Keeps | `WORK/report.md`, `WORK/BLOCK.TXT`, `WORK/ALLOW.TXT`, `WORK/renewal.json`, `WORK/src/COMMITS.json` as files of the run |
| On PASS with a changed record | proposes `WORK/renewal.json` as the new `tools/shield-lists/renewal.json`, in a pull request a person or the usual checks merge |
| On PASS with nothing changed | nothing to commit; the run's files are the proof that the week was checked |
| On FAIL | one issue with `report.md`; nothing is proposed, and nobody builds on that run |
| Never | signs, uploads to a device, changes `own_names.txt`, `exceptions.txt` or `must_open.txt`, or lowers a limit to make a run pass |

The job signs nothing and sends nothing to a device: how a renewed list is signed and how it reaches devices that are online, offline or never connected is a separate design, open (doc 135). Read every source's terms again once a year.
