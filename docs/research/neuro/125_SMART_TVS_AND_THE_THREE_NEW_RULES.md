<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 125: Smart TVs and the three new rules (2026-12-27)

- **Status:** done. On smart TVs of 2026, used by a script in a laboratory:
  **missing names passes** (0 alerts in 32.9 days on three unseen TVs with plain DNS, §9; it hangs on one file); **new place and many places fail**, and **no limit on the number of
  places tells a TV from a relay** (§7). §1 to §5 were written before any row was read.
- **Why:** docs 122, 123 and 124 passed on 27 smart-home devices from 2016 and 2017, with no TV among them. TV boxes are what Kimwolf uses. Published
  counts say that a TV passes doc 124's limit of 48 places a day (doc 124 §10).
- **Questions:** (A) do the three rules, unchanged, stay quiet on TVs of 2026? (B) if the count of places does not, is there a limit for
  TVs that would still show a relay?

## 1. Data

"Watching the Watchers: Privacy Analysis of U.S. Smart TV Automatic Content Recognition", I. Mammadov and others, 2026, CC BY 4.0,
[Zenodo](https://zenodo.org/records/22698120). Eleven files, April and May 2026. One row per packet: time, size, addresses, ports, DNS answers.

- **We use the copies on Hugging Face** (operator: "Yes, download them"), not the originals. The copies are smaller files; that the rows are the same is
  not checked, and the sums prove the copy only. Revisions and SHA-256 sums are in `SOURCES.tsv` beside the data.
- **A script used the TVs, not people** (per the paper, read by the intel-data session): idle, antenna, HDMI, free streaming, Netflix, Tubi, YouTube,
  mirroring, each many times. Apps start more often than at home, but few different apps are used. One laboratory, about one TV for each model.
- Seen before this plan: description pages, column names, row counts, first and last time of each file. The files were downloaded before the
  plan and before the register entry; none was opened as data.

| Part | Systems | Files |
|---|---|---|
| Development, 5 files | Google TV, Fire OS | Sony, Sony non ACR, Hisense, TCL non ACR; Fire |
| Set aside, 6 files, folder locked | Tizen, webOS, Roku OS, SmartCast, Xumo | Samsung; LG; Roku, TCL; Vizio; Xumo |

The split is by operating system, so the test is on five systems the limits never saw. The intel-data session proposed it. While messages crossed, the
plan named another split for a few minutes (`de6643706`, four files set aside), and files were moved between the two folders, last at 20:38:24 UTC.
No file was opened as data by then.

**Known beforehand:** TVs pass 48 places in published counts, and one of these is a count of Fire TV apps (doc 124 §10). Fire is in the development part.

## 2. The counts

- Rules, names and windows as in docs 122, 123 and 124. **Names come from DNS answers only**, not from TLS. Device-days are hours with a sent frame,
  divided by 24. Size is the file's `packet_size`; whether it includes the 14 bytes of the Ethernet header is checked on a development
  file; if so, 14 is taken off each packet.
- **One TV for each file:** the hardware address that sends most bytes from a home address to outside. How many others send, and their shares, is
  printed; none of them is counted.
- **Repeated rows:** the files are merged from many captures that may overlap. Rows equal in all columns count once; their number is printed.
- **The DNS reader is checked first:** the number of answers, of answers with an address, and with code 3 is printed for each file.
- **Gaps first:** hours without a frame are reported for each file before any alert.
- **Full windows:** a 24-hour window is full if at least 18 of its hours have a sent frame. For each TV the number of full windows is reported. An hour with one
  frame counts as an hour, and a window with few hours reads too low.
- **Contacts without a name:** reported for each TV as a share of the bytes and of the addresses. The files are merged from many separate captures, so
  an answer can lie before the start of one. Such a contact counts as its /24 (/48), as in docs 122 and 124. If the share is high, a count by name
  is not to be trusted, and the result says so.
- The first rows of one development file may be printed to learn how DNS answers are written. After that only counts are printed.

## 3. Question A: the three rules unchanged

| Rule | Numbers, unchanged |
|---|---|
| New place (doc 122) | 1 MB in 24 hours to a full name never used, after 3 days |
| Missing names (doc 123) | 20 in 10 minutes or 1 hour, 26 in 24 hours |
| Many places (doc 124) | 16 in 10 minutes, 28 in 1 hour, 48 in 24 hours, registered domain |

Each is run on the development part. The set-aside part is read in **one single run, questions A and B together, after B's limit is committed**. **Bar: at most 0.14 alerts per device-day** (one a week
for each TV, as for phones and computers), on the set-aside part. The six set-aside files span 80 days from first to last
packet, fewer with the gaps. The bar of 0.01 for small devices cannot be shown on that: with no alert at all the rate is only below about 0.04 (95%). If fewer than
21.4 device-days remain, even no alert does not show 0.14, and the result is "not settled". For the new-place rule the days
count only after its three learning days, which takes up to 18 of the 80. The bar applies to the measured rate; the upper end (95%) is printed beside it.

## 4. Question B: a limit for TVs

- Only the 24-hour window, and only full windows (§2). Places by **full name** (else /24 or /48) and by address.
- **Limit:** twice the highest reading of any development TV in a full window. A TV without a full window is left out and named.
- **It is useful only if it stays below half of the quieter relay** of doc 124 §1 and §7: 145 full names, 206 addresses. Above that the kind is
  dropped. If both are dropped, the answer is: no limit for TVs, leave them out.
- Registered domains are not used here: the relay's 290 counts full names, and how many domains those are is not known.
- If both stay, the one with the larger distance to the relay (relay figure divided by limit) is tested.
- **Test, once:** at most 0.14 alerts per device-day on the set-aside TVs, and no TV with more than two alerts. The same
21.4 days hold, counted from full windows only.

**Predictions:** many places unchanged fails (90%); missing names passes (80%); new place fails (60%), because streaming servers get new names;
a TV limit exists and passes (50%).

**Changed after review, before any row was read:** B first compared registered domains with the relay's full names; the order of the runs, full
windows, the days after learning and the share without a name were missing. After a second look at the tool: one TV for each file, repeated rows, the DNS
check. Days for the new-place rule are hours / 24 here and were started days in doc 122; hours are the stricter count.

## 5. What a result would allow

A pass says "quiet on six scripted laboratory TVs", with no word about homes, about detection, or about a TV that is itself a relay. No training: the
files are used to set and test limits only.

## 6. First look at the format, before any count

2026-12-27, 20:46:11 UTC, after the seal was on main (pull request 3076). One file, Hisense: column names, the first 2,097,152 rows for sizes and answer codes, the first eight
answers, the time format.

- **Header:** the smallest packet with a port has 54 bytes, which is 14 + 20 + 20. So **14 bytes are taken off each packet**.
- **Repeats:** no column numbers frames or streams, and the time has six digits after the point. Equal rows are therefore real repeats.
- **DNS answers** are written as the tool expects: one name, a list of addresses with commas, the code as `0.0`.
- **A warning:** all 36,540 answers in this part have code 0. If failed lookups were removed from the files, the missing-names rule would pass for no reason. So, fixed now:
  **the missing-names rule is judged only on files that hold at least one answer with code 3.** If fewer than 21.4 days remain in such files, the result is "not settled".

## 7. Development count, and the answer to question B

Read on 2026-12-27, 20:46:24 UTC, with plan `ff981afd2` and tool `d30adecc4` (SHA-256 `72bcc05cb7fa88f4d85243432542a1849bcaf91403f1e11a5530d875bed74a25`).

| TV | Hours with a frame, of the span | Full names in a full 24 hours | Addresses in a full 24 hours | Bytes without a name |
|---|---|---|---|---|
| Fire | 197 of 485 | 185 to 232 | 677 to 890 | 0% |
| Hisense | 170 of 193 | 160 to 233 | 419 to 596 | 58% |
| Sony | 121 of 121 | 163 to 235 | 409 to 528 | 70% |
| Sony non ACR | 216 of 247 | 49 to 282 | 109 to 600 | 82% |
| TCL non ACR | 150 of 169 | 154 to 250 | 343 to 579 | 0% |

**Question B: no limit for TVs.** Twice the highest reading is 564 names or 1,780 addresses; both are above the useful ends of 145 and 206, so both kinds are dropped
by the rule of §4. A normal TV in this laboratory talks to about as many places as the quieter relay (290 names, 412 addresses a day). **Counting places cannot tell the two apart.**

| Question A, development part | Alerts | Days | Per day |
|---|---|---|---|
| New place, 1 MB | 12 | 22.6 | 0.53 |
| Missing names | 0 | 35.6 | 0; highest reading 2 |
| Many places, 48 a day | 438 | 35.6 | 12.3 |

- **Names are often not visible.** On three of the four Google TV sets 58% to 82% of the bytes go to addresses for which no DNS answer was seen. Encrypted DNS would explain it; we have not
  checked. There the count by name is mostly a count of /24 networks and not to be trusted (§2).
- All five files hold answers with code 3 (2 to 969), so the missing-names rule is judged. Two answers in one file are thin evidence that failed lookups were kept.
- Exact repeats left out: 13.0 million rows in the Fire file, 5.7 million in the Sony file, under 63,000 in the others.
- A second hardware address sends 36% of the outside bytes in the Fire file and 42% in the Sony file. By the plan it is not counted; the readings of these two TVs may be too low.

**For the single run on the six files:** see §8, which replaces what §3 and §4 say about it.

## 8. Recount, and a smaller run on the six files

The intel-data session counted the five files with its own program, written from this plan, and got the same figures. It also found:

- **Encrypted DNS is confirmed.** Sony, Sony non ACR and Hisense send 57,000 to 103,000 packets to port 853 against 2,000 to 3,700 to port 53. TCL non ACR and Fire send none to 853. There the
  missing-names rule sees almost nothing, so their 0 alerts mean little. The development evidence is TCL non ACR and Fire only, about 14.5 days.
- **The second hardware address is probably the same TV** on its other network port: in the Sony and Fire files the two never send in the same hour. Question B's outcome stands, because more hours
  can only raise a maximum.

**The run, fixed before the six files are opened:**

1. **Only the missing-names rule**, numbers unchanged (20 / 20 / 26), bar 0.14 alerts per device-day, at least 21.4 days.
2. New place and many places have **failed for TVs on the development files** (0.53 and 12.3 alerts a day). They are not run on the six, and nothing about places is printed or stored, so the
   six stay unread for these questions.
3. A file is judged only if at most **20%** of its outside bytes have no name and it holds an answer with code 3. Otherwise it is listed as "rule blind here".
4. Another sender with at least 5% of the outside bytes that shares no hour with the first is the same TV and is counted with it. One that shares an hour is left out and printed.
5. **"Not settled" is quite possible:** after the gaps and the blind files fewer than 21.4 days may remain.
6. A pass covers only TVs that use plain DNS.

New command `tv_places.py missing`; the repeated count on the five files with it is a check of the program, not new evidence.

## 9. The run on the six files: PASS for missing names

One run on 2026-12-27, 20:56:05 to 20:57:53 UTC, with plan and tool at `5e9cd65f1`, pushed before the folder was opened. Tool SHA-256
`b5c2d2add6dc8c7610de9dfb2f3a8e461f8b857f70a00370f2bceaa1db5e3d47`.

| TV | Hours with a frame, of the span | Answers | With code 3 | Bytes without a name | Highest reading 10 min / 1 h / 24 h | Alerts |
|---|---|---|---|---|---|---|
| Samsung (Tizen) | 284 of 412 | 220,841 | 3 | 2% | 1 / 1 / 1 | 0 |
| LG (webOS) | 308 of 428 | 593,265 | 153,858 | 1% | 1 / 1 / 2 | 0 |
| Vizio (SmartCast) | 197 of 250 | 251,756 | 5,167 | 1% | 2 / 2 / 3 | 0 |
| Roku | 195 of 251 | 58,023 | none | 4% | not judged | – |
| TCL (Roku OS) | 316 of 413 | 76,611 | none | 3% | not judged | – |
| Xumo | 145 of 166 | 92,413 | none | 1% | not judged | – |

**0 alerts in 32.9 device-days, upper end 0.091 (bar 0.14). Limits 20 / 20 / 26, highest reading 3.** The recount by the intel-data session gave the same
figures; the folder has been locked again since 21:02:39 UTC.

- **The pass hangs on one file.** Samsung counts because of only three answers with code 3 among 220,841, and §7 calls two such answers thin evidence. Without it 505 hours remain, 21.0 days, just
  under the 21.4 needed, and the result would be "not settled".

- **It covers** three TVs, one for each of three systems, that use plain DNS. Nothing is said about homes, or about finding an attack on a TV.
- **LG shows why different domains are counted,** not failed lookups: 153,858 failures, but at most two domains in a day.
- Three files hold no failed lookup at all. Whether these TVs never had one, or the files lost them, is not known. By the rule of §6 they do not count. With them, the days would be 60.2, also without
  an alert; that is not the result.

## 10. What follows for heqk

1. **Missing names (doc 123):** may include smart TVs, report only.
2. **New place (doc 122) and many places (doc 124):** leave TVs and streaming boxes out.
3. **Say when names are not visible.** Three of the five development TVs encrypt their lookups (port 853, §8). There every rule that needs names sees almost nothing. The device's page should say "names not visible for this device"
   and not suggest that all is well.
4. **A hijacked TV box is still not found by any of the three.** An idea for a next study: a TV mostly receives, while a relay also sends on much of what it receives. Not measured here; these files
   show normal TVs only, and the six are now read once for missing names and unread for anything else. It also needs a measurement of a real relay, and we have none.

*Commit ids in this text are those of the working branch. Main was rewritten on the same evening to remove a private address, so they are not found there; the order of the commits is in the
pull request.*
