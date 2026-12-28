<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 132: Shield against dnsXai, Pi-hole, AdGuard Home and blocky (2026-12-28)

- **Status:** measured on this Mac with Shield's own list reader and decision, compiled unchanged from `shield.rs` of main. Not measured on a device.
- **The operator's words:** "check legacy v1 for dnsXai we should have our shield improve not improve other adblockers", and "if you want to learn how adblocker, pi hole or any other works to improve shield then you can install learn and
  improve our detection pattern to beat them".
- **In short:** the engine is not the weak point. **A heqk device has no block list unless somebody makes and signs one**, and nothing on main made one. That is now built. Two faults in Shield's handling of disguised trackers are for HomePods.

## 1. What dnsXai had and Shield does not

ADR 0052 studied dnsXai and took over what was good. One thing was left behind: **dnsXai fetched public lists every day.** Shield reads a signed `BLOCK.TXT`; without one it "counts DNS queries but blocks nothing" (`make-cm5-heqk-disk.sh`), and ADR 0057
leaves the list to "an operator/list-build concern". dnsXai's classifier (start values, not learned) and its word rules stay out, for the reasons in ADR 0052.

## 2. Same list, same questions

AdGuard Home 1.0.3, blocky 0.39.0 and Pi-hole FTL 6.9.1 ran for some minutes, reachable from this Mac only, Pi-hole without any network. Behind them stood a DNS service of our own (`fake_upstream.py`), so no lookup left the machine. List: AdGuard's DNS
filter 1.0.91.59. Questions: the 16,885 different names in our public recordings (smart homes, smart TVs, an office).

| Filter | Names blocked | Against Shield |
|---|---|---|
| **Shield**, list from our builder | 3,769 | |
| Shield, list file as it is | 3,784 | 15 of them are exceptions AdGuard makes on purpose |
| Pi-hole, plain lines only | 3,784 | the same decision for every name as Shield without exceptions |
| AdGuard Home | 3,801 | 33 more, through patterns such as `collector-*.tvsquared.com`; Shield has 1 that AdGuard Home lets through |
| blocky, limit on unreadable lines switched off | 513 | reads the lines without subdomains |

- blocky with its standard setting gave up after a few unreadable lines and **blocked nothing**, with one line in its log. Shield counts such lines and goes on.
- Pi-hole's list was put into its database by our script, not by its own import; its import may treat exceptions differently.

**Tricky cases**

| Case | Shield (read in the code) | Pi-hole | AdGuard Home | blocky |
|---|---|---|---|---|
| Alias (CNAME) to a listed name, also over six steps | blocks | blocks | blocks | blocks |
| DNAME to a listed name | blocks, if the answer also carries the CNAME | blocks | blocks | **lets through** |
| **HTTPS record pointing to a listed name** | lets through | lets through | lets through | lets through |
| Public name with a home address in the answer | reports (rule 151) | lets through | lets through | lets through |
| Firefox's question whether it may switch to encrypted DNS | answers no | answers no | answers no | **lets through** |

These are their settings as installed, apart from the list, the "no such name" answer and the switched-off cache.

## 3. A second list helps more than any pattern

StevenBlack's list (MIT licence) is one of dnsXai's sources and Pi-hole's standard list. Blocked with AdGuard's list alone, and with both:

| Recording | Lookups | One list | Both |
|---|---|---|---|
| 27 smart-home devices | 1,223,040 | 62 | 8,942 |
| 5 smart TVs | 212,853 | 39,010 | 42,752 |
| Office | 686,950 | 254,742 | 308,284 |

- **More blocked is not better by itself.** Whether something breaks was not measured. Of the names Shield blocks with StevenBlack's list, only 1,929 of 3,950 stand in it; the rest are names below them, which Pi-hole, by its documentation, does not block with a
  list of this kind. Shield is stricter here than the list's makers meant.
- **Room:** Shield holds 262,144 names and drops the end of a longer list. Both lists together have 295,408 lines with names; after leaving out names covered by a listed parent, 251,167 remain. For malware and phishing lists there is then little room.

## 4. Built: `tools/shield-lists/build_list.py`

It makes `BLOCK.TXT` and `ALLOW.TXT` out of local files, by category. It downloads nothing and signs nothing. What it does because dnsXai or the others got it wrong:

- **An empty or halved source stops the build** and the old list stays (dnsXai overwrote a good list with an empty one).
- **Severe first.** Malware and phishing stand at the top, so a full table cuts adverts, never malware. The cut is reported.
- **Exceptions are kept.** AdGuard's list has about 200 that keep sites working, mostly in a form Shield skips (`@@||d^|`). They are translated. An exception for a name listed as malware or phishing is refused.
- Names that must stay reachable are left out and named; duplicates below a listed parent are left out.

`shield_check.py` compiles Shield's own reader and decision and asks it any name. With it: all 209,360 names of the built list are read, none skipped.

## 5. For Shield itself (HomePods; the operator decides)

1. **Disguised trackers are judged by the network's level, not the device's.** `reply_blocked` calls `decide` (lines 1589 and 1595), queries use `decide_for_dev`. So a device with Shield off or relaxed still loses names behind an alias; a strict device in a relaxed
   network does not get them blocked; the owner's permanent allow and block are not asked. Found by reading, not tested.
2. **During a pause, malware behind an alias passes.** `reply_blocked` returns at line 1568 for a paused client before anything is judged. ADR 0057 D4 says malware and phishing still block during a pause.
3. **HTTPS records** (type 65, and 64): their target could be checked like a CNAME. None of the other three does it, so Shield would be first. **No hurry:** of 1,096 real names, 217 have such a record and none points to a listed name.
4. **Patterns with `*`:** 409 lines in AdGuard's list, 33 of 3,801 names. Not worth kernel code now.

## 6. Open

- **Which lists.** StevenBlack, AdGuard's list of disguised trackers and Phishing.Database are under MIT; AdGuard's DNS filter, hagezi and oisd under GPL-3.0; abuse.ch restricts use. Whether heqk may ship a list, or each owner's device fetches it, is the operator's
  decision, after intel-data's look at the licences. **AdGuard's list was used here for measuring only.**
- **Who builds, signs and refreshes the list**, and how often.
- A malware and a phishing list were not tested.
- Whether blocking breaks sites: needs real browsing.

**Doc 131, now run and not only read:** Pi-hole's "no such name" carries no SOA record; AdGuard Home and blocky add one that names the asked name itself. The sign of doc 131 holds for all three.
