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

StevenBlack's list is one of dnsXai's sources and Pi-hole's standard list. It collects other lists, and not all of them may be used in a product (below). Blocked with AdGuard's list alone, and with both:

| Recording | Lookups | One list | Both |
|---|---|---|---|
| 27 smart-home devices | 1,223,040 | 62 | 8,942 |
| 5 smart TVs | 212,853 | 39,010 | 42,752 |
| Office | 686,950 | 254,742 | 308,284 |

- **More blocked is not better by itself.** Whether something breaks was not measured. Of the names Shield blocks with StevenBlack's list, only 1,929 of 3,950 stand in it; the rest are names below them, which Pi-hole, by its documentation, does not block with a
  list of this kind. Shield is stricter here than the list's makers meant.
- **Room:** Shield holds 262,144 names and drops the end of a longer list. Both lists together have 295,408 lines with names; after leaving out names covered by a listed parent, 251,167 remain. For malware and phishing lists there is then little room.

**Only the parts with free terms** (intel-data read the terms of each part, see §6), cut out of the same file:

| Set | Names in Shield | Smart TVs | Office | Smart-home devices |
|---|---|---|---|---|
| 1. MIT and CC0: StevenBlack's own, FadeMind (add.*, UncheckyAds), Badd-Boyz, hostsVN, minecraft | 6,196 | 7.9% (10) | 1.5% (152) | 0.7% (3) |
| **2. Set 1 and those that ask for credit: adaway.org, tiuxo** | 11,300 | **14.5% (234)** | **35.2% (2,552)** | 0.7% (10) |
| 3. Set 2 and yoyo.org, licence not found | 13,105 | 14.6% (242) | 37.9% (3,164) | 0.7% (10) |
| 4. Set 2 and KADhosts, CC BY-SA | 33,049 | 14.5% (234) | 35.2% (2,560) | 0.7% (10) |
| AdGuard's list | 209,360 | 18.3% (173) | 37.1% (3,641) | 0.0% (6) |
| AdGuard's list and set 2 | 217,756 | 20.0% (291) | 42.4% (4,233) | 0.7% (11) |

Per cent of lookups blocked, in brackets different names (of 890, 15,873 and 223). **Set 2 reaches most of what AdGuard's list does here, with a twentieth of the names**, and nearly all of it comes from adaway.org. Two limits: our recordings are from 2016 to 2026 and the office is from 2017, so they favour old, well-known advert names; and
the parts are what is left after StevenBlack's merge removes duplicates, so a name can be counted under another
part, and the makers' own files can block more or less than these cuts. FadeMind's lists are archived and get no updates.

- **By breadth the free set is weaker than by lookups.** Different registered domains it blocks: office 694 against 1,155 with AdGuard's list, about 60%; TVs 72 against 82. It knows the big names, and misses many small ones.
- **yoyo.org is worth a question to its maker:** 612 more office names. **KADhosts is not worth its licence trouble here:** 8 more names for 21,749 more entries. 

Of the 8,926 smart-home lookups, 8,792 are one Amazon Echo sending usage data to `device-metrics-us.amazon.com`, which AdGuard's list has only as a pattern Shield cannot read.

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

- **Which lists.** intel-data read the terms on 2026-12-28. This is what the texts say, not legal advice.
  - **Free enough to ship:** AdGuard's list of disguised trackers (MIT; its names below other sites' own domains could not be tested here), and the free parts above: StevenBlack's own, FadeMind, hostsVN, Badd-Boyz, minecraft; adaway.org and tiuxo with credit (adaway.org: the authors named in
    its header, the licence's link, and a note that the file was changed).
    CERT Polska's phishing list allows any use; whether it may be passed on needs a question to them.
  - **StevenBlack's file as a whole: no.** 18,286 of its 86,048 lines are for non-commercial use only, 46,221 more are under CC BY-SA. An earlier version of this text called it MIT; that covers the project, not the lines.
  - **AdGuard's DNS filter and hagezi (GPL-3.0):** may be shipped under conditions. The builder makes one file, so the whole file would be under the GPL and not under our licence. Needs a lawyer. AdGuard's list was used here for measuring only.
  - **Malware:** no clean list among these. URLhaus and ThreatFox need a contract for commercial use; Phishing.Database cannot rule out terms of others.
  - Letting each device fetch the lists is no way around this: several makers ask products not to, and it shows the owner's address to the list's host.
- **Who builds, signs and refreshes the list**, and how often.
- A malware and a phishing list were not tested.
- Whether blocking breaks sites: needs real browsing.

**Doc 131, now run and not only read:** Pi-hole's "no such name" carries no SOA record; AdGuard Home and blocky add one that names the asked name itself. The sign of doc 131 holds for all three.
