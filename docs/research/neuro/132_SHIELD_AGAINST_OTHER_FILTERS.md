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

**Only the parts with free terms** (intel-data read the terms of each part, see §6), cut out of the same file. Counted with FadeMind and Badd-Boyz in, which turned out not to be free (§7):

| Set | Names in Shield | Smart TVs | Office | Smart-home devices |
|---|---|---|---|---|
| 1. MIT and CC0: StevenBlack's own, FadeMind (add.*, UncheckyAds), Badd-Boyz, hostsVN, minecraft | 6,196 | 7.9% (10) | 1.5% (152) | 0.7% (3) |
| **2. Set 1 and those that ask for credit: adaway.org, tiuxo** | 11,300 | **14.5% (234)** | **35.2% (2,552)** | 0.7% (10) |
| 3. Set 2 and yoyo.org, licence not found | 13,105 | 14.6% (242) | 37.9% (3,164) | 0.7% (10) |
| 4. Set 2 and KADhosts, CC BY-SA | 33,049 | 14.5% (234) | 35.2% (2,560) | 0.7% (10) |
| AdGuard's list | 209,360 | 18.3% (173) | 37.1% (3,641) | 0.0% (6) |
| AdGuard's list and set 2 | 217,756 | 20.0% (291) | 42.4% (4,233) | 0.7% (11) |

Per cent of lookups blocked, in brackets different names (of 890, 15,873 and 223). **Corrected 2026-12-29:** for the TVs and the smart-home devices the unit here is a row of the saved tables, (minute, answer address, name), not a lookup; a name with several addresses counts several times. The office column is one line per question and is not affected (checked in the program, `filter_answers.py`, which keeps the lines marked as questions). See section 11. **Set 2 reaches most of what AdGuard's list does here, with a twentieth of the names**, and nearly all of it comes from adaway.org. Two limits: our recordings are from 2016 to 2026 and the office is from 2017, so they favour old, well-known advert names; and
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
  - **Free enough to ship:** AdGuard's list of disguised trackers (MIT; its names below other sites' own domains could not be tested here), and the free parts above: StevenBlack's own, hostsVN, minecraft; adaway.org and tiuxo with credit (adaway.org: the authors named in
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

## 7. The first two lists (2026-12-28)

The operator chose the free lists first, then asked for the lists Pi-hole and AdBlock use as well. Read from each program's own source: Pi-hole offers StevenBlack's unified list, AdGuard Home switches on the AdGuard DNS filter, uBlock Origin uses EasyList, EasyPrivacy, its own lists, an URLhaus list and Peter Lowe's list. Adblock Plus' source was not found in its old place; that it uses EasyList is general knowledge, not read here.

Two lists were built from files fetched that day. Neither is signed or on a device.

| Build | Names | Televisions | Office | Smart home | May it ship? |
|---|---|---|---|---|---|
| AdGuard DNS filter alone, for comparison | | 18.3% | 37.1% | 0.0% | GPL-3.0 |
| **Free, first build**, counted with FadeMind and Badd-Boyz in: AdAway, tiuxo, StevenBlack's own, hostsVN, AdGuard's original trackers and those two | 11,103 | 14.6% | 36.1% | 0.7% | no, see the correction below |
| **Full:** the free list, StevenBlack unified, EasyList, EasyPrivacy, AdGuard | 262,144 | 20.1% | 45.0% | 0.7% | no: non-commercial and GPL parts |

The shares are of lookups in the recordings of section 3. The full build fills Shield's table; 653 tracker names did not fit. Peter Lowe's list was not fetched.

**EasyList is easier than section 3 assumed for a GPL list:** its licence page offers GPL-3.0-or-later **or** CC BY-SA 3.0-or-later. Under the second the list file would carry the same licence and credit "The EasyList authors (https://easylist.to/)". Whether that suits the product is for the operator and a lawyer.

**Free does not mean fresh.** Between 2025-12 and 2026-12 AdAway gained no name, StevenBlack's own list 380 and EasyList's ad servers 39,516 that no older entry covered.

**A fault in the builder, repaired.** Lines such as `news.example##.banner` hide a box on a page. Shield's reader, and so the builder, took `##` for a comment and would have blocked the whole site. With EasyList that made 48.9% of television lookups look blocked instead of 20.1%. The builder now drops such lines, with ten self-test cases. Shield's own reader still takes them that way, so a raw EasyList file must never be given to it. The counts in sections 2 and 3 used no such list.

**On real websites.** `tools/shield-lists/gate.py` and `visit.mjs` open sites in Firefox through a local gate that refuses what a list blocks. The gate asked a public DNS service (`GATE_DNS=1.1.1.1`). 60 well-known sites, each visited twice without a list, with the free and with the full list; doubtful ones again three times. The browser clicks nothing and logs in nowhere.

| | No list | Free | Full |
|---|---|---|---|
| Pages that loaded with text, of 60, both rounds | 49, 45 | 46, 47 | 47, 47 |
| Names refused, both rounds | 0 | 437 | 548 |

- **One site broke: `www.ups.com`** stayed empty in 9 of 9 visits with a list. It needs `tags.tiqcdn.com`, which AdAway and StevenBlack's unified list, so Pi-hole's standard, block; AdGuard's does not. With that name allowed it loads, also in the runs of the table.
- **Otherwise only cookie questions went missing for good:** Netflix, Healthline, Duolingo, and OLX until `cdn.cookielaw.org` was allowed.
- 42 of the 60 kept at least 80% of their text with both lists. The rest change from visit to visit or turn the test browser away also without a list (Amazon, IMDb, Reuters, Stack Overflow, TripAdvisor, YouTube, Forbes). For those this test says nothing.
- Loading was not clearly faster: middle times of 11.0, 10.5 and 10.3 seconds with three browsers at once.

Two earlier rounds do not count: one ran on a filtered line, in the other the browsers stopped opening pages.

**Shield's own exceptions.** `tools/shield-lists/exceptions.txt` holds names a list must not block, each with the date and the test behind it. The first two are `tags.tiqcdn.com` and `cdn.cookielaw.org`. They cost 0.1 points of the office share (36.1% to 36.0%) and nothing elsewhere. This is where Shield can be better than a plain list: what broke once stays repaired. The lists in the table above were built before the exceptions; sums of the final builds: free `BLOCK.TXT` `46e47017aba9046271de1dfe61f2ba901b8c1f1b42dec72876b1ab7d0b52d9b8`, full `83daeb823ea26ac90b667cfd5bf0b5b36e1c007fff49411fb7fbdc442f89ccbd`.

**Correction, later the same day: FadeMind and Badd-Boyz are out.** GitHub and StevenBlack's records call both MIT. FadeMind's README marks `add.2o7Net`, `add.Dead`, `add.Risk` and `add.Spam` as mirrors of GPL-3.0-or-later lists (found here). Badd-Boyz' README allows copying "for non-commercial uses", against its own licence file (found by intel-data); it stays out until the maker answers. The other sources hold after a second reading by intel-data.

**The free list as it stands:** AdAway, tiuxo, StevenBlack's own, hostsVN and AdGuard's original trackers, 8,306 names, sha256 `9d7a78d578c48a1e9576957dab9a1fd9270e2508c32ff6b3c976721eaf055353`. It blocks **14.6% of television, 35.9% of office (2,600 different names) and 0.7% of smart-home lookups.** The office figure is one count agreed with intel-data beforehand; intel-data recounted all three with its own reader, equal. Afterwards the names of section 3 went through the list once more by mistake, only to compare two sums; no figure came of it. The site test ran with the older, larger list; the new one blocks nothing that one did not, and 95 instead of 96 of the 515 names the sites asked for.

**Since 2026-12-28 a sixth source:** ten tracker names of our own (doc 134, section 9), by the operator's decision. Eleven more followed the same day (doc 134, section 11). Twelve more after a third set of websites (doc 134, section 14): 33 in all. Then thirteen whole domains of companies that only measure or advertise (doc 134, sections 15 to 17). The thirteen were taken out again the same night, before reaching main: their choice rested on lists we may not ship (doc 134, section 18). The recipe is in `tools/shield-lists/README.md`.

**The credits travel inside the list.** `build_list.py build --credits FILE` writes the makers' credits and licence texts into `BLOCK.TXT` as comments, so they are signed with it and go wherever it goes. With them the same 8,306 names have sha256 `38561198ea004e594a291b95de42ec138c62b26765cbc74333a7991dcc6d6035`.

**Tried in a virtual machine (2026-12-28).** heqk booted in QEMU on the Mac with this list and the exceptions on its disk, signed with a throwaway key. A temporary test, not in the tree, put DNS questions from one client through Shield's own packet code, for A, AAAA and HTTPS:

| state | the 8,307 names of the bench list (with the made-up malware name) | 38 names from ordinary websites |
|---|---|---|
| on | 8,305 blocked, the 2 exceptions open | all open |
| paused | 8,306 open, the malware name blocked | all open |
| after the pause | 8,305 blocked, the 2 exceptions open | all open |
| profile off | 8,306 open, the malware name blocked | all open |
| on again | 8,305 blocked, the 2 exceptions open | all open |

A copy with one character changed after signing was refused; no name was loaded from it. Not covered: a real network with real answers, the pages of Mission Control, and aliases.

**The second bench list, and answers that lead over an alias (2026-12-28).** The bench list with the ten own names (8,317 names, sha256 `af9a655c089ed0414829b1937704350cd00600e0ce90416517fcc7bae1980397`) went through the same QEMU test, with the same result as the table above. Eight made-up answers were added, each put through Shield's reply check on main `66bcb010b`, before HomePods' alias fix:

| answer | on | paused | profile off | on again | wanted |
|---|---|---|---|---|---|
| address only | address | address | address | address | as it is |
| alias to a listed ad name, to a name below one, or over two aliases | refused | address | **refused** | refused | open when off |
| alias to the made-up malware name | refused | **address** | refused | refused | refused always |
| alias to a name on the allow list | address | address | address | address | as it is |
| allow-list name in front, alias to an ad name | address | address | address | address | as it is |
| allow-list name in front, alias to the malware name | **address** | **address** | **address** | **address** | refused always |

The three bold rows are the faults HomePods are repairing: a profile set to off does not open ad names behind an alias, a pause lets malware behind an alias through, and so does an allow-list name in front. A refused alias answer is a plain "no such name" without the Extended DNS Error 15, so `check_box.py` cannot tell it from a real one. The same eight answers are the test for the fix. `tools/shield-lists/alias_test.py` holds them for a real device: `serve` is a made-up upstream that knows only these names, `check ADDRESS on|paused|off` asks the device from a client and compares. Its self-test passes a model of the repaired device and fails a model of today's; it has not run against a device. With `--repair` it asks a ninth answer, for a device whose allow list holds the alias itself: that is how a wrong malware entry behind an alias is repaired, as HomePods asked.

**The list with all 21 own names in QEMU (2026-12-28, main `15fa7e367`).** A bench pair with the 21 names (8,328 names, sha256 `d020a69fbcf4961b324b4424d0d3535ef58278e243723e259e753cf9697da4fa`) and an allow list that also holds a made-up repair name: on 8,326 blocked and the two listed exceptions open, paused and off only the malware name blocked, back on as before, the 38 ordinary names open throughout. An alias to the repair name gets its address in every state; the other eight alias answers are as in the table above, the three faults included.

**After HomePods' fix, with all 33 own names (2026-12-28, main `2dd4c65e5`, which holds pull request 3182).** Bench pair with the 33 names (8,340 names, sha256 `2d4e4321a6e2bab07590f4e2eced5394ec635a71741f1bfa701aeba1dbe8654c`) and the same allow list: on 8,338 blocked and the two exceptions open, paused and off only the malware name blocked, back on as before, the 38 ordinary names open throughout. The nine alias answers, replayed inside the kernel in QEMU:

| answer | on | paused | profile off | on again |
|---|---|---|---|---|
| no alias; alias to a free name; allow-listed name with a free alias; alias to the repair name | address | address | address | address |
| alias to an ad name (direct, below a listed name, over two steps) | refused | address | address | refused |
| alias to the malware name | refused | refused | refused | refused |
| allow-listed name in front, alias to the malware name | refused | refused | refused | refused |

All three faults of the table before the fix are gone. This is the kernel's decision on made-up answers in QEMU; `alias_test.py` against a device has still not run.

**With the thirteen company domains (2026-12-28, main `3d9811ede`).** Bench list of 8,348 names, sha256 `78c87c0b3ad6ee452220a5309436527769cfd1c71af13ff1cc1b0a327fa3ac29`, same allow list. The listed names and six made-up names below the company domains (such as `made-up-7.edge.permutive.app`) are blocked when on, 8,352 of 8,354 with the two exceptions open; paused and off only the malware name; back on as before; the 38 ordinary names open throughout; the nine alias answers as in the table above. A first run was cut off by my own time limit on a busy machine after the paused state and is not counted; the second ran to the end.

**On the CM5 (HomePods, 2026-12-28, issue 1815, 21:39Z).** The line above that `alias_test.py` had not run against a device is out of date. HomePods signed and loaded the first bench pair (BLOCK `af9a655c…`, 8,317 names, with the first ten own names; ALLOW `2fc62cc5…`) on the CM5, on a bench image that holds the alias fix. A client on the device's Wi-Fi asked; the made-up upstream stood behind the device. `check_box.py`, `alias_test.py` (eight answers; A, AAAA and HTTPS) and eight cases of their own passed in all four states: on, paused, profile off, on again. The table is their second run; in the first the aliases were left out through two faults in the test setup, not in Shield. Not part of that window: the repair name, the 23 later names and the company domains (QEMU only so far), real advertising in a real browser. The device holds signed empty lists again, so it blocks nothing now.

**Ready for a bench box:** `tools/shield-lists/check_box.py ADDRESS on|paused|off` asks a device's DNS whether an ad name, an exception, an ordinary site and a made-up malware name get the answer its state promises. It tells Shield's own refusal (Extended DNS Error 15) from any other "no such name". It has not run against a device yet.

**Disclosure:** the shares were counted once before and once after the exceptions, on the names section 3 uses, the sealed office set among them. The second count was reported to intel-data only afterwards.

**Credits a shipped free list needs:** AdAway (Kicelo, Dominik Schuermann and contributors, CC BY 3.0), tiuxo (CC BY 4.0), each with its licence link and "changed: merged, shortened"; the MIT notices of StevenBlack, hostsVN and AdGuard's cname-trackers.

## 8. Our list against the standard lists of Pi-hole and AdGuard Home, on new websites (2026-12-28)

**Read with doc 134, section 18:** the 74.0% below includes thirteen company domains that were taken out of the list again. Without them our list stops 72.1% (1,375) on this set. After the blind judgement of doc 134, section 20, the list holds 25 own names and stops 71.2% (1,358): still more than the two standard lists.

Counted on the fourth set of doc 134 (section 16): 96 websites that had no part in building our list, 1,908 requests to names in the reference. The comparison was not planned before that visit; it is a count on a recording that was already there, read once.

| list, as its own product would apply it | names | requests to names in the reference that it stops |
|---|---|---|
| Shield with our list (free sources, 33 own names, 13 company domains) | 8,347 | **74.0%** (1,412) |
| StevenBlack's unified list, exact names only, as Pi-hole reads it | 86,052 | 65.2% (1,244) |
| AdGuard's DNS filter, AdGuard Home's standard list | 209,360 | 64.4% (1,229) |
| our free sources alone | 8,306 | 68.1% (1,299) |
| for comparison only: StevenBlack's list with Shield's matching of sub-names | 46,943 after folding | 77.6% (1,481) |

On these websites our list stops more than either standard list, with a tenth and a twenty-fifth of the names. Two reasons: Shield also blocks the names below a listed name, and our list was built from what news, shop and travel websites call.

**What this does not show**
- **The measure favours short lists that know the big names.** It counts requests in a browser on 96 well-known websites, most of them European and American news and shops. On the lookups of phones, TVs and office computers (section 3) AdGuard's list was far ahead in breadth, and nothing here changes that.
- **The reference is the three lists together**, cut at Shield's size limit. A name none of them has does not count for anybody; our list stops 71 requests outside it, AdGuard's none by construction.
- **Each list is missing something the other has.** AdGuard's list stops 374 requests that ours lets pass, ours 557 that AdGuard's lets pass. 766 of AdGuard's lines are patterns that Shield's builder cannot read; they are missing from its figure.
- **StevenBlack's list with Shield's matching would still be ahead of ours** (77.6%). It is not a choice for the product: it collects lists that may not all be used in one (section 2).
- **Harm was not compared.** Whether Pi-hole or AdGuard Home break fewer or more websites than our list was not measured.
- On the third set our list reaches 80.6%, Pi-hole's 71.6% and AdGuard's 63.7%, but that set helped to find our names and is not a fair figure for ours.

## 9. Our list on the lookups of devices (plan, 2026-12-28, before the run)

One count, agreed with intel-data: what share of the saved DNS lookups of the five smart TVs (the development tables of doc 125) and of the 27 smart-home devices (UNSW, the saved names of both halves) our list blocks, against AdGuard's. **Totals only: lookups, share blocked, number of different names blocked. No single name is looked at, no pass mark, one run.** Nothing is added to our list from what AdGuard's blocks.

- Our list: the free sources with the 25 own names, sha256 `1ca66bffaf7fdf68c0ee230e7e48bfd504bc6452b474b2b826420ab7a4afb02d`, allow list `2fc62cc521092cfeaf5ae90cee19e409efa47cfedbbc891fb4417de6362c8f42`.
- AdGuard's DNS filter 1.0.91.59 (source file sha256 `032ed6f36d6f0dad32bd1783ac7d2d4d8f057f5a3aadc58f0c6a9da609188cd0`), as our builder reads it: sha256 `7c6f615a3a57e79a50d567ca4404ac1121c3182c0f68b01d842da83cb1001ae0`, its exceptions `9a17645fdb4a4cf219472a3a3f292c5685f4312c9444c69704e61b1376f47bf4`. Its pattern lines are missing, as in section 3.
- The 32 tables together: sha256 `ab107dc6fed19dc0150b4e2f755aeed28ec1d1020532fd8343702819cfbc1d77`. The counting script, kept outside the tree: sha256 `52d6b0d096fce67b73e7db92b86b9bf102808171703f11856c078e15f78bf7a7`. Both lists are applied with Shield's matching; lookups are counted as the tables hold them, public names only, frames with a wrong clock left out.
- Earlier uses of these recordings: the TVs in docs 125, 126, 129, 130, 132 and 133; the UNSW names in docs 129, 130, 132 and 133. The office recording is closed and not part of this.

**Result (2026-12-28, one run, after the terms above were committed).**

| recording | rows (called lookups until 2026-12-29, section 11) | different names | our list blocks | AdGuard's blocks | both block |
|---|---|---|---|---|---|
| 5 smart TVs | 212,853 | 890 | 14.7% (31,233), 236 names | 18.3% (39,010), 173 names | 12.8% (27,296), 117 names |
| 27 smart-home devices | 1,223,038 | 222 | 0.73% (8,926), 10 names | 0.01% (62), 6 names | 46 lookups, 5 names |

- **On TVs AdGuard's list stays ahead** by 3.7 points of rows (3.1 points counted by name and minute, section 11), though ours blocks more different names. The figure for ours is the one of the free sources in section 3 (14.6%): **the 25 own names add almost nothing on devices:** on the TVs they stop 56 lookups of one name (0.03%), on the smart-home devices none. That figure is intel-data's, counted as a total in its recount; no name was printed. The names were found on websites in a browser, and televisions call other names.
- **On smart-home devices nearly nothing is blocked by either,** and ours is ahead only through one Amazon Echo's usage reports, which AdGuard's list has as a pattern our builder cannot read (section 3). Read as a tie.
- So the lead of section 8 holds for browsing and not for devices. A list for devices needs its own source of names, with its own evidence for each, and for the TV recordings the operator's yes to that use.
- The count of smart-home lookups is 2 lower than in section 3 (1,223,040, 223 names): this script leaves out names that are not public, section 3 did not. That is one name with 2 lookups; none was lost to a wrong clock (found by intel-data).
- **Recounted by intel-data** with its own reader and matching: every blocked figure equal. Its entry: `2abb5d214c2f98ac591290fe2217fffa6d9699f1`. Both recordings are closed for this question.

## 10. The list as it stands (2026-12-29)

**Recipe:** the five free sources and 25 own names (`own_names.txt`; doc 134, section 20). The thirteen company domains and eight single names tried on 2026-12-28 are out.

**In QEMU (main `6114b720b`, throwaway key).** A bench pair built from that recipe with a made-up malware name and a made-up repair name: BLOCK.TXT 8,332 names, sha256 `1eda568c1ee874275be0a4899f11ae027f9b764d1b7ebaa5982f2c0d0b8eb2cc`, the credits of the free sources inside the file; ALLOW.TXT `8ac4e86cdd969a01f820430eae67089e10d0bab06f8aa8f68707783a6063ce0f`. Loaded and signature accepted, no line skipped. On: 8,330 blocked, the two exceptions open. Paused and profile off: only the malware name. Back on: as before. The 38 ordinary names open throughout. All nine alias answers as wanted, the repair answer included.

**What has run where**

| list | QEMU | CM5 |
|---|---|---|
| free sources and the first ten own names | passed | passed (HomePods, 2026-12-28), aliases included |
| free sources and the 25 own names | passed | not yet; handed to HomePods as a bench pair |

Three of the first ten left the list after the blind judgement, so the list that ran on the CM5 is not the list as it stands.

**Before a list for a product is signed** (intel-data, 2026-12-29; its reading, not legal advice): the credits must be in the build that is signed, and main must hold the 25, which it does. Signing is the operator's decision. Still open from section 6: who renews the sources, and a lawyer's view of the licences.

**Correction of a wording used on 2026-12-28:** the thirteen company domains were never on main and never in a list for a product, but a list with them was built and ran in QEMU on the development machine; those files are deleted.

**Renewing, built 2026-12-29:** `tools/shield-lists/renew.py` fetches the five sources again and refuses a newly built list that looks wrong (emptied, flooded, blocking a name of `must_open.txt`, missing an own name or an exception); `must_open.txt` holds 60 names people need, chosen by own judgement. Tried once on the sources of 2026-12-29: one source had changed since the day before (three more names), the check passed; given StevenBlack's unified list in place of ours, it failed as it should. That trial built no list for a device. It answers how a renewal is done, not who does it: that stays open with the operator.

## 11. Correction: rows were called lookups (2026-12-29)

Found by the intel-data session while reading the plan of doc 136; its own recount in section 9 had used the same rows. In the saved tables of the TVs and the smart-home devices one row is (minute, answer address, name). A name answered with eight addresses in one minute is eight rows. Sections 3 and 9 called rows "lookups".

Counted by name and minute, by the intel-data session, totals only, no name printed (its entry `076deb39363b0af1828f266577138d526e22b795`; one more total on both recordings, disclosed as its look, not mine):

| recording | rows | by name and minute | our list, rows | our list, name and minute | AdGuard's, rows | AdGuard's, name and minute |
|---|---|---|---|---|---|---|
| 5 smart TVs | 212,853 | 47,289 | 14.67% | 14.98% | 18.33% | 18.04% |
| 27 smart-home devices | 1,223,040 | 414,299 | 0.73% | 1.97% | 0.01% | 0.01% |

What changes: the gap on TVs is 3.1 points, not 3.7; on smart-home devices ours stops 1.97%, not 0.73%. What stays: the order on both, the counts of different names, and the reading that the 25 own names add almost nothing on devices. The other rows of the table in section 3 were not recounted and stay in rows. The office figures are per question and stand. I did not recount; these are the intel-data session's figures.
