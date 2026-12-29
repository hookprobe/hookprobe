<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 136. Ad names from the five TV recordings: the plan, before any look

**Status: run on 2026-12-29, no name to propose (section 9).** Plan, written 2026-12-29 before any name of the recordings is read for this purpose; amended the same day after the intel-data session's answer (section 7), still before any look. No result is in this document. The reading starts only after the intel-data session has answered this plan, its register entry is on main, and the operator has confirmed the yes in this session.

**Why:** on TVs our list stops fewer lookups than AdGuard's (doc 132, section 9), and our own names from website visits add almost nothing there. A list for devices needs names found on devices.

**What may be used:** the five development tables of the TV recordings (two Sony, Hisense, TCL with Google TV, Fire TV), their looked-up names with times. Not used: the six sealed TV files, the UNSW names, the office names. No model is trained. Earlier reads of these five tables: docs 125, 126, 129, 130, 132, 133; totals only, no name of them was judged.

## 1. The rule that proposes a name

Fixed here, from the TV tables alone. The program loads our own free list (to leave out what it already covers) and nothing else: no list we may not ship, not as a filter, not as a mark, not in a column.

A full name is proposed when all hold:

1. **Two makers.** At least two TVs of different makers looked it up (Sony, Hisense, TCL, Amazon count as four makers; the two Sony sets as one). A name only one maker's TVs call may be that maker's own service and is left out in this round.
2. **Repeated.** On each of those TVs it was looked up in at least five different hours of the recording. A row of the tables is (minute, answer address, name), not a lookup: hours are counted from the minutes, and a name with several addresses in one minute counts once.
3. **Not already ours.** Our free list does not block it.
4. **Not a platform's own name.** It does not lie below a registered domain of the list in section 8, which is fixed here, before the first run, from general knowledge.

The tables also hold the answer address of each row and the bytes sent per address and minute. Neither is used: the rule reads names, minutes and which TV. Thresholds are not changed after the first run. If the rule proposes more than 150 names, the 150 with the most TVs, then the most hours, are taken and the cut is reported.

## 2. Evidence for each name

The rule only proposes. A name stays only with evidence of its own: **the operating company's own public description** (its website or its documentation for developers and advertisers) that says this domain or this product serves advertising, ad measurement or audience tracking. Recorded per name: the company, the address of the page, the day, one quotation of fewer than 15 words.

Not evidence: any block list, a page that quotes one, a forum, how the name looks. A name whose company cannot be found, or whose description names several purposes, stays out.

## 3. The blind judgement, from the start

Before the reader runs, one commit holds this plan, the rule's program, the reader's prompt and the input table (if the intel-data session agrees that the proposed names may stand in the tree; otherwise its sha256 only). The input table has, per proposed name: the name, on how many TVs and makers, in how many hours, whether it was seen on both systems (Google TV and Fire TV) or on Google TV only, and the company's description as found. It has no mark from any list.

A fresh reader with no tools answers for every proposal: yes (serves only advertising or tracking, and nothing a viewer needs can depend on it), no, or cannot tell. Only yes stays. The reader's answers are committed unchanged. Proposals for which no evidence was found go to the reader too, marked "no description found", and stay out whatever the answer; they are counted.

## 4. What could break

There is no TV to test on. So a name is left out, before the reader, when its company's description or its place in the name tree connects it with any of: the home screen or programme guide, software or app updates, sign-in or accounts, payment, the clock, the app store, voice control, content delivery, content protection and licences, connection checks, consent dialogs. A name that serves adverts and programme content from the same name is left out.

Beside every name that is proposed to the operator stands: **not tested on a TV.**

## 5. What will be reported

- How many names the rule proposed, how many had evidence, how many the reader answered yes, and the list of the yes names with their evidence.
- The share of the five tables' lookups the yes names stop, only with the words "on the data that found them". It is not a result.
- A comparison with AdGuard's list only after the names are fixed, as totals.
- If fewer than five names stay: that is the result, and no proposal is made.

Whether any name enters `own_names.txt` is the operator's decision after the judgement.

## 6. The held-out test: not now

The six sealed TV files could measure once what share of lookups the names stop. That needs its own plan with the marks fixed before the opening, the intel-data session's answer and the operator's own yes. They stay closed here.

## 7. Changes after the intel-data session's answer (2026-12-29, before any look)

The plan is accepted by the intel-data session with these changes; its entries are `d9a49489c` (the permission) and `076deb393` (a correction).

- **The names may stand in the tree.** The recordings are published under CC BY 4.0 and come from laboratory TVs without residents; the authors are credited beside the table. Before the commit every proposed name is looked at for a label that could identify one TV; such a name is left out and counted.
- **Two makers stays.** Sony, Hisense and TCL all run Google TV, and the Sony and Hisense tables are small because those sets encrypt most lookups. So most proposals will come from the Fire TV with the TCL: few are expected. Per name it is written whether it was seen on both systems or on Google TV only, and the reader sees it.
- **Rows are not lookups** (rule 2, corrected above). Any share is counted by name and minute.
- **Limits, stated before the look:** only answered lookups are in the tables. Advertising names with a label that changes per TV are missed, because the rule matches full names.

## 8. The platform list (fixed before the first run)

A name at or below one of these registered domains is never proposed.

- **TV makers:** sony.com, sony.net, sony.co.jp, sonyentertainmentnetwork.com, playstation.com, playstation.net, hisense.com, hismarttv.com, vidaa.com, vidaahub.com, tcl.com, tclclouds.com, tcljd.com
- **Google as a platform:** google.com, googleapis.com, gstatic.com, googleusercontent.com, googlevideo.com, ggpht.com, gvt1.com, gvt2.com, gvt3.com, android.com, youtube.com, ytimg.com, youtube-nocookie.com, withgoogle.com, pki.goog, goog
- **Amazon as a platform:** amazon.com and its country domains, amazonaws.com, amazonvideo.com, primevideo.com, pv-cdn.net, aiv-cdn.net, aiv-delivery.net, media-amazon.com, ssl-images-amazon.com, a2z.com, amazon.dev, cloudfront.net, amazontrust.com, amazonalexa.com
- **Services people watch or listen to:** netflix.com, nflxvideo.net, nflximg.net, nflxext.com, nflxso.net, disneyplus.com, disney-plus.net, bamgrid.com, dssott.com, hulu.com, apple.com, mzstatic.com, spotify.com, scdn.co, roku.com, max.com, hbo.com, twitch.tv, ttvnw.net, plex.tv, tubi.tv, tubitv.com, tubi.io, pluto.tv
- **Delivery, time and certificates:** akamai.net, akamaihd.net, akamaized.net, akamaiedge.net, edgekey.net, edgesuite.net, fastly.net, cloudflare.com, cloudflare.net, ntp.org, digicert.com, letsencrypt.org, lencr.org, sectigo.com, globalsign.com, usertrust.com

**Google's and Amazon's own advertising, decided now:** their advertising runs partly under separate registered domains (for example doubleclick.net, googlesyndication.com, googleadservices.com, amazon-adsystem.com). Those are not on this list and pass through the rule like any other name. Advertising or measurement names that lie below a platform domain of this list (a name below google.com or amazon.com, say) are left out in this round, whatever they look like: the same domains carry the home screen, sign-in and updates, and there is no TV to test on. That choice costs names and is reported as a count.

The list is not changed after the first run. A domain that should have been on it and was not is dealt with in section 4, name by name, and reported.

## 9. Result (2026-12-29): the rule proposes five names, none can stay

One run, after the intel-data session's entry was on main (`b0d8d4c11`) and the operator had confirmed in this session. Program `tools/shield-lists/tv_names.py`, sha256 `25f938c903ca97bb5c21228b562fba5dd4045ef2b36bb084689f3e00fd63216f`, committed before the run (`a075bc58f`, `01f15d92d` on the earlier branch); our list `1ca66bff…`; the five tables' sums begin a5030fc5 (Fire TV), b343569e (Hisense), bc37a5ad and 8cf21a7e (Sony), 158be497 (TCL). Recordings: the "Watching the Watchers" smart TV set, CC BY 4.0, credit to its authors.

| | names |
|---|---|
| different public names in the five tables (47,289 name-minutes) | 890 |
| looked up by one maker's TVs only | 621 |
| two makers, but not in five hours on each | 171 |
| below a platform domain of section 8 | 56 |
| already blocked by our list | 35 |
| on the builder's never-block list (connection checks and the like; both also lie below platform domains) | 2 |
| **proposed by the rule** | **5** |

The five, all seen on both systems (the Fire TV and the TCL), none with a label of a single TV:

| name | company, by its own words | decision |
|---|---|---|
| `sessions.bugsnag.com` | Bugsnag (SmartBear). Its site, read 2026-12-29 at `www.bugsnag.com`: "Monitor crashes, track performance bottlenecks, and trace requests across your entire stack". Nothing about advertising or audiences. | out: no evidence of advertising or tracking of audiences (section 2) |
| `nflx-android-tv.prod.partner.netflix.net` | Netflix | out: a watched service (section 4). `netflix.net` was missing from the platform list |
| `preapp.prod.partner.netflix.net` | Netflix | out: the same |
| `ark.tubi.video` | Tubi | out: a watched service. `tubi.video` was missing from the platform list |
| `license.adrise.tv` | adRise, the company behind Tubi | out: the name says licence, so content protection (section 4) |

**So no name is proposed, and nothing changes in `own_names.txt`.** By section 5 fewer than five names is the result. No reader ran: no proposal could have stayed whatever the answer, so a blind judgement had nothing to decide. That is a step of the plan left out, and it is named here as one. The 400 name-minutes of the five (0.85% of 47,289, on the data that found them) are not a figure for anything.

**What the run shows about the method, not about TVs:**

- The two-maker rule had almost nothing to work on. Three of the five TVs encrypt most lookups, so "two makers" meant the Fire TV with the TCL, and what those two share is mostly the same apps (Netflix, Tubi), not the same advertisers.
- 621 of 890 names were seen with one maker only. Advertising that a TV's own maker or system runs lives there and below the platform domains (56), which this round left out on purpose because nothing could be tested on a TV.
- The platform list missed two domains of services it already named. Both were caught by section 4, as the plan foresaw.

**What is spent:** the five tables for this rule. Loosening it now (one maker, fewer hours) on the same tables would be choosing the rule after seeing what it returned; I saw the counts above and the five names, no other name. A second attempt would need a new plan, the intel-data session's answer, and a way to test on a TV, which is the real limit: a name that only one maker's TVs call cannot be told from that maker's own service without one.

**Recounted by the intel-data session** with its own program written from the plan's text: the same five names and the same counts (its entry `847753da44adc46f9e444eb9294864c0bbff2a5b`). It accepted leaving the reader out. The program's line for the two names was renamed afterwards; the run itself is unchanged.
