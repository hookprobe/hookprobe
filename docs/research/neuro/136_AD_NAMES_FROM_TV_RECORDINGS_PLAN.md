<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 136. Ad names from the five TV recordings: the plan, before any look

**Status:** plan, written 2026-12-29 before any name of the recordings is read for this purpose. No result is in this document. The reading starts only after the intel-data session has answered this plan, its register entry is on main, and the operator has confirmed the yes in this session.

**Why:** on TVs our list stops fewer lookups than AdGuard's (doc 132, section 9), and our own names from website visits add almost nothing there. A list for devices needs names found on devices.

**What may be used:** the five development tables of the TV recordings (two Sony, Hisense, TCL with Google TV, Fire TV), their looked-up names with times. Not used: the six sealed TV files, the UNSW names, the office names. No model is trained. Earlier reads of these five tables: docs 125, 126, 129, 130, 132, 133; totals only, no name of them was judged.

## 1. The rule that proposes a name

Fixed here, from the TV tables alone. The program loads our own free list (to leave out what it already covers) and nothing else: no list we may not ship, not as a filter, not as a mark, not in a column.

A full name is proposed when all hold:

1. **Two makers.** At least two TVs of different makers looked it up (Sony, Hisense, TCL, Amazon count as four makers; the two Sony sets as one). A name only one maker's TVs call may be that maker's own service and is left out in this round.
2. **Repeated.** On each of those TVs it was looked up in at least five different hours of the recording.
3. **Not already ours.** Our free list does not block it.
4. **Not a platform's own name.** It does not lie below a domain of a TV maker, an operating system or a store, or of a service people watch. That list of domains is written into the program before the first run, from general knowledge, and printed with the result; it holds for example the makers' own domains, Google's and Amazon's platform domains, Netflix, YouTube, Disney, Apple, Spotify, Roku, time servers and certificate checks.

The tables hold no sizes and no answer content, so none is used. Thresholds are not changed after the first run. If the rule proposes more than 150 names, the 150 with the most TVs, then the most hours, are taken and the cut is reported.

## 2. Evidence for each name

The rule only proposes. A name stays only with evidence of its own: **the operating company's own public description** (its website or its documentation for developers and advertisers) that says this domain or this product serves advertising, ad measurement or audience tracking. Recorded per name: the company, the address of the page, the day, one quotation of fewer than 15 words.

Not evidence: any block list, a page that quotes one, a forum, how the name looks. A name whose company cannot be found, or whose description names several purposes, stays out.

## 3. The blind judgement, from the start

Before the reader runs, one commit holds this plan, the rule's program, the reader's prompt and the input table (if the intel-data session agrees that the proposed names may stand in the tree; otherwise its sha256 only). The input table has, per proposed name: the name, on how many TVs and makers, in how many hours, and the company's description as found. It has no mark from any list.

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
