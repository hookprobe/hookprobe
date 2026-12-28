<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 134. An ad and tracker list from our own visits

**Status: NOT SETTLED by its own plan (2026-12-28): too few names. The test half was not opened. No list is proposed; section 6 says why the rule must not block by itself.**

## 1. The question

Shield's free list comes from five makers. A model that guesses from the letters of a name failed (doc 133). Behaviour may tell more than letters: a tracker is called from many unrelated websites, and it follows the visitor or only collects. Can a browser visit find such names well enough for a list that is ours, with no other maker's licence?

A list built this way would be made on a computer of ours and signed. The device itself would not learn anything.

## 2. The visits

298 well-known websites, chosen by hand, none of the 60 of doc 132. The sum of each name decides its half: **setting** 149, **test** 149. Each front page is opened once in a headless Firefox with a new profile, tracking protection off, names looked up at a public DNS service. The browser clicks nothing, accepts no cookie question and logs in nowhere. Kept for each request: the site, the name called, the kind, the size, and sums of long cookie values, never the values.

Seven neutral pages (example.com, mozilla.org, python.org twice, w3.org, rust-lang.org, debian.org) were opened first to try the tool. That showed that the browser gives 0 for unknown sizes; it was fixed before any website of the two halves was opened.

## 3. The rule

An outside name is proposed when all three hold:

1. at least K unrelated websites call it;
2. the same cookie value went to it from two unrelated websites, or at least half of its answers are empty or a picture of 100 bytes or less;
3. it never brought a font, a style sheet, video, sound or a picture above 5,000 bytes.

K is 2, 3, 4 or 5: the lowest one with which at least 95% of the proposed names of the setting half stand in the reference. If none reaches 95%, the answer is FAIL and the test half stays unopened.

The reference is the full list of doc 132 (EasyList, EasyPrivacy, AdGuard and others together). It is used for measuring only and never enters the own list.

## 4. The pass marks, on the test half, read once

| | mark |
|---|---|
| P1 enough to judge | the setting half gives at least 30 names |
| P2 right | the same rule and K on the test half: at least 90% of the proposed names stand in the reference |
| P3 useful | of the test half's requests to names in the reference, free and own list together stop at least 5 points more than the free list alone |
| P4 harmless | the test half opened with and without the free and own list: no website that opens twice without it fails twice with it |

All four: PASS, and the names go to the operator as a proposal. Otherwise FAIL. P1 missed: not settled. Names outside the reference are looked at by hand and counted in the result, whatever they are.

## 5. What this cannot show

Many websites in Europe load trackers only after the visitor agrees. The browser never agrees, so it sees fewer trackers than people do. Sign-in, payment and video are not tried. Scripts that both track and serve the page are not found by rule 2 unless their cookie follows the visitor. The reference is itself made by people and is not the truth.

## 6. Result (2026-12-28)

All 149 websites of the setting half were visited, 25 of them still loading after 15 seconds; 143 called names outside their own. 889 outside names, 9,007 requests, 2,488 of them to names in the reference.

| K | names proposed | in the reference | new to the free list | the free list stops | free and own stop |
|---|---|---|---|---|---|
| 2 | 46 | 39 (84.8%) | 18 | 68.4% | 77.6% |
| 3 | 25 | 23 (92.0%) | 7 | 68.4% | 70.5% |
| **4** | **20** | **19 (95.0%)** | 5 | 68.4% | 70.3% |
| 5 | 14 | 13 (92.9%) | 3 | 68.4% | 69.7% |

K = 4 is the lowest that reaches 95%. It gives 20 names, and mark P1 asks for 30: **not settled**. The test half stays unopened. Even if it had been enough, the gain on the setting half is 1.9 points where P3 asks for 5.

**Why the rule must not block by itself.** The names outside the reference were looked at by hand. With K = 4 the only one is `www.google.ro`: websites fetch a tiny counting picture from it, and it is also the search page people in Romania open. With K = 2 there are seven; among them is `www.recaptcha.net`, the "I am not a robot" check many sign-in pages need. Both behave like trackers when a website calls them, and blocking either would break something people use. A block by name cannot tell the two uses apart, and a DNS filter has nothing but the name.

**What is worth keeping.** With K = 2 the rule found, without anyone's list, 18 names the free list lacks and that would lift what is stopped by 9.2 points on these websites. As a finder of candidates that a person then checks it is useful; as a judge it is not. Of the names the reference has and neither of ours, 135 of 180 were called by one website only, so more websites, not a finer rule, would find more.

Sum of the visit: `1bcb19f85cff571470bf9dec86a633d001702b471ca2724eecbd51f201fa69dd`.

## 7. Sums before the first visit

```
df0deb2b582b7a0c0c0f26b0abedd6ae3384ff2daf532b07f4bd11c170af9c1e  sites.txt
6889d2ec5ea8d76fb7e8291d38bd20536117e264e404dce9c634f8297f294c5a  a.txt
8850151ba64bc75ae3a58b8dd4331a57d59e570e14f3bb89df5e40c6d21d6b24  b.txt
83daeb823ea26ac90b667cfd5bf0b5b36e1c007fff49411fb7fbdc442f89ccbd  full2.txt
38561198ea004e594a291b95de42ec138c62b26765cbc74333a7991dcc6d6035  free5.txt
9ec9353076d7fcf4524bb9c5a6852f01772bc427203f5973873b9d3595e4b14c  follow.mjs
3f5304a825edfe3ac7b27356cd6e662573ae55f2b46ec42026d969da7afa5e9f  own_list.py
```

## 8. Change before the second visit of the setting half (2026-12-28)

The first visit of the setting half was cut short: the browser stopped answering after about 25 websites, and requests of only 19 of the 149 were kept. The rule was run on them once; with K = 2 it gave 5 names, 4 of them in the reference. These figures decide nothing and are not used. The tool now starts the browser anew every 15 websites with the same profile, tries a missed website once more, and says how many opened. Cookies that end with the browser are lost at each start, so following across websites is seen less often. The rule, the marks and the halves are unchanged; no website of the test half was opened. A half counts only when at least 120 of its 149 websites opened, slow ones included.

New sum of `follow.mjs`: `07a7fedae3ecca2e100c533538f046fa3803f5599a17698adb12bca95538b964`.

After the visit that counted, both visit tools got a guard found missing in review: they refuse a profile folder that holds files they did not make. What they record is unchanged. Sum of `follow.mjs` since then: `533f2b1a56e59c96fd4c47b76db9718b834bd299b96d894e261a9513f742ac5d`.

## 9. The 18 candidates, judged one by one (2026-12-28)

With K = 2 the rule proposed 18 names the free list lacks. Each was judged by what it was seen to do in the visit, by who runs it, and by whether people need it. The rule for taking one: it serves the page nothing, nobody opens it as a website, and websites still open without it.

**Ten taken**, in `tools/shield-lists/own_names.txt` with the reason beside each: Piano's audience collector, two Marfeel statistics names, the collecting address of Google Analytics, a reading-time beacon of Axel Springer, Valnet's advertising telemetry, InMobi's visit counter, DoubleVerify's advertising measurement, a visitor tracker on two Romanian news websites, and the advertising auction of Wirtualna Polska. Eight stand in the reference. Two do not: the Romanian tracker and the Polish auction, which the large lists have missed.

**Eight left out:**

| name | why it stays open |
|---|---|
| `www.google.ro` | the search page people open |
| `www.recaptcha.net` | the "I am not a robot" check of sign-in pages |
| `analytics.google.com` | the website where owners read their statistics |
| `jnn-pa.googleapis.com` | part of the YouTube player; users report long videos stopping without it |
| `publisher-assets.spot.im`, `realtime.openweb.com` | the readers' comments under articles |
| `csp-reporting.cloudflare.com` | security reports for the website's owner, not about the visitor |
| a service name of Future plc | what it does could not be found out |

**Do websites still open?** The 29 websites of the setting half that call one of the ten were opened twice with the free list and twice with the free list and the ten, the mark written down first: harmed is a website with at least 200 letters in both visits without the ten and less than half of that in both with them. None was harmed; 21 showed the same amount of text both ways. Eight could not be judged because a visit without the ten already came back empty, three of them in all four visits. Three of the ten never fired in these visits, because the free list already stops the script that would call them.

**In heqk.** The free list with the ten (8,316 names, and the made-up malware name for the test) was signed with a throwaway key and loaded by heqk in QEMU, as in doc 132 section 7: on 8,315 blocked and the 2 exceptions open, paused and off only the malware name blocked, back on as before, the 38 ordinary names open throughout.

**What it brings.** On the websites that found them, the share of requests to known ad and tracker names that is stopped rises from 68.4% to 70.7%. That figure is flattering, since the same visits chose the names; the test half is still unopened and could measure it honestly. The gain is small. The worth of the method is the two names no large list has, both from our own region.

**Decided by the operator (2026-12-28): the ten go into the list for devices.** `own_names.txt` is the sixth source of the free list (`tools/shield-lists/README.md`). Built with our own credit line: 8,316 names, sha256 `3d8c343aa352a3f371164651653a76eab8244cb21a6e6ccd5adc61ec58f6c161`; Shield's own reader takes every line and decides the ten as blocked trackers, `www.google.ro` and `www.recaptcha.net` as allowed. The shares of doc 132 on television, office and smart-home lookups were not counted again. The CM5 test uses a bench list with the ten (doc 132, section 7: sha256 `af9a655c…`), changed on the operator's word before the test began.

## 10. The unopened half, for a new question (plan, 2026-12-28, before any visit)

The test half was kept closed because the rule of section 3 did not reach its first mark. That question stays not settled. The half is now opened once for another one: **what do the ten names of section 9 bring on websites that had no part in finding them?**

One visit of the 149 websites with `follow.mjs`, no list in the way. It counts when at least 120 open. Read from it, in this order:

1. **The gain.** Of the requests to names in the reference: the share the free list stops, and the share the free list and the ten stop. No mark is set; the figure is reported as it comes. On the finding half it was 68.4% and 70.7%, so less than 2.3 points is expected here.
2. **How many of the ten appear at all**, and on how many websites.
3. **Only then, new candidates.** The rule with K = 2 runs over both halves together. Names it proposes that neither the free list nor the ten hold are judged one by one as in section 9. They are candidates for the operator, with no measured gain: after this visit there is no unseen half left to measure them on.

Nothing here can bring a name into a device's list by itself.

Sums before the visit:

```
8850151ba64bc75ae3a58b8dd4331a57d59e570e14f3bb89df5e40c6d21d6b24  own/b.txt
533f2b1a56e59c96fd4c47b76db9718b834bd299b96d894e261a9513f742ac5d  follow.mjs
3f5304a825edfe3ac7b27356cd6e662573ae55f2b46ec42026d969da7afa5e9f  own_list.py
6bed5077e8f4ca06f79d19801276649bd9f1ae455499ed519f460d98f71cf860  own_names.txt
38561198ea004e594a291b95de42ec138c62b26765cbc74333a7991dcc6d6035  free5.txt
83daeb823ea26ac90b667cfd5bf0b5b36e1c007fff49411fb7fbdc442f89ccbd  full2.txt
```

## 11. The unopened half: result (2026-12-28)

All 149 websites were visited, 24 of them still loading after 15 seconds; 144 called names outside their own: 878 outside names, 8,633 requests, 2,142 of them to names in the reference. Sum of the visit: `83faa2d13f1b37269b8e1fdd3e9c4f62c6783a646597884b606af9581ee6bf15`.

**1. The gain.** The free list stops 72.7% of the requests to names in the reference (1,557), the free list with the ten 75.4% (1,614): **2.7 points more**, on websites that had no part in finding the names. That is a little more than on the finding half (2.3), not less as expected.

**2. Five of the ten appear**, on 33 of the 144 websites: the collecting address of Google Analytics and Piano's collector on 11 each, DoubleVerify on 8, Marfeel on 6, InMobi's visit counter on 3. The other five, among them the two regional names, were not called here.

**3. New candidates.** Over both halves the rule with K = 2 proposes 85 names. 24 of them are in neither the free list nor the ten nor the eight already left out. Judged one by one:

- **Eleven look safe to block:** Microsoft's advertising beacon (`bat.bing.net`) and its session recorder's collector (`s.clarity.ms`), the two Mediavine advertising names, Assertive Yield's advertising statistics (`event.ay.delivery`), FreeWheel's pixel (`p2.fwpixel.com`), GfK's audience measurement (`es1-s2s.sensic.net`), the collectors of Schibsted and DPG Media, Viafoura's beacon, and Usercentrics' counting pixel. All eleven also stand in the reference; they were judged by what they did and who runs them.
- **Thirteen stay open:** `www.facebook.com`; payment and subscription names (`r.stripe.com`, a Chargebee name); comments and forums (`engage.vanilla.tools`); content that pages show (a stories service, a radio service, a video marketplace); the name that stores the answer to the cookie question (`consent-api.service.consent.usercentrics.eu`); `contributor.google.com`; and four whose purpose could not be found out, three of them in the reference.

**Do websites still open with the eleven?** The 26 websites that call one of them, twice with the free list and the ten and twice with the eleven added, the same mark as in section 9, written down first: none harmed. Five could not be judged because a visit without the eleven came back empty.

**Where this stands.** The eleven have no measured gain: no unseen half is left, and a fair figure needs new websites.

**Decided by the operator (2026-12-28): the eleven go into the list as well.** `own_names.txt` now holds 21 names. The free list built with them: 8,327 names, sha256 `804cf988e2239bd883db8ccbdcb8d9dd33c2761fed9e67764ce7667385682f76`. Shield's own reader takes every line, decides the eleven as blocked trackers and leaves the names beside them open (`clarity.ms`, `mediavine.com`, `usercentrics.eu` and the name that stores the cookie answer, `www.bing.com`, `www.facebook.com`, `r.stripe.com`). This build has not run in QEMU or on a device; the CM5 test keeps its list with the ten.

Order of the work: the plan of section 10 was committed as `38a93856c` at 18:25 on 2026-12-28, before the visit; the result as `c6fb54cd8`. Both were moved onto a newer main afterwards, the text unchanged.

## 12. A third set of websites, for the eleven (plan, 2026-12-28, before any visit)

The eleven names of section 11 joined the list without a measured gain, because every website visited so far had helped to find them. A fair figure needs websites that had no part in it.

**The set.** 150 well-known websites chosen by hand before any of them was opened, none of the 298 of this document or the 60 of doc 132. From a longer hand-written list the 150 with the lowest sum of their name were taken, so the choice among them was not mine.

**One visit** with `follow.mjs`, no list in the way. It counts when at least 120 websites open. Read from it, in this order, with no mark set:

1. Of the requests to names in the reference, the share stopped by the free list, by the free list and the ten, and by the free list and all 21. The first two figures were 72.7% and 75.4% on the second half; the eleven are expected to add less than the ten did, about one point.
2. How many of the ten and of the eleven appear, and on how many websites.
3. Only then, the rule with K = 2 over all three sets, for new candidates. As before they would be candidates only.

If the eleven add nothing here, that is reported as it is; they stay in the list unless the operator takes them out, since they were judged safe and no website broke.

Sums before the visit:

```
030f1dec786d19435912891d02b8fafcfbfe94021a781a51d40e6790fbdf9b6c  own/c.txt
533f2b1a56e59c96fd4c47b76db9718b834bd299b96d894e261a9513f742ac5d  follow.mjs
3f5304a825edfe3ac7b27356cd6e662573ae55f2b46ec42026d969da7afa5e9f  own_list.py
4518fd4a625c3348c4e9edf8c6186ff79cbed063a0ca35b80dc11bc3a38f9340  own_names.txt
38561198ea004e594a291b95de42ec138c62b26765cbc74333a7991dcc6d6035  free5.txt
83daeb823ea26ac90b667cfd5bf0b5b36e1c007fff49411fb7fbdc442f89ccbd  full2.txt
```

## 13. The third set: result (2026-12-28)

Of the 150 websites 114 opened, 34 were still loading after 15 seconds and 2 gave an error. Slow ones count as opened, as section 8 set it: 148. 146 called names outside their own: 986 outside names, 8,705 requests, 2,533 of them to names in the reference. Sum of the visit: `c70448a9e3952a71b4064ffb4fec4c0af0e1cc8868eaa77a97a5d752fe941a2c`.

**1. The gain, on websites that had no part in finding any of the names.**

| list | requests to names in the reference that it stops |
|---|---|
| the free list | 72.8% (1,843) |
| with the ten | 75.1% (1,902), 2.3 points more |
| with all 21 | 76.2% (1,929), 1.1 points more |

The ten bring what they brought on the second half (2.7 there). The eleven bring about the one point that was expected. Together the 21 own names lift the free list by 3.4 points.

**2. Which appear.** Five of the ten on 30 websites, the collecting address of Google Analytics alone on 18. Nine of the eleven on 14 websites, none on more than four. The eleven are real but rare: each is used by few websites.

**3. New candidates.** Over all three sets the rule with K = 2 proposes 120 names; 23 of them were not proposed before. They are not judged or tested yet. At first sight about twelve are measurement and advertising names, one of them on 11 websites (`rm-script.dotmetrics.net`). Others are names people need, again: `play.google.com`, `t.co`, `raw.githubusercontent.com` and two Firebase names that apps depend on. The rule alone would have blocked them.

**What follows.** The method keeps finding a handful of safe names per 150 websites, each worth a fraction of a point. The larger gap is elsewhere: about a quarter of the requests to known ad and tracker names still pass the free list with our names, and most of those names are called by one website only, where no rule of this kind can find them.

## 14. The 23 new candidates, judged (2026-12-28)

Each of the 23 names of section 13 was judged by what it answered in the visits and by what is publicly known about it. The judgement is mine; nobody else has checked it.

**Twelve look safe to block.** All answer with a beacon, an empty answer or a one-pixel image, except one that serves a tracker's own script.

| name | what it is | websites |
|---|---|---|
| `rm-script.dotmetrics.net`, `script.dotmetrics.net` | Dotmetrics audience measurement: pixel, and its script | 11 and 2 |
| `hit-pool.upscore.com` | Upscore reading statistics | 3 |
| `back.k-words.io` | keywords for advertising | 3 |
| `analytics-ipv6.tiktokw.us` | TikTok's pixel | 2 |
| `end.nmo-ep.nl` | Dutch audience measurement | 2 |
| `idx.liadm.com` | LiveIntent visitor matching | 2 |
| `pl.connatix.com`, `placement-prd.jwpltx.com` | reports of two video players; the videos come from other names | 2 each |
| `powa-ingest-prod-us-east-1.video-player.arcpublishing.com` | reports of a third video player | 2 |
| `widget-pixels.outbrainimg.com` | Outbrain's counting pixel | 2 |
| `uct.eu.usercentrics.eu` | Usercentrics counting pixel, sister of a name already taken | 2 |

Nine are in the reference; the last three are not.

**Eleven stay open.** People need them: `play.google.com`, `t.co`, `raw.githubusercontent.com`, `syndication.x.com` (embedded posts), the two Firebase names, a Disney streaming service. They can change what a page shows: `pat.webtrends-optimize.com`, `unleash-edge.schibsted.tech`. Many programs outside the browser use it: `browser.events.data.microsoft.com`. Who runs it I could not find out: `edge.cdn-vitals.com`.

**Website test.** The 31 websites that call one of the twelve, each twice with the list of 21 and twice with the twelve added; the rule of section 9, written down before the visits. A first try opened nothing, because the tool was given names instead of addresses. In the first real round four browsers ran at once and 16 websites could not be judged; those 16 were opened again with two at once and judged on the new visits alone, as written down before that round.

| | websites |
|---|---|
| not harmed | 27 |
| harmed | 0 |
| could not be judged (a visit without the twelve came back empty) | 4 |

In the visits with the twelve added the gate refused them 36 and 38 times, so the test did block what it was meant to.

**Where this stands.** The twelve have no fair measured gain: all three sets of websites helped to find them.

**Decided by the operator (2026-12-28): the twelve go into the list as well.** `own_names.txt` now holds 33 names. The free list built with them: 8,339 names, sha256 `5d64e072eb2b4c2a4f3eccef001936813320ec723b8d16874857abba47367c86`. Shield's own reader takes every line, decides the twelve as blocked trackers and leaves open the names beside them (`connatix.com`, `cdn.jwplayer.com`, `video-player.arcpublishing.com`, `www.tiktok.com`, `dotmetrics.net`, `app.usercentrics.eu`) and the names left open above. This build has not run in QEMU or on a device.

## 15. Whole companies instead of single names (plan, 2026-12-28, before any new visit)

**What still gets through.** Over the three sets, the free list with the 33 own names lets 1,757 of 7,163 requests to names in the reference pass (24.5%), spread over 421 names; 287 of those names are called by one website only. Single names will not close this. But many of them belong to few companies: a company that only measures or advertises uses many names, some made up per customer, and all of them sit under one registered domain.

**The idea.** Block the company's whole domain. Looked up in the three sets (they are used, so this is development, not proof): registered domains with at least 3 names seen, every one of them in the reference, called from at least 3 websites. 22 such domains, 348 of the 1,757 requests.

**Judged before any test, by what is publicly known; the judgement is mine.** Fourteen do nothing but measure or advertise: `clarity.ms`, `pbstck.com`, `permutive.app`, `ay.delivery`, `sentinelpro.com`, `sensic.net`, `upscore.com`, `k-words.io`, `aditude.io`, `go-mpulse.net`, `akstat.io`, `dotmetrics.net`, `scriptwrapper.com`, `pubmatic.com`. Eight are left out: `piano.io` (also the subscriber's login and payment), `connatix.com` (also the video itself), `forter.com` (fraud checks while paying), `optimizely.com` (can change the page), `conde.digital` and `adsninja.ca` (also serve parts of pages), `zdbb.net` and `pa-cd.com` (I could not find out enough).

A whole domain also closes the company's own website to the user. That is accepted for these fourteen and said here.

**Two tests, both fixed now.**

1. *Harm.* 92 websites of the three sets call one of the fourteen; the 40 with the lowest sum of their name are opened twice with the 33-name list and twice with the fourteen added, two browsers at once, rule of section 9. A website that cannot be judged is opened once more the same way; what then stays unjudged is reported as such.
2. *Gain, on new websites.* A fourth set: 102 websites written down by hand and never opened in this work (a longer list lost 100 names that had been used before). One visit with `follow.mjs`, no list in the way; it counts when at least 80 open. Read: the share of requests to names in the reference stopped by the free list, with the 33 names, and with the fourteen domains added. On the used sets the fourteen would add 2.8 points; on new websites less is expected, about 2.

The fourteen are a proposal whatever the figures; whether they join the list is the operator's decision.

Sums before the visits:

```
c6db4a6a41351ed7abcbabfb1d0c74c338bd10ac45eeb763215deeeff2e4623c  own/d.txt
422a3d56bf0f87b99a5ebffe397ff484cecb769dee8c67dc1ac874ea1488c302  own/families.names
c738ba59bfe8246638391c93a610fcf2640b4a74229ed4c1910025148074cf04  own/fam/free9.txt
5d64e072eb2b4c2a4f3eccef001936813320ec723b8d16874857abba47367c86  free8.txt
624b06f988d646d23dd9bc1cc45c9cad0ba4f166507c40d7c8327d79f6820a24  own/fam/urls.txt
```

## 16. Whole companies: result (2026-12-28)

**Gain, on the fourth set.** Of the 102 websites 86 opened and 16 were still loading after 15 seconds; 96 called names outside their own: 796 outside names, 5,221 requests, 1,908 of them to names in the reference. Sum of the visit: `96871b77d13b0433ac8dda4ab9a826751c1851dd1e5e4929416842ec985c1b31`.

| list | requests to names in the reference that it stops |
|---|---|
| the free list | 68.1% (1,299) |
| with the 33 own names | 72.1% (1,375), 4.0 points more |
| with the fourteen company domains too | 74.0% (1,412), 1.9 points more |

About the 2 points expected. Ten of the fourteen companies appear, on 22 websites. This set is harder for every list than the third one (68.1% against 72.8% for the free list); the 33 names bring 4.0 points here, on websites that had no part in finding any of them.

**Harm.** 40 websites, as planned.

| | websites |
|---|---|
| not harmed | 38 |
| could not be judged, also after the repeat (`dw.com`, empty in every visit) | 1 |
| harmed by the rule, in the repeat | 1 |

The one is `tomshardware.com`. In the first round both visits with the fourteen were whole (17,759 letters) and one without was empty, so it went to the repeat; there both visits with the fourteen were empty. Outside the plan I opened it four more times with each list: empty 4 of 4 with the fourteen, 2 of 4 without. The website often comes back empty by itself, so this is not certain, but it leans one way. Of the fourteen it calls only `dotmetrics.net`, and the one name the whole domain adds there is `uk-script.dotmetrics.net`. Five other websites that call Dotmetrics were not harmed.

**What follows.** `dotmetrics.net` as a whole domain is taken out of the proposal; its two single names of section 14 stay, they were tested without harm. Without it the figure above is the same (1,412): the gain came from the other thirteen. The proposal is thirteen company domains: `clarity.ms`, `pbstck.com`, `permutive.app`, `ay.delivery`, `sentinelpro.com`, `sensic.net`, `upscore.com`, `k-words.io`, `aditude.io`, `go-mpulse.net`, `akstat.io`, `scriptwrapper.com`, `pubmatic.com`. They are in no list.

**Limits.** The judgement of the companies is mine and nobody else has checked it. The harm test opened 40 of 92 websites and looks at the amount of text on the first page only: it does not log in, play a video or pay. A whole domain reaches names that no visit has shown, so it can break something no test here saw; that is the price of this step and the reason it is the operator's decision.

## 17. The thirteen join the list, and a correction to section 16 (2026-12-28)

**Decided by the operator (2026-12-28): the thirteen company domains go into the list.** `own_names.txt` now holds 46 entries: 33 names and 13 whole domains. The free list built with them: 8,347 names, sha256 `dbc44a49c6d2c1d566cc7eef9a72c01ea8929be0ae3b500766390917f9abef1b`. Shield's own reader takes every line; made-up names below the thirteen are decided as blocked, and `buy.piano.io`, `cdn.forter.com`, `microsoft.com`, `www.akamai.com`, `mediavine.com` stay open. This build has not run in QEMU or on a device.

**Correction: `tomshardware.com` was not harmed by the companies.** Section 16 said the whole domain `dotmetrics.net` adds the name `uk-script.dotmetrics.net` there. That was wrong: the free list already blocks that name, with and without the companies. Read from the gate's logs of the eight extra visits: on that website both lists refused the same ten names of the fourteen's kind, and the fourteen added none. What differed is that the website answered some visits with a robot check, after being opened some twenty times in one evening. Its empty pages are its own doing. So the harm test found no website harmed: 38 not harmed, 1 not judged, 1 empty for a reason that has nothing to do with the list.

`dotmetrics.net` as a whole domain stays out all the same: the operator was asked about thirteen, and it would add nothing measured, since the names seen below it are already blocked.

## 18. Where the names come from, and the thirteen taken out again (2026-12-28)

intel-data asked where each own name comes from, because a name taken from a list we may not ship (AdGuard's, EasyList, EasyPrivacy, StevenBlack's unified list: together "the reference") would make our list no longer plainly free. The answer, as it is:

**The 33 single names.** Proposed by `own_list.py propose`, which reads only our own visits: who calls a name, what it answers, which cookies it gets. It reads no list. From its proposals I took the names not yet in the free list and judged each by what it answered and by what is publicly known about its maker. While judging, a mark was in front of me saying whether the name is in the reference. I did not choose by that mark: five of the 33 are in no reference list, and names with the mark were left out (`edge.cdn-vitals.com`, `analytics.google.com`, `www.recaptcha.net` among them). But I cannot show that the mark had no weight, and for the eleven of section 11 every name taken carries it. This is said to intel-data; whether the 33 stand is theirs and the operator's to say.

**The thirteen company domains.** Here the reference did choose: the candidates of section 15 were the domains where "every name seen is in the reference". Applied to whole domains without the reference, our own rule gives a different and unusable set (16 domains, 2 of the fourteen among them, and `yahoo.com` and `run.app` too). So the thirteen rest on the reference, not on evidence of our own.

**What follows.** The thirteen are taken out of `own_names.txt` again, before they reached main. The operator's yes stands as a wish, not as a fact in the list: a company domain may come back when it has its own evidence, such as its maker's public description and our own test of what breaks without it, under a rule agreed with intel-data. The figures of sections 16 and of doc 132, section 8 (74.0%) were counted with the thirteen in; without them our list stops 72.1% on the fourth set, still more than the two standard lists there (65.2% and 64.4%).

## 19. A blind judgement of every proposal (plan, 2026-12-28, before the reader starts)

intel-data's ruling: the 33 may stay on main, but the list is not signed for a product before a blind judgement, set up as follows.

**Reader.** Neither I nor intel-data: both have seen which names carry a mark. A fresh reader, another instance of a language model started with nothing but the text below: it is shown neither this document, nor `own_names.txt`, nor any block list, and is told to use no tool and no web.

**Input.** `data/134_blind_input.tsv`, sha256 `3e37903ce4391b96ae26bb75e4043c9ff3b7bd0e52a069c7086cf593a2e9dd87`: all 65 names that `own_list.py propose` gave in the three sets and that the free list lacks, the 33 taken and the 32 refused alike, in an order set by a sum of each name. Per name only what our visits saw: how many websites call it, how many requests, the kinds and sizes of its answers, whether it got a cookie, whether the same cookie value came from two or more unrelated websites. No mark, no earlier verdict.

**Rule the reader applies,** the one of `own_names.txt`: a name may be blocked only if it serves the page nothing and nobody opens it as a website. Answer `yes`, `no` or `cannot tell`, with one sentence. "Websites still open without it" is not the reader's part; that test is done (sections 9, 11, 14).

**What follows, fixed now.** A name of the 33 that gets `no` or `cannot tell` leaves `own_names.txt`. A refused name that gets `yes` is not added; it is only reported. One run. No second reader if the result is unwelcome.

**What blind means here.** A language model may know public block lists from its training. Blind means that no mark was shown, not that the reader knows nothing.

## 20. The blind judgement: result (2026-12-28)

One run, one reader, as planned in section 19 (plan and input committed at 23:53 local, before the reader started). The reader reported that it used no tool. Its answers, in the order of the input, with one sentence each: `data/134_blind_output.tsv`, sha256 `4424bedcb5814063398b1ad6a5246a1bd7de3f19b445412637f29b93e44b61c4`.

| | names | yes | no | cannot tell |
|---|---|---|---|---|
| all proposals | 65 | 27 | 20 | 18 |
| the 33 in the list | 33 | 25 | 0 | 8 |
| the 32 refused before | 32 | 2 | 20 | 10 |

**Eight names leave the list,** all with "cannot tell": `beacon.viafoura.io` (may be needed by the comments), `pl.connatix.com` (the video player may need it), `visit-server.inmobi-choice.io` (the consent dialog may depend on it), `rusty-heartbeat.services.ps.axelspringer.de` (may be a subscription check), `dc.schibsted.io`, `c.dpgmedia.net`, `tracker.adh.reperio.news` and `back.k-words.io` (role or maker not sure enough). None of the 33 got a "no". In my own website test none of these eight broke a page; they leave all the same, as fixed before the run.

**Two refused names got a "yes"** and are only reported, not added: `csp-reporting.cloudflare.com` and `browser.events.data.microsoft.com`.

**The list now:** 25 own names. The free list built with them: 8,331 names, sha256 `1ca66bffaf7fdf68c0ee230e7e48bfd504bc6452b474b2b826420ab7a4afb02d`; Shield's own reader takes every line and decides the 25 as blocked. On the fourth set it stops 71.2% (1,358 of 1,908) of the requests to names in the reference: free list 68.1%, with the 33 it was 72.1%. This build has not run in QEMU or on a device.

**What this judgement is and is not.** It removes my own view of the marks from the choice. It does not make the reader ignorant: a language model may know public block lists from its training, so blind means that no mark was shown. Both readers, the first and this one, are language models; no person has judged the names. Whether the list may be signed for a product is intel-data's and the operator's to say.
