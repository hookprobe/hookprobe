<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 134. An ad and tracker list from our own visits

**Status: plan, written before any visit (2026-12-28). Result: section 6.**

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

## 6. Result

Open.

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
