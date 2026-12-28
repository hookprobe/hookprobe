<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 130: An advert filter at home that answers "no such name", and the missing-names rule (plan, 2026-12-28)

- **Status:** plan. Nothing has been counted for this question.
- **Why:** the missing-names rule (doc 123) reports a device that asks for 20 different registered domains in 10 minutes or an hour, or 26 in a day, which the upstream DNS service says do not exist. An owner can
  run an advert filter of their own and set it to answer blocked names with NXDOMAIN. Shield's own answers of that kind are never counted, but those of another filter would be. HomePods left this as an open point for us to
  measure (12:39 UTC, 2026-12-28). The rule reports only and is on bench images only.
- **The operator's go:** "ok, continue with the missing-names check once the read finishes" (2026-12-28).

## 1. What is counted

- Each lookup whose name AdGuard's public list blocks is taken as one NXDOMAIN from upstream. List, its version and the matching are those of doc 129.
- On these the rule runs unchanged, with doc 123's program: alerts by window. Beside it the hours with at least one alert, because the kernel prints at most one line per device and hour, and the highest number of
  different domains in any 10 minutes, hour and day.
- **Real missing names are not added.** With them the count could only be higher.
- Device-days are hours with traffic, divided by 24; in the office, hours with a lookup.

## 2. Data

The files of doc 129, nothing new is opened: the saved name tables of 27 smart-home devices and of five smart TVs, and the lookups of the office computers. The six set-aside TV files stay closed. All of it is used data.

**Known before this plan** (doc 129's table part): Fire TV 76 different blocked domains in 12 days, TCL 62 in 8, Sony 3 and 1, Hisense 1, Belkin camera 6, Belkin switch 1, all other smart-home devices 0. So the
smart-home devices cannot reach 20, and neither can Sony and Hisense. **Open are only Fire TV, TCL and the office computers.** The office figures of doc 129 were not known when this plan was written.

## 3. Bars and prediction

- Bars of doc 123 and 125: 0.01 alerts a device-day for smart-home devices, 0.14 for a TV and for a computer. One device above its bar is enough to say that such a filter breaks the rule for that kind of device.
- **It works in one direction only.** A pass on scripted TVs and scripted office users does not show that homes are safe.
- **Prediction:** Fire TV and TCL pass the limits and break the bar (80% sure); some office computers do too (60% sure).

## 4. What would follow

- **If TVs or computers break the bar:** the rule must not be read as a sign of malware in a home with such a filter. Two ways are thinkable, neither tested: leave out answers that carry no SOA record, which a real
  "no such name" normally has and Quad9's blocked name did not have (one try each, 2026-12-28); or name the filter in the message. Not every filter leaves the record out, so the first needs a test with real filter programs.
- **If none does:** the point stays open for homes, with these figures beside it.

## 5. Tool

`tools/neuro-research/lab/filter_missing.py`, SHA-256 `7ebb563ecaf333137167fb07ccfa562495f596571a056e125112a50c3963d503`; it uses `filter_answers.py` (doc 129) and `failed_names.py` (doc 123) unchanged. Self-test: 19 and 20
domains, 26 in a day, many hosts of one domain, names that are not blocked, window borders. **Order:** this plan is committed; intel-data reads it and notes the use; one run; a recount.
