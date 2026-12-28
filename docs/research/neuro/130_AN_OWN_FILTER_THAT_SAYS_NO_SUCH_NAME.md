<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 130: An advert filter at home that answers "no such name", and the missing-names rule (2026-12-28)

- **Corrected on 2026-12-28, after the result (§7): most of the list's exceptions had not been read. Two TV hours and one office hour fewer, no conclusion changes.**
- **Status:** counted (§6). **With such a filter the rule would report two of five smart TVs and all ten office computers.** Smart-home devices stay quiet. §1 to §5 are as written before the count.
- **Why:** the missing-names rule (doc 123) reports a device that asks for 20 different registered domains in 10 minutes or an hour, or 26 in a day, which the upstream DNS service says do not exist. An owner can
  run an advert filter of their own and set it to answer blocked names with NXDOMAIN. Shield's own answers of that kind are never counted, but those of another filter would be. HomePods left this as an open point for us to
  measure (12:39 UTC, 2026-12-28). The rule reports only and is on bench images only.
- **The operator's go:** "ok, continue with the missing-names check once the read finishes" (2026-12-28).

## 1. What is counted

- Each lookup whose name AdGuard's public list blocks is taken as one NXDOMAIN from upstream. List, its version and the matching are those of doc 129.
- On these the rule runs unchanged, with doc 123's program: alerts by window. Beside it the hours with at least one alert, because the kernel prints at most one line per device and hour, and the highest number of
  different domains in any 10 minutes, hour and day.
- **"Every blocked lookup is one NXDOMAIN" is an assumption**, and the direction of its error is not known: a blocked name keeps others from being asked, and some programs ask again. Repeats do not matter here, because only
  different domains count; so this count is steadier than doc 129's.
- The highest numbers come from a sliding window. The rule's own window starts at its first missing name, so 20 can be printed without an alert.
- **Real missing names are not added.** With them the count could only be higher.
- Device-days are hours with traffic, divided by 24; in the office, hours with a lookup. Doc 123 used hours with a
  lookup for the smart-home devices too; here they have hours with a sent frame. It changes nothing, because they cannot reach 20.

## 2. Data

The files of doc 129, nothing new is opened: the saved name tables of 27 smart-home devices and of five smart TVs, and the lookups of the office computers. The six set-aside TV files stay closed. All of it is used data.

**Known before this plan** (doc 129's table part): Fire TV 76 different blocked domains in 12 days, TCL 62 in 8, Sony 3 and 1, Hisense 1, Belkin camera 6, Belkin switch 1, all other smart-home devices 0. So the
smart-home devices cannot reach 20, and neither can Sony and Hisense. **Open are only Fire TV, TCL and the office computers.** The office figures of doc 129 were not known when this plan was written.

## 3. Bars and prediction

- Bars of doc 123 and 125: 0.01 alerts a device-day for smart-home devices, 0.14 for a TV and for a computer.
- **Held against the bar:** hours with at least one alert, because that is what an owner sees; one burst can alert in three windows. Over all devices of a kind together: smart-home devices, TVs, office computers, and the two
  office servers apart. Single machines are named beside it.
- **The office is short:** an office day is at most 0.33 device-days and a machine's whole week less than 2, so one alert in the week puts a single machine above 0.14. That is why the kind decides, not the machine.
- **It works in one direction only.** A pass on scripted TVs and scripted office users does not show that homes are safe.
- **Prediction:** Fire TV and TCL pass the limits and break the bar (80% sure); some office computers do too (60% sure).

## 4. What would follow

- **If TVs or computers break the bar:** the rule must not be read as a sign of malware in a home with such a filter. Two ways are thinkable, neither tested: leave out answers that carry no SOA record, which a real
  "no such name" normally has and Quad9's blocked name did not have (one try each, 2026-12-28); or name the filter in the message. Not every filter leaves the record out, so the first needs a test with real filter programs.
- **If none does:** the point stays open for homes, with these figures beside it.

## 5. Tool

`tools/neuro-research/lab/filter_missing.py`, SHA-256 `e82c7e1fa37d8bd0fd8f612ba2bb218b9ed8876192b7e4656029cca0115b484b`; it uses `filter_answers.py` (doc 129) and `failed_names.py` (doc 123) unchanged. Self-test: 19 and 20
domains, 26 in a day, many hosts of one domain, names that are not blocked, window borders, the sums by kind. **Order:** this plan is committed; intel-data reads it and notes the use (done, with changes before any count); doc 129's office
score first; then one run; a recount.

## 6. Result (2026-12-28)

One run, 13:16 UTC, after intel-data's agreement and after doc 129's office score; tool as in §5. Output `26d187719c30f5b1a2f56093b27cc353ab5ea39c7422ee30fb7b8b1be3fd9777`.

| Kind | Machines | Device-days | Hours with an alert | A device-day | Bar |
|---|---|---|---|---|---|
| Smart-home devices | 27 | 1,567.46 | 0 | 0 | 0.01: kept |
| **Smart TVs** | 5 | 35.58 | 21 | **0.59** | 0.14: broken |
| **Office computers** | 10 | 16.58 | 311 | **18.75** | 0.14: broken |
| Office servers | 2 | 3.50 | 32, all from one | 9.14 | 0.14: broken |

- **TVs:** Fire TV 17 hours in 8.21 device-days, TCL 4 in 6.25. The three that encrypt their lookups gave none and show at most 3 different blocked domains.
- **Office:** every one of the ten computers, on every day. Up to 178 different blocked domains in 10 minutes, against a limit of 20.
- The prediction held. The figures are an estimate under the assumptions of §1, for scripted users and scripted TVs.
- **What it means for the rule as it is planned:** computers and phones are only counted, not reported, so today the TVs matter. In a home whose filter answers "no such name", a report about a TV must not be read as a sign of malware.
- With Shield as the only filter nothing changes: its own answers are never counted.

**Next:** [doc 131](131_TELLING_A_FILTERS_NO_FROM_A_REAL_ONE.md). The missing SOA record alone (§4) is not enough, because two filter programs add one; a sharper sign holds so far. Until it is tested with the programs themselves the message should name the other explanation: "or a filter on your network blocks these names".

**Recount:** intel-data's own program gave the same for all 85 lines and the four sums. The step from the recordings to the saved files was not recounted, because the drive was read only once; the registered-domain function is shared.

## 7. Correction after the result (2026-12-28)

The counter had not read most of the list's exceptions; [doc 129](129_HOW_OFTEN_A_FILTER_ANSWERS_ZERO.md) §8 says how and who found it. The same files, counted once more:

| Kind | Hours with an alert, as published | Corrected | A device-day, as published | Corrected | Bar |
|---|---|---|---|---|---|
| Smart-home devices | 0 | 0 | 0 | 0 | 0.01: kept |
| Smart TVs | 21 (Fire TV 17, TCL 4) | 19 (Fire TV 15, TCL 4) | 0.59 | 0.53 | 0.14: broken |
| Office computers | 311 | 310 | 18.75 | 18.69 | 0.14: broken |
| Office servers | 32 | 32 | 9.14 | 9.14 | 0.14: broken |

Highest number of different blocked domains in 10 minutes: 177 instead of 178. Output `eb1c5131129aeb6f446dd458b0951a17a05ce4711b03a93013c8a81e1fe60d35`; `filter_missing.py` is unchanged and uses the repaired reader of `filter_answers.py`. **Recount of the corrected figures:** equal, by intel-data with its own list reader: all 85 lines and the four sums.
