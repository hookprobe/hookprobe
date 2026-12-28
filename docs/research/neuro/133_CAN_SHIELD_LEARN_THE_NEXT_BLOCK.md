# 133: can Shield learn the next block?

> **FAIL (2026-12-28): the model finds new names but stops far too many ordinary ones. No learned blocking.** Sections 1 to 4 are the plan, committed before any score was seen (on main in one commit with the result, hookprobe/hookprobe#3133). The operator asked for Shield to learn from what was blocked, as the old dnsXai set out to do.

## 1. What dnsXai did

Read in `legacy/v1` at `6abfbf89`. The shared engine stores each decision and its features (`record_classification`), but `compute_weight_update` returns the present weights unchanged: it measures agreement and teaches nothing. The Guardian version trains an Isolation Forest on the names a home looked up, without using what was blocked; it marks names that look unusual. So neither learned a next block from past blocks.

## 2. Question

A model is taught the names a block list held in December 2025. How many of the names added in the year after does it find, and how many ordinary names does it wrongly stop?

## 3. Data

- **Taught as blocked:** the 2025-12 copies of EasyList's ad servers, AdAway and StevenBlack's own list. EasyList is for this measurement only: neither it nor a model taught with it goes into the repository or a product.
- **To find:** names in today's copies that the 2025-12 copies do not cover, by the name or a parent.
- **Taught as ordinary:** PhiUSIIL label 1, the half whose SHA-256 of the name is even. **To count false alarms:** the odd half.
- **The hard false-alarm count:** names from the office, television and smart-home recordings that no list of ours covers today, the full build included. These are never taught. A name no list covers is not proven harmless.

## 4. Model and limits, fixed

Pieces of 3 to 5 letters of the name without `www.`, hashed to 2^18 places, logistic regression, 5 passes, one fixed seed. One limit: the score that at most 0.1% of the odd half reaches.

**PASS** needs both: at least 20% of the new names found, and at most 0.1% of the unlisted recorded names stopped. Otherwise **FAIL**. The two are also reported by list and by recording. dnsXai's own classifier is scored on the same names for comparison, with no pass mark.

## 5. Result

Counted once by `tools/neuro-research/lab/next_block.py` (SHA-256 `74ba878cffbe9975f15d8f79a4efd73f34e3cb895d642ab96816147fc4bd4c36`). Taught: 54,595 blocked and 67,188 ordinary names.

| Names | Stopped | Of | Share |
|---|---|---|---|
| Added to the lists since 2025-12 | 27,005 | 39,882 | 67.7% |
| of these, EasyList's ad servers | 26,986 | 39,516 | 68.3% |
| of these, StevenBlack's own list | 23 | 380 | 6.1% |
| Ordinary websites, odd half (sets the limit) | 67 | 67,627 | 0.1% |
| Recorded names no list covers, office | 1,525 | 11,171 | 13.7% |
| the same, televisions | 62 | 589 | 10.5% |
| the same, smart home | 8 | 181 | 4.4% |
| **the same, all, each name once** | **1,590** | **11,903** | **13.4%** |

The first mark is met (at least 20%), the second is missed by far (at most 0.1%). The model tells an ad server from a website's front page. It cannot tell it from the service names a page or device also asks for. AdAway gained no name in the year, so it could test nothing.

## 6. Why dnsXai stops ordinary sites

The archived source, run on the development Mac, shows it. `CNAMEUncloaker.analyze` gives each alias target to `DomainClassifier`, whose weights are drawn with a fixed seed and then shifted by hand; the code says they "would be pre-trained in production". It calls 1,499 of 1,500 office names (sampled without a plan, section 8) advertising or tracking at the 0.75 it needs to block, and `wikipedia.org` and `kernel.org` too. `www.gov.uk` is an alias of a name at `service.gov.uk`; given that chain, the check says block. The LightGBM classifier beside it is taught from 15 names.

**Off is not off.** The page's button (`/api/pause`) sets a value in the web interface's own process, which is shown again and counted. The DNS engine never reads it: `engine.py` does not contain the word "pause". The slider does reach the engine, but moves only the limits of the name score. The block list and the alias check go on at level 0.

## 7. What follows

- Shield keeps deciding by list. An alias target is held against the list, never against a guess.
- A list has to be renewed. That finds next year's names without a false-alarm rate of its own.
- An off switch has to be proven at the DNS answer, not on the page: after "off", a listed name must resolve. Shield needs that as a test on the device.
- A learned score may order names for a person to look at. It may not block. A better sign than the name's letters would be how many unrelated sites call the same name; that is not tested.

## 8. What was done out of order, and what the test does not show

intel-data was told of the reuse before the count, but the count ran before their answer. Their points:

- **The office names belong to a sealed, evaluation-only set (CIC-IDS2017).** Counting false alarms is evaluation and allowed, but the seal asks for a plan that names the earlier uses. The plan in sections 1 to 4 did not. They are docs 95, 96, 112, 115, 127, 129, 130 and 132. The 1,500 names given to dnsXai's classifier (section 6) are one more use, with no plan of its own. Neither look is repeated.
- **PhiUSIIL holds only front pages, all beginning with `www.`.** The model never saw that prefix, it was cut on both sides. The other shortcut remains: main addresses against names below a domain. So the 0.1% on its odd half says little, and the count on recorded names decides. The halves were split by name, not by registered domain. Names on the 2025-12 lists were taken out; those only on StevenBlack's unified file were not. Credit: PhiUSIIL, CC BY 4.0.
- **"New" means not covered by an old entry or its parent.** intel-data counted the stricter way: 39,870 of the 39,882 have a registered domain that was on no old list, and of 39,781 new registered domains 26,996 are found (67.9%). The figure stands.
- **Simple word rules** (ads, adserv, track, metric, pixel, analytic, banner, telemetry, click, stat; picked by hand, once, by intel-data) hit 847 of the 39,882. The model finds far more; its fault is the false alarms alone. It learned the look of EasyList's ad servers, not advertising: 6.1% on StevenBlack's own list.
- **Not done:** names taken off the lists since, and false alarms per device and day.
- **Recount:** intel-data read the program and ran it on the same inputs: the same file. That repeats the program, it is not a second one.

None of this can turn the FAIL into a PASS: the second mark is missed by a factor of more than 100 on names no list of today covers. The taught model was not saved.
