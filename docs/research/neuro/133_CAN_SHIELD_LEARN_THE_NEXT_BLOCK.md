# 133: can Shield learn the next block?

> **Plan, written before any score was seen (2026-12-28).** The operator asked for Shield to learn from what was blocked, as the old dnsXai set out to do.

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
