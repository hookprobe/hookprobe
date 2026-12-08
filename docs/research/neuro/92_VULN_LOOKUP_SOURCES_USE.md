# 92: Written use for five vulnerability sources in the exposure and CVE lookups

**Status:** use doc. It must be agreed before any build. Written 2026-12-08; the operator said yes in the
Neuro session.
**Scope:** `cisa-vulnrichment`, `golang-vulndb`, `pypa-advisory-db`, `rustsec-advisory-db`,
`gitlab-advisories-community`. These were downloaded raw by intel-data on 2026-12-08 and are in no build.
The other five lookup repositories (`mitre-atlas`, `nuclei-templates`, `misp-taxonomies`, `misp-galaxy`,
`ossf-malicious-packages`) are **not** covered here. Each waits for its own use doc.

## 1. Why

Doc 39 §1: the model never memorises CVE facts. It only cites what a tool returned. Two tables feed it:

- **`lookup_exposure`** (`tools/neuro-research/exposure.py`). It reads `entry-paths.json` from
  `entry_paths.py`. That has 1,786 CISA KEV rows (newest 2026-11-18), each with a device class, network
  reach and entry technique. **It knows only KEV.** A weakness that is actively exploited, or that is easy
  to automate (the kind botnets and scanning tools take first), stays invisible until CISA adds it to KEV.
- **The CVE lookup** (`tools/intel-data/heqkdata/lookup.py`, `cve.jsonl`, current build
  `lookup-1ed9d153e653`). It is filled from `cve-list-v5`, `github-advisory-db` and `cisa-kev`.

The mission asks Neuro to catch exploits, botnets and automated vulnerability probing. CISA's
Vulnrichment SSVC assessment (`Exploitation: none|poc|active`, `Automatable: yes|no`,
`Technical Impact: partial|total`) is the public, CC0 signal for "attackers are using this now" and
"this can be exploited at scale without a human". That is why it is the main source here.

## 2. Use per source

| Source | Licence (intel-data re-check, 2026-12-08) | Use | Where it ends up |
|---|---|---|---|
| `cisa-vulnrichment` @a6695a6e | CC0-1.0 | (a) SSVC fields per CVE into `entry-paths.json`; (b) CVSS attack vector where NVD has none (fills `reach: unknown`); (c) CWE/CVSS fill-in for `cve.jsonl` | in-tree aggregate table; device lookup |
| `golang-vulndb` (zip, sha256 `28522635…`) | CC-BY-4.0, from the golang/vulndb README only | CWE/CVSS fill-in for `cve.jsonl`, only under the keep rule in §4 | lookup |
| `pypa-advisory-db` @2d95ced9 | CC-BY-4.0 | same | lookup |
| `rustsec-advisory-db` @b5747e8b | CC0-1.0; 33 GHSA-imported advisories CC-BY-4.0 | same; the 33 keep their attribution | lookup |
| `gitlab-advisories-community` @a6e14d9b | MIT | same | lookup |

**Purposes, per the licence gate:** lookup shipped on the device (live intel) and in-tree aggregate tables
(ids, vendor, product, enums, counts). **Not training.** No advisory text (summary, details, description)
goes into any table, card or training example. Training cards stay synthetic (CONTEXT licence rule). If a
later doc wants these in training, it asks for a new use.

**Attribution:**
- CC-BY-4.0 and MIT sources go into the lookup manifest's `attribution` list. They also go into the
  NOTICE of any image that ships the lookup.
- `golang-vulndb` keeps a `licence_source: README` caveat on its record. If intel-data cannot confirm the
  licence from the served artefact or the project's licence file, it is left out. It is a fill-in only,
  so losing it costs little.

## 3. Step 1: tables only, the model's input unchanged

ftN was trained and checked on the current `RESULT lookup_exposure` sentence (`exposure.py render`). Any
new words in that sentence change the model's input, so they need their own pre-registered evaluation.
This doc therefore changes **tables, not the sentence**.

1. `entry_paths.py` gains a Vulnrichment input:
   - Per KEV row it adds `ssvc: {exploitation, automatable, impact} | null`.
   - Where NVD gave no attack vector, it takes the CISA ADP CVSS vector (`reach_source: "cisa-adp"`).
2. A second, separate list `ssvc_rows` holds CVEs that are **not in KEV** with `Exploitation: active`,
   classified by the same `CLASS_RULES`. It is counted apart and **not merged into `kev_rows`**.
   `exposure.lookup()` ignores it in step 1.
3. `lookup.py`: `cisa-vulnrichment` and the four OSV databases join `CVE_SOURCES` after
   `github-advisory-db`, as fill-in only. The precedence rule is unchanged: a field is filled only where
   the earlier sources have none.
4. The adapters (OSV JSON, PyPA YAML, RustSec TOML-in-Markdown, GitLab YAML, CVE 5 ADP SSVC) are
   intel-data's to write. The existing `osv_advisory.py` rule holds: one record per CVE alias, and no CVE
   alias means the advisory is rejected.

## 4. Acceptance (checked by script on the built tables before anything is committed)

| # | Check | Pass |
|---|---|---|
| A1 | The 1,786 existing `kev_rows`: `class`, `entry`, `entry_source`, `impact`, `ransomware`, `date_added` | byte-identical to `entry-paths.json` at origin/main d1bf59d8 |
| A2 | `reach` changes | only `unknown` → `NETWORK`/`ADJACENT_NETWORK`/`LOCAL`/`PHYSICAL`, each with `reach_source: cisa-adp`; counts reported |
| A3 | `exposure.render()` on all 10 classes × no product | byte-identical to before, except an `entries` count may rise only by rows that left `reach: unknown`, so the network filter changed (listed) |
| A4 | SSVC coverage | share of KEV rows with `ssvc` ≠ null reported; `ssvc_rows` count per class reported. No pass mark: this is a measurement |
| A5 | `cve.jsonl`, rows already present in `lookup-1ed9d153e653` | every field that was non-null is unchanged |
| A6 | OSV keep rule | an OSV database stays in `CVE_SOURCES` only if it fills ≥ 1 field (CWE or CVSS or vendor/product) in ≥ 50 CVE rows that no earlier source filled. Otherwise it is dropped and the count is recorded. Measured once and reported |
| A7 | No text | no field longer than 256 characters and no `description`/`summary`/`details` key in either table (script check) |

A failure on A1, A3, A5 or A7 stops the change. It is not tuned until it passes.

## 5. Step 2 (not authorised by this doc)

Telling the model about `ssvc_rows` or `Automatable` would need a new `RESULT lookup_exposure` sentence, for
example "N more actively exploited (CISA assessment, not yet KEV), M automatable". That requires its own
pre-registration:
- set A, a fresh sealed v-set;
- the ftN baseline on the old sentence;
- the gates used since doc 86: all, multi and clears, plus false stops.

It is written only after step 1 lands and A4 shows the counts are large enough to matter.

## 6. What this doc does not do

- It does not touch the other five downloaded repositories.
- It does not change training data, the stop rule or any model.
- It does not change the Conductor ABI (`lookup_exposure`'s facts row in `WORKER_CORE_SYNC.md` already lists
  "matching CVE ids").
- Nothing here goes on the device until the exposure table itself has a device plan row (not today).

## 7. Amendment, 2026-12-08, before any build

intel-data ran a pre-build scratch estimate over the raw clones; nothing was built. Two things were decided
from it.

- **rustsec is dropped under A6.** Its measured count is 19 (proper TOML parse, scratch, 2026-12-08), under
  the bar of 50. That measurement counts as its one A6 look. No adapter is written. The 33 GHSA-attributed
  advisories are moot, because nothing from rustsec ships.
- **YAML sources (PyPA, GitLab).** They are read with a strict, fail-closed YAML subset reader (plain maps,
  lists, block scalars), with no new dependency. If it rejects more than **5%** of a source's advisory files,
  that source is dropped and its reject count recorded. The reader is not widened to win files back. Under
  5%, rejected files are skipped and counted, and A6 applies to what parsed.
- **Expected size, not a gate:** SSVC covers all 1,790 KEV rows in the current lookup. Only 27 CVEs outside
  KEV have `Exploitation: active`, so `ssvc_rows` will be small. The likely step-2 signal is SSVC and
  `Automatable` on the KEV rows themselves.
