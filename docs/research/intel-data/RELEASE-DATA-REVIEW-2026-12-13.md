# Release-image data review, first pass (2026-12-13)

Conductor asked for a provenance and licence review of every data file that goes into the release image. Its release files wait for the vendor key. This first pass covers the files known today:
- the doc 92 vulnerability lookup;
- the two model candidates Neuro named.

When the release is cut, it must be repeated on the exact files embedded.

Lineage comes from Neuro (message of 2026-12-13). Everything marked *checked* was re-done by intel-data on 2026-12-13.

## Summary

| File | Verdict | Open item |
|---|---|---|
| Vulnerability lookup `lookup-a5ea4de22a2b` (purpose `live_intel`) | **shippable** with its NOTICE | ship `heqk_data.py notice` output next to the tables (#2325) |
| Base model `Qwen/Qwen3-1.7B` @ `70d244cc` | **shippable** (Apache-2.0) | ship its LICENSE |
| ftN (`ftN-q4_k_m.gguf`) | **shippable** | carry the attribution lines below in the image NOTICE |
| ftFg (`ftFg-q4_k_m.gguf`) | **not cleared yet** | its training set no longer exists, so the synthetic-only claim cannot be re-verified (operator decision) |

## Vulnerability lookup

- *Checked:* `heqk_data.py notice` on `lookup-a5ea4de22a2b` passes. The build uses 14 sources; all are redistributable and none is share-alike.
- 9 sources require attribution. The NOTICE carries it, so it must ship with the tables.

## Base model (both candidates)

- `Qwen/Qwen3-1.7B` at revision `70d244cc86ccca08cf5af4e1e306ecf908b1ad5e`, fetched 2026-11-24. The licence is Apache-2.0, and the `LICENSE` file is in the snapshot.
- *Checked:* all 12 files re-hashed against `provenance.json` (`~/.cache/hookprobe-neuro/w/models/student17/`): 0 mismatches. Neuro had already checked those hashes against HF's git-blob and LFS ids.
- Apache-2.0 §4: the image must carry the licence and state that the weights were modified (LoRA fine-tune, quantised).

## ftN, the investigation model

- **Shipping form:** `ftN-q4_k_m.gguf`, SHA-256 `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`.
  - *Checked:* re-hashed; it matches doc 91 §7.
- **Training set:** `w/mixN/data/train.jsonl`, 1,166 lines, SHA-256 `8cd7bf46220551ff9e8126a9a1022a62f1e64318c0fa878058d418fd6cada3d9`.
  - *Checked:* re-hashed; it matches doc 88.
  - Neuro's account of its contents: ftM's synthetic cases plus 600 generated result-following cases; rule-built targets; no teacher; no abuse.ch, Spamhaus or OTX values.
- **The non-synthetic input:** 9 examples carry a `RESULT lookup_exposure` line built from `docs/research/neuro/data/entry-paths.json` (doc 39). It holds CVE ids, vendor, product and enums only, with no advisory text, and no training target contains a CVE id.
- *Checked:* every one of its 29 input hashes (`inputs_sha256`) matches an acquisition of the named source in the intel-data audit log. Each of the five sources passes `gate … commercial_training`:

| Source | Licence | Attribution to carry |
|---|---|---|
| `cisa-kev` | CC0-1.0 | none |
| `nist-nvd-api2` | NVD terms | the NVD notice that the product uses NVD data but is not endorsed or certified by the NVD (exact wording to re-verify at release) |
| `ctid-mappings-explorer` | Apache-2.0 | keep the licence and the README notice ('© 2024 MITRE. Approved for public release. Document number(s) CT0104.') |
| `mitre-capec` | MITRE CAPEC terms | MITRE's copyright designation and the CAPEC licence |
| `mitre-attack-stix` | MITRE ATT&CK terms | '© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.' |

A model trained on facts is not plainly a copy of the data. But these lines are cheap, so the review recommends putting them in the image NOTICE anyway.

## ftFg, the alert explainer

- **Shipping form:** `ftFg-q4_k_m.gguf`, SHA-256 `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a`.
  - *Checked:* re-hashed; it matches Neuro's figure.
  - It was re-quantised from `gguf-mixF-q8_0.gguf` (doc 26).
- **Teacher:** `Qwen/Qwen3-14B-GGUF` Q4_K_M @ `530227a7`, Apache-2.0. Apache-2.0 places no restriction on using its outputs.
- **The gap:** the mixF training set (4,448 train / 224 valid), its bf16 weights and the adapter were lost in an earlier cache wipe (doc 59 §2).
  - What remains: its SHA-256 in `docs/research/neuro/data/mixF-dev-results.md`, and the T0 generators (`tools/neuro-research/gen_t0*.py`). Per the docs, those generators write only RFC 1918 / RFC 5737 addresses and `.example` domains.
  - The set cannot be re-scanned. The mixA→mixD lineage has not been re-traced file by file.
- **Two ways to clear it** (operator's choice):
  1. Regenerate mixF from the generators at the recorded seeds and match the recorded SHA-256. A match proves the content; a Neuro job.
  2. Accept the in-tree record (docs plus generator code) as the provenance, and say so in the release notes.

  Until one of these is done, intel-data does not mark ftFg cleared.

## What the release-time pass adds

At release, the pass repeats on the exact files embedded:
- re-hash the files actually embedded;
- re-run `notice` on the embedded lookup build;
- re-verify the NVD notice wording;
- write the image NOTICE: the lookup NOTICE, the Qwen3 LICENSE with a modification statement, and the ftN attribution lines above.
