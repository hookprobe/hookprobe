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
| ftFg (`ftFg-q4_k_m.gguf`) | **shippable, with disclosures** (2026-12-13 update) | its training set no longer exists; prompts rebuilt and scanned clean; includes up to 301 anonymised UNSW-IoTraffic windows (CC0); teacher answers cannot be re-verified |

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
  Until one of these is done, intel-data does not mark ftFg cleared.

### Update, 2026-12-13: prompts rebuilt and scanned

- **Operator's choices:**
  - "Regenerate mixF" (in this session);
  - after Neuro showed the teacher answers cannot be reproduced (all teacher files are lost; batched llama.cpp output is not byte-stable), "Rebuild prompts, scan".
  - No teacher or model ran; ftFg is unchanged.
- **Rebuilt by Neuro** from `git archive` at each commit, each command run with `python3 -I`. The files are kept in `~/.cache/hookprobe-neuro/mixF-prompts-2026-12-13/`. *Checked:* intel-data re-hashed every file there.

  | Part | Generator, commit | Lines | SHA-256 | Recorded hash |
  |---|---|---|---|---|
  | contrast `t0v3c` | `gen_t0_v3.py --n 900 --seed 47 --fams f_contrast` @ 4a82b97c | 900 | `78572160e904d80d…` | **matches** doc 26 |
  | main templates `t0v3_templ` | `gen_t0_v3.py --n 3000 --seed 31 --forbid-sets eval/blind2/blind_cases.jsonl` @ c3c5ea44 | 3,000 | `5cdc1458eb3d86d8…` | none recorded |
  | injection `t0v3i` | `gen_t0_v3.py --n 700 --seed 37 --fams f_injection --forbid-sets eval/blind2/blind_cases.jsonl` @ ae0f8ff7 | 700 | `95e1f4eb03f124db…` | none recorded |
  | v2-injection source, T0 v1 | `gen_t0.py --n 2000 --seed 1` @ 634a737e | 2,000 | `a8ee7900c80a7b88…` | **matches** doc 21 |
  | v2-injection source, T0 v2 templates | `gen_t0.py --v2 --n 3400 --seed 2` @ 634a737e | 3,400 | `f14bdc129832cf0d…` | not comparable (the recorded file also held replay windows) |

  The original runs also listed dev2 as a forbid set (now lost); the contrast run also listed blind3–5. Every rebuild rejected 0 collisions, and the contrast file hashes the same with or without forbid sets, so the missing dev2 cannot have changed anything. mixF took only the `!instr-like` rows of the two T0 v2 sources (200 from T0 v1, 340 from the v2 templates) before the teacher filter.
- **Scan:** *checked* by intel-data, read-only, on the five kept files (an identical extra copy of the contrast file in the run's scratch output scanned the same). Found:
  - 0 public IPv4 or IPv6 addresses;
  - 0 domain names outside reserved TLDs (`.example` and similar; filename extensions ignored);
  - 0 CVE ids, 0 hex hashes, 0 e-mail addresses.

  The only URLs are 40 `https://*.example/?q=…` links inside the prompt-injection templates.
- **Real traffic in mixF (corrected lineage):** mixF's main part also held **up to 301 windows of real benign IoT traffic** (`t0_unsw_big.jsonl`, `gen_t0_unsw.py … --n 1200 --seed 6` @ c3c5ea44). It was built from the D1 history half of **UNSW-IoTraffic**.
  - Neuro reports every address and name was anonymised to 192.168.10.x / 198.51.100.x / `<hash>.<hash>.example`.
  - *Checked:* registry `unsw-iotraffic` is CC0-1.0 (OPEN) and `gate unsw-iotraffic commercial_training` = ALLOW.
  - It is not in `sealed.json`. It is a different dataset from the sealed `unsw-iot-homes-ipfix` (12 homes, KDDI) holdout.
  - These 301 windows cannot be rebuilt byte for byte: their `macs.tsv` and `d1.jsonl` inputs were lost. intel-data holds no acquisition of the UNSW pcaps; Neuro reads the operator's local copy.
- **IoT-23 windows (CC BY 4.0) in the T0 v2 file:** Neuro shows they cannot reach mixF. mixF keeps only `!instr-like` rows; that flag is set only for an instruction-like DNS query name, and the IoT-23 replay emits flow events only.
- **Verdict: shippable, with these disclosures in the release notes:**
  1. ftFg's training set is lost. Its prompts were rebuilt from generator code (two parts hash-exact) and scanned clean.
  2. It includes up to 301 anonymised windows of UNSW-IoTraffic (CC0; cite Wannigama, Sivanathan, Habibi Gharakheili 2025, doi:10.5061/dryad.w0vt4b94b).
  3. The answers were written by Qwen3-14B (Apache-2.0), then filtered and in part corrected by HookProbe programs, and cannot be re-verified.
- **Follow-up done 2026-12-13:** the operator's UNSW-IoTraffic copy is recorded in place (pcaps.zip matches Dryad's published SHA-256; the 27 extracted pcaps match its CRC-32; audit acquisition `feb647d4…`). The 301 windows still cannot be rebuilt, because their own inputs were lost.

## What the release-time pass adds

At release, the pass repeats on the exact files embedded:
- re-hash the files actually embedded;
- re-run `notice` on the embedded lookup build;
- re-verify the NVD notice wording;
- write the image NOTICE: the lookup NOTICE, the Qwen3 LICENSE with a modification statement, and the ftN attribution lines above.

## Release-time pass, 2026-12-25 (model files `explainer-v3` and `investigation-v3`)

Done on the two unsigned release files of `os/conductor/KERNEL_REQUESTS.md` (KR-9), before the key ceremony.

- **Weights.** *Checked:* `ftFg-q4_k_m.gguf` (`15b0cd0b…939a`) and `ftN-q4_k_m.gguf` (`08f24ea9…3a4b`) re-hashed, equal to this review and to KR-9. The base model's two weight files equal `provenance.json`, and ftN's training file equals doc 88.
- **Signing requests.** *Checked:* both 59-byte files hash to the KR-9 values.
- **Not checked:** that each `.hnx` holds those weights. It is taken from the "packed from" hash that the packer wrote in the notice.
- **Notices beside the files.** Each names the base model and carries Qwen's Apache-2.0 text (equal to upstream's `LICENSE` except for one blank line at the end). They did **not** carry what this review asks for: a statement that the weights were modified, ftN's attribution lines, and ftFg's disclosures.
- **Fixed by text to append:** [`release-notices/explainer-v3.data-notice.txt`](release-notices/explainer-v3.data-notice.txt) and [`release-notices/investigation-v3.data-notice.txt`](release-notices/investigation-v3.data-notice.txt). The notice is not signed, so adding them does not change a request or the ceremony. **The files are not ready to ship until each notice carries its text** (Conductor owns the notices).
- **ATT&CK and CAPEC in the training text.** *Checked* on ftN's training file and the five rebuilt ftFg prompt files: ATT&CK technique ids only (at most 14 different ones in a file), no technique name or description, no CAPEC text. ftFg's teacher answers are lost and may have named techniques, so both notices credit ATT&CK.
- **MITRE wording.** The CAPEC and ATT&CK licence paragraphs were copied by script from their terms pages on 2026-12-25.
- **NVD wording.** Read on the NVD terms page on 2026-12-25. The page also says that modified content may not be attributed to the NVD, so the notice carries only the sentence the page asks for.
- **Vulnerability lookup.** Neither model file contains it. `lookup-a5ea4de22a2b` still matches its manifest and `notice` passes; its NOTICE is needed when an image or package first ships the tables.
- **Correction, 2026-12-25 (from Neuro).** 301 is the number of UNSW windows that went into the teacher step; how many passed the answer filter was not recorded, so the texts now say "up to 301". *Checked* in `mixF_chain.sh` and `build_sft.py`: answers that failed the filter were dropped, and `--relabel-hedges` replaced the verdict "suspicious" on malicious cases with the generator's label. How often is not recorded. The verdict on ftFg does not change.
- **Weights, evidence from the Conductor, 2026-12-25.** The packer hashes the same GGUF bytes it packs, and each payload is byte-identical to the bench file of the same weights that was gated on the CM5. The golden-answer job was done on 2026-12-25 on the build host, on copies signed with the bench release key: both files gave the archived golden bytes (Conductor's report, `os/conductor/KERNEL_REQUESTS.md` KR-9; not re-run by intel-data; one case for each file). Still owed before either file ships: a run of each signed file on the CM5.
