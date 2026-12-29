<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Intel-data archive: what moved off the Mac, and where

The operator asked on 2026-12-24 to clear the Mac of what is not in use, keeping the data ("move to thinkpad data so we still have it"). Items are copied to the external THINKPAD drive (750 GB USB HDD, HFS+, **unencrypted, ownership off**), each file's SHA-256 checked on the drive, and only then removed from the Mac. Nothing secret goes to this drive.

Merged docs that cite a build id below still resolve: the bytes are at the archive path, and each build's `<id>.SHA256SUMS` (one line per file, paths relative to the build folder) is on the drive beside it. The hash given here is of that SUMS file, so the list itself can be checked.

Check a build: `cd /Volumes/THINKPAD/hookprobe-archive/intel-data/builds/<id> && shasum -a 256 -c ../<id>.SHA256SUMS`

## intel-data builds (moved 2026-12-24, 18:28-18:52 UTC)

Archive: `/Volumes/THINKPAD/hookprobe-archive/intel-data/builds/` (was `~/.cache/hookprobe-intel-data/builds/`).

| Build id | Files | Size (KiB) | SHA-256 of `<id>.SHA256SUMS` | Cited by merged docs |
|---|---:|---:|---|---|
| windows-00af0005d9b1 | 11 | 20,101,460 | `c749bd740fd52d29d2fa478c66e0a787898a8892c268776dd104fbc0ee8554d9` | yes (5) |
| windows-3a93dfd92bed | 10 | 1,068,736 | `43af47e0d3f617dcf2e5f85d2bfee7f91839bc305e45ece6ca989742dacbd34e` | yes (3) |
| windows-8ada671b2e1e | 4 | 541,912 | `554072c695a8602e34bec4cd2ae2d236afc74a752905195139312b140b28a827` | yes (6) |
| windows-d1bc3ad9dae8 | 4 | 538,028 | `6cc408ea207d9b61146bb503ea088380a065bb283273c8189d95b0bee36a34a7` | yes (1) |
| 2026.11.18-894a22e9b5bc | 33 | 940,236 | `2811ee8d0635ef2abc680fdcbf932e6389883abcbdb7186ee73576e995cc064a` | no |
| 2026.11.19-078a0b929892 | 33 | 1,743,332 | `da8a4919408bbfc40cf3379dc389878e0efd73817b54721a8011a2ecc56665fc` | yes (1) |
| 2026.11.19-d4be97b4c68b | 33 | 396,872 | `27915af9835207a7af074d563c223c77bb6fc0575736b3772e1930f8e7523da6` | no |
| lookup-1c5144faa881 | 8 | 186,664 | `76d064e465a83655905596a571dc7c6bb1190c98859977b4d0edad730462c01d` | yes (4) |
| lookup-1ed9d153e653 | 5 | 67,732 | `ecd17022cc55410eaefae53ea1dd1fed4fcfbbac048475be54708e2a10c449ce` | yes (1) |
| lookup-2209c34c15c7 | 3 | 67,444 | `8d01b00a86c8d91e7de5c831c2e03c55cd335d1a04118cae9d1f92ac26f6d29b` | yes (1) |
| lookup-57835ecb50bc | 7 | 203,656 | `75baf5a69aa13719c1f7b746bc6a2a86bc018ed89f438fe929efe96fb6fadd2c` | no |

Citation counts are from the Neuro session's search of `docs/` and `tools/` on 2026-12-24. `lookup-a5ea4de22a2b` (current) stays on the Mac. Neuro copied `lookup-1c5144faa881` back to `~/.cache/hookprobe-neuro/lookup/` on 2026-12-24 for the doc 108 end-to-end run (8 files, hashes equal, per Neuro); the archive copy stays.

## Conductor items (moved 2026-12-24)

Archive: `/Volumes/THINKPAD/hookprobe-archive/conductor/`. Copied, verified and removed from the Mac by the Conductor session on the operator's word there; intel-data computed the hashes of the SUMS files. The uncommitted changes of each worktree are in `<name>.uncommitted.diff`.

| Item | Files | Size (KiB) | SHA-256 of `<name>.SHA256SUMS` | Worktree HEAD |
|---|---:|---:|---|---|
| cm5-candidate | 54 | 15,794,644 | `d321006ad4fa50ab3d5b7d0f5a42dc4f3c4d3d4e8df02ed76aa1d4d1dd39b054` | n/a |
| conductor-e2e | 3,344 | 150,808 | `7a6e370c8dcdc936fb0198bec2203792686bd7e9ab56c595a99e1903f02c32e8` | `519bcaafe14a` |
| conductor-fidelity | 3,249 | 147,728 | `97b5c0c3ffd91013948a5568353e9fea3c6175e7050d0ea71ef5b0db3a02c696` | `ee10b6a0bff7` |
| conductor-inv-decode | 3,264 | 148,460 | `def0ee0694504626f2846b0c793fdf6af7e5acee52142c64a21935b50ae8ec97` | `2bb8c07058bc` |

The bench keys of `cm5-candidate` were not copied: they stay on the Mac in its original folder.

## Neuro items (copied 2026-12-24 and 25)

Archive: `/Volumes/THINKPAD/hookprobe-archive/neuro/` (was `~/.cache/hookprobe-neuro/`). Copied, verified and removed by the Neuro session on the operator's word there. Lists are `sums/<item, / as _>.SHA256SUMS`, paths relative to `neuro/`; the combined `SHA256SUMS` has 741 lines, SHA-256 `fc1983ccdd536fd3c33542ae6fcb272acb8b46a881db3243aa33fe09e792a699`. intel-data hashed the lists and re-hashed `pcaps.zip`; the check of the other files is Neuro's.

**Removed from the Mac 2026-12-25, only on the drive now:**

| Item | Files | Size (KiB) | SHA-256 of its list |
|---|---:|---:|---|
| dna-v2 | 64 | 46,988,032 | `3ade699b14063dc5c31ac96816a30c229c44c84f0af99650da7bcfd7e49fa592` |
| models/g1 | 8 | 17,819,484 | `99920633053945a24962e0cdf2efe1211bcff2de620323e938ea75f4b09ed029` |
| models/teacher | 3 | 8,790,784 | `14d30d34a13ff9bdbb32d51ffa46a298c9f0af4dcbe537f58731fc1dffcffc80` |

**Also still on the Mac** (second copy on the drive):

| Item | Files | Size (KiB) | SHA-256 of its list |
|---|---:|---:|---|
| w/ftFg-hf | 10 | 6,736,576 | `620f5aa2d5362872fcd7fcf3c20182227782f410c0e6c1acc2dbb064e8019649` |
| w/ftFg-hf16 | 9 | 3,376,088 | `0652c757641cfc163e90a534a974c7b0a7f41ad7dfc801d341a92bda50726d33` |
| w/mixA | 41 | 641,588 | `e48eb4ebbc7a5d3c06a841781d447693e27482b583c902046b3b75d6d915ae9e` |
| w/mixB | 40 | 569,852 | `fb694537d968454df089f2cd724a3032216937df5f45821b95b6d1d98a8867f1` |
| w/mixC | 26 | 575,220 | `a62dcf3cce6492ce0387ed8c280367e9611d3f711430a7602fae2188c76ce83d` |
| w/mixM | 17 | 683,896 | `d2a17d76c4cf779c6a3e03f5cab80d5c64fa9225518d8132364868ba96fae2bb` |
| w/mixN | 97 | 10,476,060 | `606b0ca8a3ae8f313906cbd3a537f1f5d43b21ef2f6db3c56ad8deda2adf3ce2` |
| w/mixO | 33 | 8,850,324 | `7dde41970a7ab08e40cab03c961793fd7f38aa24ec9aa6438cb7e1d2f61ad458` |
| w/mixP | 71 | 2,076,980 | `01ac664c1044230ac6c07c876791d5a42397829df0d387018463edac1c7d7002` |
| w/mixQ | 25 | 832,132 | `3a0e6b3f415568e2c71ff9ca15701bbe738164a482aa226ccaaa5b45701859dc` |
| w/mixR | 14 | 411,352 | `6823d8a0ee7545c5e650582a967ab79e2f88938c011f3a646830e4e9e282e3d7` |
| w/mixS | 17 | 481,656 | `4d805acfea096a65daa97de49c790a32cce14e19b3c277e0ab94ab8bf92e333c` |
| w/mixT | 17 | 481,644 | `e0538da90724c500c810f55e732393647e91c3f1e6141b3f595d00a07255c940` |
| w/mixV | 211 | 3,756 | `d004cdb4f58db40715b58644920421757f96e906b9b722e353417bfd28d22c11` |
| w/mixW | 38 | 567,856 | `b6898c403b7f1dbd4079beac4074795d968c38e8586bcb42b57f3e00a681cd56` |

**Deleted without an archive copy, both rebuildable:** `unsw-sorted` (81 files; rebuild from `pcaps.zip` with `tools/neuro-research/lab/unsw_sort_pcap.py`), and 26 extracted `.pcap` files of UNSW-IoTraffic, byte-identical to members of `pcaps.zip`. That zip (registry source `unsw-iotraffic`) is now `neuro/dna-v2/data/unsw-iotraffic/pcaps.zip`.

## Raw datasets (moved 2026-12-25)

| Dataset | Files | Size (KiB) | Now at | SHA-256 of its list |
|---|---:|---:|---|---|
| CIC-IDS2017, five daily captures (sealed, spent for web rules) | 8 | 51,204,500 | `/Volumes/THINKPAD/hookprobe-archive/intel-data/raw/cic-ids2017/` | `d5f97d3cd3db1094285253425cb08064ac4dca139377c3e44c99004df66ec08e` |

It was in `~/.cache/hookprobe-intel-data/raw/cic-ids2017/`, the path docs 95 and 96 name. The list is `cic-ids2017.SHA256SUMS` beside the folder; the original `SHA256SUMS*` files moved with the data. `http95_run.sh` and `http96_run.sh` take the folder as their second argument.

**Deleted 2026-12-25, no copy kept** (operator: "Delete it"): doc 108's volume pilot `pilot1.pcap`, 60,701,765,313 bytes, SHA-256 `b3f39882059b193dc143356ff4151cfa9c3cad1d53bd4e9529522652a5a00916`. Never scored; no figure uses it.

## Deleted from the drive on 2026-12-29

The operator asked for a clean-up of what is not in use and approved this list ("Yes, delete them"). Neuro and the Conductor had no objection. **The tables above are the state before it.** The lists of sums stay on the drive.

| Item | Why it could go | To be had again? |
|---|---|---|
| `neuro/models/g1`, seven of eight files (`qwen3-1.7b-q4_k_m.gguf` stays) | public models of a closed question (doc 81) | from the makers, while they offer them |
| `neuro/models/teacher` (`Qwen3-14B-Q4_K_M.gguf`, SHA-256 `500a8806e85ee9c83f3ae08420295592451379b4f8cf2d0f41c15dffeb6b81f0`) | the explainer data work is stopped | from the maker, while it offers it; without it the labels it made cannot be made again. The training sets themselves are kept |
| `intel-data/windows-tmp-jewml8u6` | leftover of an interrupted build | no |
| builds `2026.11.18-894a22e9b5bc`, `2026.11.19-d4be97b4c68b`, `lookup-57835ecb50bc` | cited by no document | no |
| `conductor/conductor-e2e`, `conductor-fidelity`, `conductor-inv-decode` | old worktree copies; `.HEAD` and `.uncommitted.diff` stay | the commits are on local branches of the Mac |

Checked afterwards: every file on the lists of the kept items is present (names and counts, not re-hashed).

## Other

- `~/.cache/hookprobe-intel-data/.windows-jewml8u6`: the temp folder of an interrupted window build (2026-11-22), 26 files, 9.7 GB, not cited. Now `/Volumes/THINKPAD/hookprobe-archive/intel-data/windows-tmp-jewml8u6/`, SUMS `windows-tmp-jewml8u6.SHA256SUMS` (SHA-256 `98078209272720c050b6e8cf4600b4e7de5912fc91193e1543f34dcf47e46553`).
- `~/Downloads/Mirai-greeth_flood1.pcap` (2,048,000,201 bytes, file date 2026-11-23): a loose file named like a CICIoT2023 capture, so it is under that seal (`sealed.json`, `loose_files`); not opened. Now `/Volumes/THINKPAD/hookprobe-archive/intel-data/sealed-loose/Mirai-greeth_flood1.pcap`, SHA-256 `bf95576801ecb65d4beffcf73ed3e391f173a9b1411c535ef7ebf39077625378`.

The other raw datasets stay on the Mac or where their seal records say.
