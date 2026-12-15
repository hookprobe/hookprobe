<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Signed factory checkpoints (ADR 0085 Amendment A1.2)

A **checkpoint** is one file per month, `<YYYY-MM>.json`, that names every trace archived for that month under
`docs/factory/traces/archive/<YYYY-MM>/` (the store of ADR 0085 A1.1): each trace id, its head digest (ADR 0085 D7), the sha256 of its
`trace.jsonl`, of every file under its `files/` and of any `append.jsonl`, plus the sha256 of the previous month's
checkpoint (`prev`, `null` for the first), so the checkpoints form a chain. It is canonical JSON (sorted keys, no
optional whitespace), schema `hookprobe.factory.checkpoint/1`, written by
[`tools/factory/checkpoint.py`](../../../../tools/factory/checkpoint.py).

The operator signs each checkpoint **offline** with the project's hybrid scheme (Ed25519 + SLH-DSA-SHA2-128s), and
the two signatures sit beside it: `<YYYY-MM>.ed.sig` and `<YYYY-MM>.pq.sig`. The checkpoint key is its own key pair
with its own signing context, `HOOKPROBE-FACTORY-CHECKPOINT-v1`, never the boot key or the boot context
`HEQK-BOOT-v1` (a checkpoint signed with the boot key would be a boot signature over 32 bytes an attacker can shape
by shaping a trace). The key files are named `checkpoint_ed.{sk,pk}` and `checkpoint_slh.{sk,pk}`, and
`heqk-sign checkpoint-sign` refuses a directory that holds boot or attestation key files.

**Status (2026-12-15): built, not yet signed.** The tooling and its tests are in the repository. The operator has
not generated the checkpoint key yet, so there is no `keys/` directory and no checkpoint here. Until there is, every
checkpoint `verify` reports `UNSIGNED` (exit 3), never valid.

## What a valid checkpoint proves

That the archive is what the operator saw and signed that month: a replaced trace, a replaced file or a replaced
checkpoint fails. It does not prove a trace was true when it was emitted (ADR 0085 D7's chain and the producers'
own honesty carry that), and nothing between a run and the monthly signature is signed.

## Making a checkpoint (the operator, offline)

The private keys **never** enter this repository, CI, or a GitHub secret. A key in CI could sign anything,
including a forged archive.

Once, on an offline machine:

```sh
# build the signer from a reviewed checkout
cd os/build/heqk-sign && cargo +stable build --release --locked
# write the key pair into a directory of its own (never a boot keydir), on offline storage
./target/release/heqk-sign checkpoint-keygen /media/offline/factory-checkpoint-key
```

Commit only the two public keys, `checkpoint_ed.pk` and `checkpoint_slh.pk`, to `keys/` here, in a reviewed pull
request. The `.sk` files stay on the offline storage.

Each month, after that month's archive pull requests are merged (and, ideally, its runs' pull requests decided: the
archive never changes a checkpointed month, so a decision that comes later is named in the archive's index, not
appended; [../README.md](../README.md#the-archive-archive)):

```sh
# on a checkout of main, online: build the checkpoint and check the chain
python3 -I tools/factory/checkpoint.py build --month 2026-12 \
    --archive docs/factory/traces/archive \
    --prev none \
    --out docs/factory/traces/checkpoints/2026-12.json      # later months: --prev <the previous month's .json>
python3 -I tools/factory/checkpoint.py chain docs/factory/traces/checkpoints

# carry 2026-12.json to the offline machine, read it, and sign it there
heqk-sign checkpoint-sign /media/offline/factory-checkpoint-key 2026-12.json 2026-12.ed.sig 2026-12.pq.sig

# carry the two .sig files back, then verify against the committed public keys
python3 -I tools/factory/checkpoint.py verify --checkpoint docs/factory/traces/checkpoints/2026-12.json \
    --archive docs/factory/traces/archive --heqk-sign os/build/heqk-sign/target/release/heqk-sign
```

Commit `<YYYY-MM>.json` and its two `.sig` files in a reviewed pull request. `verify` exits 0 only when the archive
rebuilds to the same bytes **and** both signatures verify; 1 on a mismatch or a bad or half-present signature; 2
when it cannot check (no `heqk-sign`, no public keys); 3 (`UNSIGNED`) when the archive matches but there is no
signature. `verify` checks a checkpoint's contents and signatures; `chain` checks the `prev` links.

Note: ADR 0085 A1.2 names the verifier `trace.py verify --checkpoint`. It is `tools/factory/checkpoint.py` so that
it could be built beside the other trace work; the behaviour is the one the amendment describes.
