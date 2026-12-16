<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Signed factory checkpoints (ADR 0085 Amendment A1.2)

A **checkpoint** is one file per month, `<YYYY-MM>.json`, that names every trace archived for that month under
`docs/factory/traces/archive/<YYYY-MM>/` (the store of ADR 0085 A1.1): each trace id, its head digest (ADR 0085 D7), the sha256 of its
`trace.jsonl`, of every file under its `files/` and of any `append.jsonl`, the sha256 of every other file of the
month directory (the weekly indexes), the repository, the id of the key that signs it (`key_id`), plus the sha256 of
the previous month's checkpoint (`prev`, `null` for the first), so the checkpoints form a chain. It is canonical
JSON (sorted keys, no optional whitespace, ASCII), schema `hookprobe.factory.checkpoint/2` (schema 1 had no
repository, key id or trace path; none was ever committed and it is not verified), written by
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

## Keys

`keys/<key id>/checkpoint_ed.pk` and `keys/<key id>/checkpoint_slh.pk` are the public keys; the key id is
`sha256("hookprobe.factory.checkpoint-key/1\0" || checkpoint_ed.pk || checkpoint_slh.pk)` in hex
(`checkpoint.py key-id DIR`). `keys/revoked.json` lists revoked keys and the month each stops counting from. No
private key is ever here.

## Making a checkpoint (the operator, offline)

The runbook (generate the key offline, commit the public keys, sign, verify, rotate, revoke) is in
[../../README.md](../../README.md#runbook-the-checkpoint-key-the-operator). `verify` exits 0 only when the archive
rebuilds to the same bytes **and** both signatures verify with the key the checkpoint names; 1 on any mismatch or
an unknown, mismatched or revoked key; 2 when it cannot check here (no `heqk-sign`, no key directory); 3
(`UNSIGNED`) when the archive matches but there is no signature. `verify` checks a checkpoint's contents and
signatures; `chain` checks the `prev` links.

Note: ADR 0085 A1.2 names the verifier `trace.py verify --checkpoint`. It is `tools/factory/checkpoint.py` so that
it could be built beside the other trace work; the behaviour is the one the amendment describes.
