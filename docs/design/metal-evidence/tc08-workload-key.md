# TC-08: the dedicated workload key, checked on the CM5 (2026-12-24)

WORKLOAD-KEY: PASS fingerprint=3caf6f9683787afcd5c51cbe6efc86417023f8e1dd0612816223f34f4ceade8e new-key=admitted boot-root=refused

On a CM5 build with the workload key in its slot, a kind 1 workload signed with that key is admitted and the same
workload signed under the boot trust root is refused for its signature.

## The key
- **Fingerprint:** sha256 over the 32 Ed25519 public bytes followed by the 32 SLH-DSA-SHA2-128s public bytes, in the
  order they stand in `trustkeys::WORKLOAD` (`ed` then `slh`).
- **Committed by** #2859 (commit `c70ed4b17`). `trustkeys.rs` in the tested image is byte-identical to the file of
  that commit.
- It is a separate pair from the model key (TC-09, `aaf1cf65…79eb17`) and from the boot trust root
  (`6ded0d16…94e5`), by the same rule.

## What was run
- **Unit:** the bench CM5. **Image:** the shipping features plus bench `apjoin` (the features under which the CM5
  admits a kind 1 workload from the artifact store), built from the change of #2859 on main `b04307fb4`. Payload
  2,982,416 B, sha256 `b6663f36bbcb751fbb0b155f5bdf4fcbe8aea5557ed448c50ef04d8f858d6c61`; image file sha256
  `0e55fff84994646e6b8b37bf1b7d9ebdf9df9bf2c6d68c8655e3e5b75bdcc537`, flashed to both slots.
- **Workload:** the EL0 harness (`el0-harness`, 143,712 B, sha256
  `e13d14a88ae9312b1ef773aec8a8a5c52005999caf76abbf055755ef7da70122`), packed twice as `HQW1` by
  `heqk-sign workload` with identical arguments (kind 1, version 1, svn 1, target `cm5-a76`, ABI 1): once with the
  boot pair, once with the workload key. The two packages are 151,896 B each and **differ only in their last
  7,920 bytes, the signature block**; the header and the program are byte-identical.
  - boot-root package sha256 `146674d829b7d686a7ccc47f44c1c938775f0f1a1769094c227981f029adc353`
  - workload-key package sha256 `1f61a83deb8e407932286bc3b109c24ff02fbf45e07c553ba3520f2294d9707f`
- **Route:** the owner's upload over Mission Control (HTTPS, owner session), type `wl_harness`: `begin`, `chunk`,
  `finish`, then `abort`. Never `activate`: nothing was written to the store's active halves, its manifest or its
  floor table.
- **Order:** the boot-root package first (19:15:04Z), then the workload-key package (19:15:10Z).

## Result
At boot, the image states which keys it uses, and that the store holds no workload:

```
 [TRUST] signed workloads (kind 1) verify under its own key (TC-08); signed models under its own key (TC-09)
 [WL] el0-harness not loaded: no package in the store — Degrade (the device runs without it; no stop)
```

The answers of the device, in order (a pack upload prints no serial line at finish):

```
1. begin:  {"ok": true, "id": "fb7da6382822db33", "chunk_max": 2048}
   finish: {"ok": false, "refused": "bad signature (not the operator key, or a different pack type)"}
2. begin:  {"ok": true, "id": "39954689a7454f1f", "chunk_max": 2048}
   finish: {"ok": true, "verified": true, "generation": 1, "active_generation": 0, "length": 151896, "digest": "1f61a83deb8e407932286bc3b109c24ff02fbf45e07c553ba3520f2294d9707f"}
   abort:  {"ok": true, "aborted": true}
```

## Why the refusal is the signature and nothing else
The device answers `bad signature` for four things (`artstore::verify_workload`): a bad descriptor, a header that
does not parse, a wrong identity (length, name, kind, target, svn), and a signature that does not verify. Too large
and a wrong sha256 have answers of their own. So the text alone does not single out the signature; the pair of
packages does:

- **Not the descriptor, header or identity:** those bytes are the same in both packages, and the second package
  passed every one of those checks.
- **Not the size or the sha256:** they have other answers, and the device took all 152,408 bytes of each upload.
- **Not the svn floor:** at finish the generation is compared with the active generation and the floor only after
  the signature has verified. The store was empty (`active_generation` 0, `[WL] … no package in the store`), the
  refused package went first, and the second package, with the same svn 1, was accepted.
- What is left is the only part in which the packages differ: the signature block. The one made with the boot pair
  was refused; the one made with the workload key verified.

## Notes
- **What this covers:** the signature decision, through the upload path, by `trustkeys::verify`. **Not covered:** the
  admission at boot and the start of the workload. They use the same function, but running them needs an activate,
  which leaves the package in the store and its floor at 1 on the unit for good; that is left to the operator.
- **The refusal texts are out of date** for a filled slot ("not the operator key" here; "boot trust root" in the
  boot path). Wording only; one follow-up for both slots.
- **Kind 2 (the engine)** is not affected: it keeps verifying under the boot trust root.
- Host-side: `heqk-sign` verified each package under its own key when it made it.
