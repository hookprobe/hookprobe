# TC-09: the dedicated model key, checked on the CM5 (2026-12-24)

MODEL-KEY: PASS fingerprint=aaf1cf65ca4a35f353b7f9dd17efb980d66f2a2626e37b4b11e27c837c79eb17 new-key=admitted boot-root=refused

On a CM5 build with the model key in its slot, a model signed with that key is admitted and the same model signed
under the boot trust root is refused for its signature.

## The key
- **Fingerprint:** sha256 over the 32 Ed25519 public bytes followed by the 32 SLH-DSA-SHA2-128s public bytes, in the
  order they stand in `trustkeys::MODEL` (`ed` then `slh`).
- **Committed by** #2850 (commit `a00564a08`, on main as `ea44d67c5`). `trustkeys.rs` in the tested image is
  byte-identical to the one on main after that merge.
- The boot trust root, for comparison, has fingerprint
  `6ded0d16df5ebb962f3f2faf9419d5330549a2d2f23e166460ae82b3249794e5` by the same rule.

## What was run
- **Unit:** the bench CM5. **Image:** the shipping features plus bench `modelup`, built from the change of #2850 on
  main `53497c1be`. Payload 2,807,088 B, sha256 `9f1a5c5f99c5d47e7ecdcb37e558b3478b21c8fe4d16431474adf9a4376feddc`;
  image file sha256 `bdafa34c6490479484bc2ea0d50266cf1dda3eddd86d15ed3282874753162f2f`, flashed to both slots.
- **Model:** one synthetic container of 1,500 bytes (valid `HQMODEL1` header, filler body), packed twice as
  `HQMSIG1` generation 1 by `heqk-sign model`: once with the boot pair, once with the model key. The two packages
  (9,692 B each) differ in their signatures only.
  - boot-root package sha256 `80c9a90699892e569df2652dcd4810aae7bba0f2a3ab686b3e2d30cfb938f53a`
  - model-key package sha256 `561a57b4edcc5d3f6f4c13419d1e891a23fa9dc03b2b55d00eae0c75acdcd932`
- **Route:** the owner's upload over Mission Control (HTTPS, owner session): `model-begin`, `model-chunk` (five
  chunks), `model-finish`, `model-abort`. Never `model-activate`: the active model and the manifest were not touched.
- **Order:** the boot-root package first (18:24:25Z), then the model-key package (18:24:32Z).

## Result
Serial console, in order, complete for `[MODEL-UP]`:

```
 [MODEL-UP] begin c935706b729004df: gen 1 9692 B into half B (LBA 6291520..10485824), eMMC model gate armed for that half only
 [MODEL-UP] finish refused: bad signature (not the boot trust root, or not this model's HQ-model-v1 digest) (upload ended, admission revoked)
 [MODEL-UP] begin b107ec3562bd5fe3: gen 1 9692 B into half B (LBA 6291520..10485824), eMMC model gate armed for that half only
 [MODEL-UP] finish b107ec3562bd5fe3: HQMSIG1 hybrid signature + sha256(container) OK, gen 1 1500 B; admission revoked until activate
```

The answers of the device to the two `model-finish` requests:

```
400 {"ok": false, "refused": "bad signature (not the boot trust root, or not this model's HQ-model-v1 digest)"}
200 {"active_generation": 0, "digest": "4f9856f5e405d8cd418982540f9a9e95a7f1e18fb7451474900943a187dc11c7", "generation": 1, "length": 1500, "ok": true, "verified": true}
```

## Why the refusal is the signature and nothing else
- The device names it: `bad signature`.
- **Not the size or the format:** the second package has the same container, the same length and the same header,
  and it was admitted.
- **Not the generation floor:** the floor is checked at `model-begin`, and both begins were accepted at
  generation 1. The refused package went first, so nothing admitted before it could have raised a floor; and this
  image has no path that raises it.
- **Not the upload path:** all five chunks of each package were received (`"received": 9692`) before the finish.

## Notes
- **The refusal text is out of date.** It still says "not the boot trust root" although the slot is filled and the
  boot root is exactly what was refused. Wording only; to be corrected in a follow-up.
- **Not covered here:** the check of a signed model at boot (it needs the engine features, which this image does
  not have) and an activate. The signature check they use is the same function, `trustkeys::verify`.
- **First run of the model upload on metal.** Until now it had only run under QEMU (`[P-model-up]`).
- Host-side cross-check with `heqk-sign model-verify`: each package verifies under its own key and fails under the
  other.

Raw output is on the bench host under `~/heqk-metal-logs/20261224-tc09-model-key/`.
