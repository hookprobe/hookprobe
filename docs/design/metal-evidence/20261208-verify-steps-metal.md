# The model verify in steps — `apmodel` on the CM5, 2026-12-08

**Change:** `StepVerify` (main.rs) is `verify_model` cut into steps. The signature and geometry are checked at
once; then the segments (RFC 6962 leaves, SHA-256 instructions) are hashed for a 3 ms budget per access point
loop pass, and the loader accepts or refuses each leaf as before. A finished, accepted verify returns a `Verified`
token naming the exact prefix and bundle addresses it covered. `ModelRegion::accept_verified` seals a region only
with a token for its own bytes, and `publish` still requires the seal.

**Run:** the `apmodel` image (shipping line without `neuro`/`ari`, plus `apmodel`; 5,169,472 B; never commits).

| | Before (#2136, 2026-12-08 04:2x) | Stepped |
|---|---|---|
| Verify of the 1.1 GB model | 753–899 ms in **one** piece; the loop did not run | 784 ms over **185 loop passes** (551 segments) |
| Longest loop pass during the verify | the whole verify | **4.2 ms** |
| Then | admitted in 244 ms, job verified | admitted in 239 ms; `[AP-JOIN] PASS`, `Finished (1, 0, 5, 2)` verified |

The read is unchanged: 25.8 s over 4,407 passes, longest 6.0 ms. With the read and the verify both stepped, the
access point loop's longest pass from trial health to an admitted model is 6.0 ms.

Logs: `~/heqk-metal-logs/20261208-vstep/` on the bench host.
