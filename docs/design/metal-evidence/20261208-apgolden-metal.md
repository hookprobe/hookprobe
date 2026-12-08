# The golden window answered from an access point image — `[AP-GOLDEN]`, CM5, 2026-12-08

**Asked by:** the Conductor, sync note 2026-12-08 04:54Z point 2 ("a match from the access point image would close
'the answer's bytes against the build host's' in `STATUS.md`").

**Image:** the shipping feature line without `neuro`/`ari`, plus `apgolden` (implies `apmodel`, `apjoin`), on top of
#2150 (LZ4 TLS server; without it the image is 384 B over the 5 MiB slot). 5,181,824 B. Never commits.

**Sequence in one trial boot (access point up throughout):**

1. `[AP-MODEL]` the explainer model (p3, generation 3, test key) read from the eMMC 256 KiB per loop pass: 25.8 s
   over 4,407 passes (longest 6.0 ms), verified on core 0 in 899 ms, admitted in place on worker core 1 in 243 ms.
2. `[AP-JOIN] PASS` the issuer's fixture job: OpenSession(6), one signature, one call to the node on worker core 1
   (signed FINAL), `Finished (1, 0, 5, 2)` verified, 96.0 s, longest loop pass 3.9 ms; owner object 1,053 B.
3. `[AP-GOLDEN] PASS` the golden window (1,202 B) as the explainer prompt (2,826 B, sha256 e9147ee7.., built as
   `[P-model-real]` builds it), one ENGINE_INFER on worker core 1, polled one look per loop pass: **answer 586 B,
   byte-identical to the build host's 586 B**. Prompt 53 passes in 109.7 s (269 prompt tokens reused from the
   joined job's kept cache: the shared system-prompt prefix), 184 answer tokens in 43.3 s (235 ms per token, one
   core), job 153.0 s.
4. The image rebooted to the previous slot (`[OTA] this bench image never commits`) and the device came back Cold
   on the committed image.

Said plainly: step 3 is a direct engine job (no harness, no capability); step 2 is the Conductor's job.

Logs: `~/heqk-metal-logs/20261208-apgolden/` on the bench host.
